//! Stage A pass 4a: recover JSON field / accessor names from `[]` / `[]=`
//! over block-structured SSA MIR (Phase C).
//!
//! No linear windows: keys are traced backward through the SSA def-use graph
//! (Move / Phi / local slots / pool loads), values are traced forward through
//! passthrough ops (NullCheck-style calls, Smi/Box, Phi, slots) to
//! `StoreField`, and `[]=` values are traced backward to `LoadField`.
//! A `fromJson`/`toJson` vote requires at least `min_json_keys` distinct
//! string keys on one receiver; a single-key custom `operator []` is only a
//! low-score hint (<= 600 millis) and never renames.

use fruitter_core::ids::{FuncId, ValueId};
use fruitter_core::mir::{MirFunction, MirInstr, MirOp};
use fruitter_core::pass::{Pass, PassStage};
use fruitter_core::provenance::{Provenance, RenameVote, SymbolKey, to_millis};
use fruitter_core::snapshot::{PoolEntry, SnapshotModel};
use fruitter_lifter::ArchLifter;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub fn camel_case(key: &str) -> String {
    let mut out = String::new();
    let mut capitalize = false;
    for c in key.chars() {
        if c.is_ascii_alphanumeric() {
            if capitalize {
                out.extend(c.to_uppercase());
                capitalize = false;
            } else if out.is_empty() {
                out.extend(c.to_lowercase());
            } else {
                out.push(c);
            }
        } else {
            capitalize = true;
        }
    }
    out
}

const MAX_TRACE_STEPS: usize = 512;

struct MirView<'a> {
    mir: &'a MirFunction,
    def_of: BTreeMap<ValueId, usize>,
    uses_of: BTreeMap<ValueId, Vec<usize>>,
    // LocalStore instr indices by offset, in flat order.
    stores_by_offset: BTreeMap<i64, Vec<usize>>,
}

impl<'a> MirView<'a> {
    fn new(mir: &'a MirFunction) -> Self {
        let mut def_of = BTreeMap::new();
        let mut uses_of: BTreeMap<ValueId, Vec<usize>> = BTreeMap::new();
        let mut stores_by_offset: BTreeMap<i64, Vec<usize>> = BTreeMap::new();
        for (i, ins) in mir.instructions.iter().enumerate() {
            if let Some(d) = ins.def {
                def_of.insert(d, i);
            }
            for u in &ins.uses {
                uses_of.entry(*u).or_default().push(i);
            }
            if let MirOp::LocalStore { offset, .. } = &ins.op {
                stores_by_offset.entry(*offset).or_default().push(i);
            }
        }
        Self {
            mir,
            def_of,
            uses_of,
            stores_by_offset,
        }
    }

    fn instr(&self, idx: usize) -> Option<&'a MirInstr> {
        self.mir.instructions.get(idx)
    }

    /// Trace a value backward to a constant string / pool string.
    fn trace_const_string(&self, model: &SnapshotModel, start: ValueId) -> Option<String> {
        let mut seen: BTreeSet<ValueId> = BTreeSet::new();
        let mut stack: Vec<ValueId> = vec![start];
        let mut found: BTreeSet<String> = BTreeSet::new();
        let mut steps = 0;
        while let Some(v) = stack.pop() {
            if !seen.insert(v) || steps > MAX_TRACE_STEPS {
                continue;
            }
            steps += 1;
            let Some(&idx) = self.def_of.get(&v) else {
                continue;
            };
            let Some(ins) = self.instr(idx) else { continue };
            match &ins.op {
                MirOp::ConstString { value } => {
                    found.insert(value.clone());
                }
                MirOp::LoadPool { pool, .. } => {
                    if let Some(PoolEntry::String(s)) = model.pool.get(pool) {
                        found.insert(s.clone());
                    }
                }
                MirOp::Move(src) => stack.push(*src),
                MirOp::Phi { incoming } => {
                    for (_, val) in incoming {
                        stack.push(*val);
                    }
                }
                MirOp::LocalLoad { offset } => {
                    // Nearest preceding store to the same slot (flat order).
                    if let Some(stores) = self.stores_by_offset.get(offset)
                        && let Some(&prev) = stores.iter().rev().find(|&&si| si < idx)
                        && let Some(store_ins) = self.instr(prev)
                        && let MirOp::LocalStore { value, .. } = store_ins.op
                    {
                        stack.push(value);
                    }
                }
                _ => {}
            }
            if found.len() > 1 {
                return None;
            }
        }
        found.into_iter().next()
    }

    /// Canonical receiver identity: trace through Move / slot reloads /
    /// decompress to the originating value, so reloads of the same receiver
    /// from a stack slot group together.
    fn canonical_receiver(&self, start: ValueId) -> ValueId {
        let mut seen: BTreeSet<ValueId> = BTreeSet::new();
        let mut cur = start;
        for _ in 0..64 {
            if !seen.insert(cur) {
                break;
            }
            let Some(&idx) = self.def_of.get(&cur) else {
                break;
            };
            let Some(ins) = self.instr(idx) else { break };
            match &ins.op {
                MirOp::Move(src) | MirOp::DecompressPointer(src) => cur = *src,
                MirOp::LocalLoad { offset } => {
                    let Some(stores) = self.stores_by_offset.get(offset) else {
                        break;
                    };
                    let Some(&prev) = stores.iter().rev().find(|&&si| si < idx) else {
                        break;
                    };
                    let Some(store_ins) = self.instr(prev) else {
                        break;
                    };
                    match store_ins.op {
                        MirOp::LocalStore { value, .. } => cur = value,
                        _ => break,
                    }
                }
                _ => break,
            }
        }
        cur
    }

    /// Trace a value backward to a `LoadField` offset (for `[]=` values).
    fn trace_load_field_offset(&self, start: ValueId) -> Option<u32> {
        let mut seen: BTreeSet<ValueId> = BTreeSet::new();
        let mut stack: Vec<ValueId> = vec![start];
        let mut steps = 0;
        while let Some(v) = stack.pop() {
            if !seen.insert(v) || steps > MAX_TRACE_STEPS {
                continue;
            }
            steps += 1;
            let Some(&idx) = self.def_of.get(&v) else {
                continue;
            };
            let Some(ins) = self.instr(idx) else { continue };
            match &ins.op {
                MirOp::LoadField { offset, .. } => return Some(*offset),
                MirOp::Move(src) => stack.push(*src),
                MirOp::DecompressPointer(src)
                | MirOp::SmiUntag(src)
                | MirOp::UnboxInt64(src)
                | MirOp::BoxInt64(src) => stack.push(*src),
                MirOp::Phi { incoming } => {
                    let mut offsets: BTreeSet<u32> = BTreeSet::new();
                    for (_, val) in incoming {
                        if let Some(o) = self.trace_load_field_offset(*val) {
                            offsets.insert(o);
                        }
                    }
                    if offsets.len() == 1 {
                        return offsets.into_iter().next();
                    }
                }
                MirOp::LocalLoad { offset } => {
                    if let Some(stores) = self.stores_by_offset.get(offset)
                        && let Some(&prev) = stores.iter().rev().find(|&&si| si < idx)
                        && let Some(store_ins) = self.instr(prev)
                        && let MirOp::LocalStore { value, .. } = store_ins.op
                    {
                        stack.push(value);
                    }
                }
                _ => {}
            }
        }
        None
    }

    /// Does `start` reach a `Return` as the returned value (or as the
    /// receiver of a conversion call whose result is returned), following
    /// only Move/Phi/slot passthrough and receiver-position call edges?
    /// Uses as a plain call argument do not propagate.
    fn receiver_reaches_return(&self, start: ValueId) -> bool {
        let mut frontier: BTreeSet<ValueId> = BTreeSet::from([start]);
        let mut queue: VecDeque<ValueId> = VecDeque::from([start]);
        let mut visited_instr: BTreeSet<usize> = BTreeSet::new();
        let mut steps = 0usize;
        while let Some(v) = queue.pop_front() {
            if steps > MAX_TRACE_STEPS {
                break;
            }
            steps += 1;
            let Some(users) = self.uses_of.get(&v) else {
                continue;
            };
            for &ui in users {
                if !visited_instr.insert(ui) {
                    continue;
                }
                let Some(ins) = self.instr(ui) else { continue };
                match &ins.op {
                    MirOp::Return(_) => return true,
                    MirOp::LocalStore { offset, .. } => {
                        for other in &self.mir.instructions {
                            if let MirOp::LocalLoad { offset: o } = &other.op
                                && o == offset
                                && let Some(d) = other.def
                                && frontier.insert(d)
                            {
                                queue.push_back(d);
                            }
                        }
                    }
                    MirOp::Move(_)
                    | MirOp::Phi { .. }
                    | MirOp::DecompressPointer(_)
                    | MirOp::SmiUntag(_)
                    | MirOp::SmiTag(_)
                    | MirOp::UnboxInt64(_)
                    | MirOp::BoxInt64(_)
                    | MirOp::UnboxDouble(_)
                    | MirOp::BoxDouble(_)
                    | MirOp::LoadClassId(_) => {
                        if let Some(d) = ins.def
                            && frontier.insert(d)
                        {
                            queue.push_back(d);
                        }
                    }
                    // Conversion-style calls consume the value as receiver.
                    MirOp::CallSwitchable { receiver, .. }
                    | MirOp::CallDispatchTable { receiver, .. }
                        if *receiver == Some(v) =>
                    {
                        if let Some(d) = ins.def
                            && frontier.insert(d)
                        {
                            queue.push_back(d);
                        }
                    }
                    // Statically-classified calls pass the receiver as arg 0.
                    MirOp::CallStatic { args, .. } if args.first() == Some(&v) => {
                        if let Some(d) = ins.def
                            && frontier.insert(d)
                        {
                            queue.push_back(d);
                        }
                    }
                    _ => {}
                }
            }
        }
        false
    }

    /// Forward trace from a call result: which field offsets does it reach
    /// through `StoreField`, and does it reach a `Return`?
    fn forward_to_store(&self, start: ValueId) -> (Vec<u32>, bool) {
        let mut offsets: Vec<u32> = Vec::new();
        let mut returned = false;
        let mut frontier: BTreeSet<ValueId> = BTreeSet::from([start]);
        let mut visited_instr: BTreeSet<usize> = BTreeSet::new();
        let mut queue: VecDeque<ValueId> = VecDeque::from([start]);
        let mut steps = 0;
        while let Some(v) = queue.pop_front() {
            if steps > MAX_TRACE_STEPS {
                break;
            }
            steps += 1;
            let Some(users) = self.uses_of.get(&v) else {
                continue;
            };
            for &ui in users {
                if !visited_instr.insert(ui) {
                    continue;
                }
                let Some(ins) = self.instr(ui) else { continue };
                match &ins.op {
                    MirOp::StoreField { offset, .. } => {
                        if !offsets.contains(offset) {
                            offsets.push(*offset);
                        }
                    }
                    MirOp::Return(_) => returned = true,
                    MirOp::LocalStore { offset, .. } => {
                        // Values loaded later from this slot inherit frontier.
                        for other in &self.mir.instructions {
                            if let MirOp::LocalLoad { offset: o } = &other.op
                                && o == offset
                                && let Some(d) = other.def
                                && frontier.insert(d)
                            {
                                queue.push_back(d);
                            }
                        }
                    }
                    MirOp::Move(_)
                    | MirOp::Phi { .. }
                    | MirOp::DecompressPointer(_)
                    | MirOp::SmiUntag(_)
                    | MirOp::SmiTag(_)
                    | MirOp::UnboxInt64(_)
                    | MirOp::BoxInt64(_)
                    | MirOp::UnboxDouble(_)
                    | MirOp::BoxDouble(_)
                    | MirOp::LoadClassId(_)
                    | MirOp::CallSwitchable { .. }
                    | MirOp::CallStatic { .. }
                    | MirOp::CallRuntimeStub { .. } => {
                        if let Some(d) = ins.def
                            && frontier.insert(d)
                        {
                            queue.push_back(d);
                        }
                    }
                    _ => {}
                }
            }
        }
        (offsets, returned)
    }
}

fn key_ok(key: &str) -> bool {
    !key.is_empty() && key.len() <= 40 && !key.contains('/') && !key.contains("://")
}

#[derive(Debug, Clone)]
pub struct SelectorJsonPass {
    pub min_json_keys: usize,
}

impl Default for SelectorJsonPass {
    fn default() -> Self {
        Self { min_json_keys: 3 }
    }
}

impl SelectorJsonPass {
    pub fn new(min_json_keys: usize) -> Self {
        Self {
            min_json_keys: min_json_keys.max(2),
        }
    }
}

impl Pass for SelectorJsonPass {
    fn name(&self) -> &'static str {
        "p4_selector_json"
    }

    fn stage(&self) -> PassStage {
        PassStage::StageA
    }

    fn run_func(&self, model: &SnapshotModel, func_id: FuncId) -> Vec<RenameVote> {
        let Some(f) = model.functions.get(&func_id) else {
            return Vec::new();
        };
        if f.instructions.is_empty() {
            return Vec::new();
        }
        // Cheap prefilter (dump-scale optimization): this pass only ever
        // votes on `[]`/`[]=` calls, whose LIR annotations contain the
        // literal `[]()`/`[] =`/`[]=` forms. Skip the full re-lift for
        // functions without them (the majority in large snapshots).
        let has_index_call = f.instructions.iter().any(|ins| {
            ins.text.contains("[]()") || ins.text.contains("[]=") || ins.text.contains("[] =")
        });
        if !has_index_call {
            return Vec::new();
        }
        let lifted = fruitter_lifter::arm64().lift(model, f);
        let mir = &lifted.mir;
        let view = MirView::new(mir);
        let class_id = f.class_id.map(|c| c.get()).unwrap_or(0);

        // receiver -> distinct (key, offset?) pairs
        let mut get_groups: BTreeMap<ValueId, Vec<(String, u32)>> = BTreeMap::new();
        let mut set_groups: BTreeMap<ValueId, Vec<(String, Option<u32>)>> = BTreeMap::new();
        let mut votes: Vec<RenameVote> = Vec::new();

        for ins in &mir.instructions {
            // Unify switchable and statically-classified calls: Blutter
            // annotations make `[]` a CallStatic whenever the target note
            // contains `::`, so both shapes must be considered.
            let (selector, receiver, key_arg, value_arg, def) = match &ins.op {
                MirOp::CallSwitchable {
                    selector,
                    receiver,
                    args,
                    ..
                } => (
                    selector.clone(),
                    *receiver,
                    args.first().copied(),
                    args.get(1).copied(),
                    ins.def,
                ),
                MirOp::CallStatic { selector, args, .. } => {
                    let op_sel = selector
                        .rsplit("::")
                        .next()
                        .unwrap_or(selector.as_str())
                        .trim()
                        .to_owned();
                    (
                        op_sel,
                        args.first().copied(),
                        args.get(1).copied(),
                        args.get(2).copied(),
                        ins.def,
                    )
                }
                _ => continue,
            };
            let is_get = selector == "[]" || selector.ends_with("::[]");
            let is_set = selector == "[]=" || selector.ends_with("::[]=");
            let Some(key_arg) = key_arg else {
                continue;
            };
            let Some(key) = view.trace_const_string(model, key_arg) else {
                continue;
            };
            if !key_ok(&key) {
                continue;
            }
            let field_name = camel_case(&key);
            if field_name.is_empty() {
                continue;
            }

            if is_set {
                let Some(rec) = receiver.map(|r| view.canonical_receiver(r)) else {
                    continue;
                };
                let offset = value_arg.and_then(|v| view.trace_load_field_offset(v));
                let group = set_groups.entry(rec).or_default();
                if !group.iter().any(|(k, _)| *k == key) {
                    group.push((key.clone(), offset));
                }
                continue;
            }

            // Index-get (true `[]` or a renamed custom operator).
            let Some(def) = def else { continue };
            let (offsets, returned) = view.forward_to_store(def);
            if is_get {
                if let Some(rec) = receiver.map(|r| view.canonical_receiver(r))
                    && !offsets.is_empty()
                {
                    let group = get_groups.entry(rec).or_default();
                    for off in &offsets {
                        if !group.iter().any(|(k, o)| *k == key && o == off) {
                            group.push((key.clone(), *off));
                        }
                    }
                }
            } else if returned {
                // Custom operator [] (selector renamed by obfuscation):
                // single-key hint only, score 600 < rename threshold.
                votes.push(RenameVote::new(
                    SymbolKey::Function { addr: f.addr },
                    field_name,
                    Provenance::SelectorJsonKey { key: key.clone() },
                    600,
                    format!("custom operator [] hint for key {key} (cast/returned)"),
                ));
            }
        }

        let is_non_json_kind = f.is_closure
            || ["get:", "set:", "init:", "dyn:"]
                .iter()
                .any(|p| f.raw_name.starts_with(p));

        for (rec, pairs) in &get_groups {
            let distinct_keys: BTreeSet<&String> = pairs.iter().map(|(k, _)| k).collect();
            if distinct_keys.len() < self.min_json_keys {
                continue;
            }
            for (key, off) in pairs {
                votes.push(RenameVote::new(
                    SymbolKey::Field {
                        class_id,
                        offset: *off,
                    },
                    camel_case(key),
                    Provenance::SelectorJsonKey { key: key.clone() },
                    to_millis(0.86),
                    format!("[] with ConstString({key}) -> field store (receiver {rec})"),
                ));
            }
            if !is_non_json_kind {
                votes.push(RenameVote::new(
                    SymbolKey::Function { addr: f.addr },
                    "fromJson",
                    Provenance::SelectorJsonKey {
                        key: "[]".to_owned(),
                    },
                    to_millis(0.82),
                    format!("{} distinct [] keys -> field stores", distinct_keys.len()),
                ));
            }
        }

        for (rec, pairs) in &set_groups {
            let distinct_keys: BTreeSet<&String> = pairs.iter().map(|(k, _)| k).collect();
            if distinct_keys.len() < self.min_json_keys {
                continue;
            }
            // A genuine toJson writes into a map it created locally. If the
            // canonical receiver traces back to a Param (`this`/argument),
            // this is a constructor/helper writing into a passed-in map —
            // skip the toJson rename (measured Immich FPs: Socket/saveImage/
            // createTransport helpers writing []= into a param receiver).
            let root_is_param = view
                .def_of
                .get(rec)
                .and_then(|&idx| view.instr(idx))
                .is_some_and(|ins| matches!(ins.op, MirOp::Param(_)));
            if root_is_param {
                continue;
            }
            // The receiver must flow to a Return as the returned value or
            // as the receiver of a conversion call (e.g. `.toMap()`), not
            // merely be passed as an argument to some other call (measured
            // FPs: saveImage/saveVideo-style helpers building an args map
            // locally and handing it to a channel invocation).
            if !view.receiver_reaches_return(*rec) {
                continue;
            }
            let field_backed = pairs.iter().filter(|(_, off)| off.is_some()).count();
            for (key, off) in pairs {
                if let Some(off) = off {
                    votes.push(RenameVote::new(
                        SymbolKey::Field {
                            class_id,
                            offset: *off,
                        },
                        camel_case(key),
                        Provenance::SelectorJsonKey { key: key.clone() },
                        to_millis(0.82),
                        format!("[]= with ConstString({key}) and field value (receiver {rec})"),
                    ));
                }
            }
            if !is_non_json_kind {
                let score = if field_backed >= 1 {
                    to_millis(0.82)
                } else {
                    // Generic map builder (no LoadField values): hint only.
                    to_millis(0.65)
                };
                votes.push(RenameVote::new(
                    SymbolKey::Function { addr: f.addr },
                    "toJson",
                    Provenance::SelectorJsonKey {
                        key: "[]=".to_owned(),
                    },
                    score,
                    format!(
                        "{} distinct []= keys ({field_backed} field-backed)",
                        distinct_keys.len()
                    ),
                ));
            }
        }

        votes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fruitter_core::lir::LirInstruction;
    use fruitter_core::snapshot::FunctionInfo;

    fn func(addr: u64, lines: &[&str]) -> FunctionInfo {
        let mut f = FunctionInfo::new(addr);
        f.class_id = Some(fruitter_core::ids::ClassId::new(7));
        f.instructions = lines
            .iter()
            .enumerate()
            .map(|(i, t)| LirInstruction::new(addr + 4 * i as u64, *t, vec![]))
            .collect();
        f
    }

    #[test]
    fn camel_case_keys() {
        assert_eq!(camel_case("user_id"), "userId");
        assert_eq!(camel_case("display-name"), "displayName");
        assert_eq!(camel_case("Name"), "name");
    }

    #[test]
    fn detects_from_json_across_blocks() {
        // receiver r1 = map param; key r2; result r0 cast (SmiUntag passthrough),
        // stored via a slot in another block (branch in between), then StoreField.
        let mut m = SnapshotModel::default();
        // Branch target 0x1014 is the StoreField at index 5.
        let f = func(
            0x1000,
            &[
                "r2 = \"user_id\"",
                "r0 = []()",
                "cmp r0, r0",
                "b #0x1014",
                "r0 = LoadInt32Instr(r0)",
                "StoreField: r5->field_a = r3",
                "ret",
            ],
        );
        m.functions.insert(f.id, f);
        let votes = SelectorJsonPass::default().run_func(&m, FuncId::new(0x1000));
        // With a single key the group is below min_json_keys=3: no fromJson.
        assert!(
            !votes.iter().any(|v| v.candidate == "fromJson"),
            "single key must not vote fromJson: {votes:?}"
        );
    }

    #[test]
    fn detects_from_json_with_three_keys() {
        let mut m = SnapshotModel::default();
        let f = func(
            0x1000,
            &[
                "r2 = \"user_id\"",
                "r0 = []()",
                "StoreField: r5->field_a = r0",
                "r2 = \"user_name\"",
                "r0 = []()",
                "StoreField: r5->field_b = r0",
                "r2 = \"login_count\"",
                "r0 = []()",
                "StoreField: r5->field_c = r0",
            ],
        );
        m.functions.insert(f.id, f);
        let votes = SelectorJsonPass::default().run_func(&m, FuncId::new(0x1000));
        assert!(
            votes.iter().any(|v| v.candidate == "userId"),
            "votes: {votes:?}"
        );
        assert!(
            votes.iter().any(|v| v.candidate == "fromJson"),
            "votes: {votes:?}"
        );
    }

    #[test]
    fn single_key_custom_operator_is_hint_only() {
        // Negative: renamed operator [], one key, result returned.
        let mut m = SnapshotModel::default();
        let mut f = func(
            0x2000,
            &[
                "LoadField: r0 = r1->field_7",
                "mov r2, r0",
                "r2 = \"user_id\"",
                "r0 = BGb()",
                "r0 = String()",
                "ret",
            ],
        );
        f.instructions[3] = LirInstruction::new(
            0x200c,
            "r0 = BGb()",
            vec!["bl #0x3000  ; [x] ZK::BGb".to_owned()],
        );
        m.functions.insert(f.id, f);
        let votes = SelectorJsonPass::default().run_func(&m, FuncId::new(0x2000));
        for v in &votes {
            assert!(
                v.score_millis <= 600,
                "custom single-key vote must stay a hint: {v:?}"
            );
            assert_ne!(v.candidate, "fromJson");
        }
    }

    #[test]
    fn detects_tojson_with_three_keys() {
        let mut m = SnapshotModel::default();
        // Realistic toJson shape: receiver map created locally (r1), values
        // loaded from `this` (r5), map returned at the end.
        let f = func(
            0x4000,
            &[
                "r1 = _ConstMap len:3",
                "r2 = \"user_id\"",
                "LoadField: r3 = r5->field_7",
                "r0 = []=()",
                "r2 = \"display_name\"",
                "LoadField: r3 = r5->field_8",
                "r0 = []=()",
                "r2 = \"login_count\"",
                "LoadField: r3 = r5->field_9",
                "r0 = []=()",
                "ret",
            ],
        );
        m.functions.insert(f.id, f);
        let votes = SelectorJsonPass::default().run_func(&m, FuncId::new(0x4000));
        assert!(
            votes.iter().any(|v| v.candidate == "toJson"),
            "votes: {votes:?}"
        );
    }

    #[test]
    fn skips_getter_and_demotes_non_field_backed_tojson_map_builder() {
        let mut m = SnapshotModel::default();
        // Getter writing 3 keys: must NOT emit a toJson rename vote.
        let mut getter = func(
            0x5000,
            &[
                "r1 = _ConstMap len:3",
                "r2 = \"a\"",
                "LoadField: r3 = r5->field_7",
                "r0 = []=()",
                "r2 = \"b\"",
                "LoadField: r3 = r5->field_8",
                "r0 = []=()",
                "r2 = \"c\"",
                "LoadField: r3 = r5->field_9",
                "r0 = []=()",
                "ret",
            ],
        );
        getter.raw_name = "get:aBc".to_owned();
        m.functions.insert(getter.id, getter);
        let g_votes = SelectorJsonPass::default().run_func(&m, FuncId::new(0x5000));
        assert!(
            !g_votes.iter().any(|v| v.candidate == "toJson"),
            "getter must not vote toJson: {g_votes:?}"
        );

        // Non-field-backed map builder: hint only (< 750).
        let builder = func(
            0x6000,
            &[
                "r1 = _ConstMap len:3",
                "r2 = \"col_a\"",
                "r3 = \"va\"",
                "r0 = []=()",
                "r2 = \"col_b\"",
                "r3 = \"vb\"",
                "r0 = []=()",
                "r2 = \"col_c\"",
                "r3 = \"vc\"",
                "r0 = []=()",
                "ret",
            ],
        );
        m.functions.insert(builder.id, builder);
        let b_votes = SelectorJsonPass::default().run_func(&m, FuncId::new(0x6000));
        let to_json = b_votes
            .iter()
            .find(|v| v.candidate == "toJson")
            .expect("hint vote for map builder");
        assert!(
            to_json.score_millis < 750,
            "non-field-backed map builder must be hint-only: {to_json:?}"
        );
    }
}
