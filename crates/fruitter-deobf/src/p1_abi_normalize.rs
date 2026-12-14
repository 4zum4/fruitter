//! Stage B pass 1: Dart ABI normalization (fold Smi/Box/Unbox pairs and drop
//! boilerplate) on typed MIR.

use fruitter_core::ids::ValueId;
use fruitter_core::mir::{MirFunction, MirOp};
use std::collections::{BTreeMap, BTreeSet};

/// Phase U.2: collapse the inline THR bump-pointer fast path
/// (`add top,#size; cmp; store top; sub obj; store header_tags; store
/// payload`) into a single BoxDouble/BoxInt64/AllocObject definition.
/// Header cid comes from the folded header_tags constant (Phase T.1).
fn collapse_inline_alloc(instrs: &mut [fruitter_core::mir::MirInstr]) -> Vec<ValueId> {
    let mut collapsed: Vec<ValueId> = Vec::new();
    let mut def_at: BTreeMap<ValueId, usize> = BTreeMap::new();
    for (i, ins) in instrs.iter().enumerate() {
        if let Some(d) = ins.def {
            def_at.insert(d, i);
        }
    }
    let mut i = 0;
    while i < instrs.len() {
        let header = match &instrs[i].op {
            MirOp::StoreField {
                base,
                offset: u32::MAX,
                value,
            } => Some((*base, *value)),
            _ => None,
        };
        if let Some((obj, hv)) = header
            && let Some(&hi) = def_at.get(&hv)
            && let MirOp::ConstInt { value: c } = &instrs[hi].op
        {
            let cid = ((*c as u64) >> 12) & 0xFFFFF;
            // Payload store to the same object (or a phi/move alias of it
            // formed at the join) within the next few insns.
            let base_is_obj = |base: ValueId, instrs: &[fruitter_core::mir::MirInstr]| -> bool {
                let mut cur = base;
                for _ in 0..3 {
                    if cur == obj {
                        return true;
                    }
                    let Some(&di) = def_at.get(&cur) else {
                        return false;
                    };
                    cur = match &instrs[di].op {
                        MirOp::Move(src) => *src,
                        MirOp::Phi { incoming } => match incoming.iter().find(|(_, v)| *v == obj) {
                            Some((_, v)) => *v,
                            None => return false,
                        },
                        _ => return false,
                    };
                }
                cur == obj
            };
            let mut payload: Option<(usize, ValueId)> = None;
            for j in i + 1..=(i + 12).min(instrs.len().saturating_sub(1)) {
                if let MirOp::StoreField {
                    base,
                    offset,
                    value,
                } = &instrs[j].op
                    && (*offset == 7 || *offset == 8)
                    && base_is_obj(*base, instrs)
                {
                    payload = Some((j, *value));
                    break;
                }
            }
            // Guard: payload must be defined before the object value in
            // flat order (rejects phi-at-join payloads, whose definition
            // would not dominate the alloc site).
            let payload_ok = payload.is_some_and(
                |(_, pv)| matches!(def_at.get(&pv), Some(&pi) if Some(&pi) < def_at.get(&obj)),
            );
            if payload_ok && let (Some((pj, pv)), Some(&oi)) = (payload, def_at.get(&obj)) {
                let (new_op, new_uses) = match cid {
                    62 => (MirOp::BoxDouble(pv), vec![pv]),
                    61 => (MirOp::BoxInt64(pv), vec![pv]),
                    _ => (
                        MirOp::AllocObject {
                            class_id: Some(fruitter_core::ids::ClassId::new(cid)),
                            class_hint: String::new(),
                            type_args: String::new(),
                            fast_path_tlab: true,
                        },
                        Vec::new(),
                    ),
                };
                instrs[oi].op = new_op;
                instrs[oi].uses = new_uses;
                instrs[i].op = MirOp::Nop;
                instrs[i].uses = Vec::new();
                // Only BoxDouble/BoxInt64 carry the payload in their op;
                // for every other cid the payload store is the object's
                // first field initialization and must be kept (Plan v10
                // Phase X.2: silently deleting it dropped the field).
                if matches!(cid, 61 | 62) {
                    instrs[pj].op = MirOp::Nop;
                    instrs[pj].uses = Vec::new();
                }
                collapsed.push(obj);
            }
        }
        i += 1;
    }
    collapsed
}

/// Phase U.2 (completion): fold the THR bump-pointer diamond the alloc
/// collapse left behind. Pattern (matched conservatively, all required):
/// header block branches on the `top+size` compare to a fast block
/// (stores `top+size` back to THR+0x60) and a slow block (stub call);
/// both join at a block whose phi merges the fast object with the stub
/// result, and the join has exactly those two predecessors. The result:
/// header falls through to the fast block, the join phi is replaced by
/// the fast object value, the slow block and the THR skeleton
/// instructions (top/end loads, add, top store) become `Nop`s — the
/// allocation reads as a plain `boxDouble(...)`/`new C()` with no raw
/// bump-pointer scaffolding.
fn collapse_thr_diamonds(mir: &mut MirFunction, collapsed: &[ValueId]) {
    use fruitter_core::ids::BlockId;
    use fruitter_core::mir::{BranchCond, MirArg, MirTerminator};
    let succs_of = |t: &MirTerminator| -> Vec<BlockId> {
        match t {
            MirTerminator::Fallthrough(b) => vec![*b],
            MirTerminator::Branch {
                then, otherwise, ..
            } => vec![*then, *otherwise],
            _ => Vec::new(),
        }
    };
    fn rewrite_op(op: &mut MirOp, from: ValueId, to: ValueId) {
        use fruitter_core::mir::MirArg;
        let r = |v: &mut ValueId| {
            if *v == from {
                *v = to;
            }
        };
        match op {
            MirOp::Phi { incoming } => {
                for (_, v) in incoming.iter_mut() {
                    r(v);
                }
            }
            MirOp::Move(v)
            | MirOp::DecompressPointer(v)
            | MirOp::LoadClassId(v)
            | MirOp::SmiTag(v)
            | MirOp::SmiUntag(v)
            | MirOp::BoxInt64(v)
            | MirOp::UnboxInt64(v)
            | MirOp::BoxDouble(v)
            | MirOp::UnboxDouble(v)
            | MirOp::IndirectCall(v) => r(v),
            MirOp::LocalStore { value, .. } => r(value),
            MirOp::StoreStaticField { value, .. } => r(value),
            MirOp::Arithmetic { args, .. } => {
                for a in args.iter_mut() {
                    if let MirArg::Val(v) = a {
                        r(v);
                    }
                }
            }
            MirOp::LoadField { base, .. } => r(base),
            MirOp::StoreField { base, value, .. } => {
                r(base);
                r(value);
            }
            MirOp::ArrayLoad { base, index } => {
                r(base);
                r(index);
            }
            MirOp::ArrayStore { base, index, value } => {
                r(base);
                r(index);
                r(value);
            }
            MirOp::CallStatic { args, .. } => {
                for a in args.iter_mut() {
                    r(a);
                }
            }
            MirOp::CallDispatchTable { receiver, args, .. }
            | MirOp::CallSwitchable { receiver, args, .. } => {
                if let Some(rec) = receiver {
                    r(rec);
                }
                for a in args.iter_mut() {
                    r(a);
                }
            }
            MirOp::CallClosure { closure, args } => {
                r(closure);
                for a in args.iter_mut() {
                    r(a);
                }
            }
            MirOp::Compare { lhs, rhs } => {
                r(lhs);
                r(rhs);
            }
            MirOp::Return(Some(v)) => r(v),
            _ => {}
        }
    }
    fn rewrite_instrs(instrs: &mut [fruitter_core::mir::MirInstr], from: ValueId, to: ValueId) {
        for ins in instrs.iter_mut() {
            for u in ins.uses.iter_mut() {
                if *u == from {
                    *u = to;
                }
            }
            rewrite_op(&mut ins.op, from, to);
        }
    }

    for &obj in collapsed {
        // Fast block: contains the collapsed object definition.
        let Some(fast) = mir
            .blocks
            .iter()
            .find(|(_, b)| b.instructions.iter().any(|i| i.def == Some(obj)))
            .map(|(id, _)| *id)
        else {
            continue;
        };
        let join = match mir.blocks.get(&fast).map(|b| b.terminator.clone()) {
            Some(MirTerminator::Fallthrough(j)) => j,
            _ => continue,
        };
        if fast == join {
            continue;
        }
        // Join phi merging (fast, obj) with exactly one slow incoming.
        let Some(join_block) = mir.blocks.get(&join) else {
            continue;
        };
        let Some(phi_pos) = join_block.phis.iter().position(|p| {
            p.incoming.len() == 2
                && p.incoming
                    .iter()
                    .any(|(pred, v)| *pred == fast && *v == obj)
        }) else {
            continue;
        };
        let phi = join_block.phis[phi_pos].clone();
        let slow = match phi
            .incoming
            .iter()
            .find(|(pred, _)| *pred != fast)
            .map(|(p, _)| *p)
        {
            Some(s) => s,
            None => continue,
        };
        // Predecessors: join <- {fast, slow}; fast <- {header}.
        let mut preds: BTreeMap<BlockId, Vec<BlockId>> = BTreeMap::new();
        for (id, b) in &mir.blocks {
            for s in succs_of(&b.terminator) {
                preds.entry(s).or_default().push(*id);
            }
        }
        let mut join_preds = preds.get(&join).cloned().unwrap_or_default();
        join_preds.sort();
        join_preds.dedup();
        if join_preds != {
            let mut v = vec![fast, slow];
            v.sort();
            v
        } {
            continue;
        }
        let fast_preds = preds.get(&fast).cloned().unwrap_or_default();
        if fast_preds.len() != 1 {
            continue;
        }
        let header = fast_preds[0];
        if header == fast || header == slow || header == join {
            continue;
        }
        let header_term = match mir.blocks.get(&header).map(|b| &b.terminator) {
            Some(
                t @ MirTerminator::Branch {
                    then, otherwise, ..
                },
            ) if {
                let mut s = vec![*then, *otherwise];
                s.sort();
                s == {
                    let mut v = vec![fast, slow];
                    v.sort();
                    v
                }
            } =>
            {
                t.clone()
            }
            _ => continue,
        };
        let _ = header_term;
        // Slow block must contain a stub/allocation call.
        let slow_has_call = mir.blocks.get(&slow).is_some_and(|b| {
            b.instructions.iter().any(|i| {
                matches!(
                    i.op,
                    MirOp::CallStatic { .. }
                        | MirOp::CallSwitchable { .. }
                        | MirOp::CallDispatchTable { .. }
                        | MirOp::CallRuntimeStub { .. }
                        | MirOp::AllocObject { .. }
                        | MirOp::IndirectCall(_)
                )
            })
        });
        if !slow_has_call {
            continue;
        }
        // THR param value (X26) and skeleton: top load (THR+0x60) and
        // `add(top, #size)` in the header, top store (THR+0x60) in fast.
        let thr = mir.instructions.iter().find_map(|i| match &i.op {
            MirOp::Param(slot) => {
                let is_thr = matches!(slot, fruitter_core::lir::RegOrSlot::Reg(26))
                    || matches!(slot, fruitter_core::lir::RegOrSlot::Named(n) if &*fruitter_core::lir::named_str(*n) == "thr");
                if is_thr {
                    i.def
                } else {
                    None
                }
            }
            _ => None,
        });
        let Some(thr) = thr else { continue };
        let in_block = |mir: &MirFunction, bid: BlockId, pred: &dyn Fn(&MirOp) -> bool| {
            mir.blocks
                .get(&bid)
                .and_then(|b| b.instructions.iter().find(|i| pred(&i.op)))
                .map(|i| (i.id, i.def))
        };
        let top_load = in_block(
            mir,
            header,
            &|op| matches!(op, MirOp::LoadField { base, offset: 0x60 } if *base == thr),
        );
        let end_load = in_block(
            mir,
            header,
            &|op| matches!(op, MirOp::LoadField { base, offset: 0x68 } if *base == thr),
        );
        let (Some((top_id, Some(top_def))), Some((end_id, Some(end_def)))) = (top_load, end_load)
        else {
            // End load is part of the canonical pattern; require both.
            continue;
        };
        let add_ins = mir
            .blocks
            .get(&header)
            .and_then(|b| {
                b.instructions.iter().find(|i| {
                    matches!(&i.op, MirOp::Arithmetic { op, args } if op.as_str() == "add" && args.iter().any(|a| matches!(a, MirArg::Val(v) if *v == top_def)))
                })
            })
            .map(|i| (i.id, i.def));
        let Some((add_id, Some(add_def))) = add_ins else {
            continue;
        };
        let store_ins = in_block(
            mir,
            fast,
            &|op| matches!(op, MirOp::StoreField { base, offset: 0x60, value } if *base == thr && *value == add_def),
        );
        let Some((store_id, _)) = store_ins else {
            continue;
        };

        // --- Safety guards (pre-flight, nothing mutated yet). ---
        // The slow block must feed ONLY the join, and neither the THR
        // skeleton values (top/end/add — often loop-carried through
        // phis in real alloc loops) nor the slow stub result may be
        // referenced anywhere else (other phis, terminators, instrs).
        let slow_term_ok = matches!(
            mir.blocks.get(&slow).map(|b| &b.terminator),
            Some(MirTerminator::Fallthrough(j)) if *j == join
        );
        // Any OTHER join phi with a slow incoming would keep a dangling
        // predecessor edge once the slow block is removed.
        let join_other_phi_from_slow = mir.blocks.get(&join).is_some_and(|b| {
            b.phis
                .iter()
                .enumerate()
                .any(|(pi, p)| pi != phi_pos && p.incoming.iter().any(|(pred, _)| *pred == slow))
        });
        if join_other_phi_from_slow {
            if std::env::var_os("FRUITTER_THR_DEBUG").is_some() {
                eprintln!("[thr-fold] skip obj={obj:?} join has other phis from slow block");
            }
            continue;
        }
        let slow_preds = preds.get(&slow).cloned().unwrap_or_default();
        if !slow_term_ok || slow_preds != vec![header] {
            if std::env::var_os("FRUITTER_THR_DEBUG").is_some() {
                eprintln!(
                    "[thr-fold] skip obj={obj:?} slow_term_ok={slow_term_ok} slow_preds={slow_preds:?} header={header:?}"
                );
            }
            continue;
        }
        let slow_ids_pre: BTreeSet<usize> = mir
            .blocks
            .get(&slow)
            .map(|b| b.instructions.iter().map(|i| i.id).collect())
            .unwrap_or_default();
        let slow_defs: Vec<ValueId> = mir
            .blocks
            .get(&slow)
            .map(|b| {
                b.instructions
                    .iter()
                    .filter_map(|i| i.def)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let mut guarded: Vec<ValueId> = vec![top_def, end_def, add_def];
        guarded.extend(slow_defs.iter().copied());
        // The diamond's own skeleton instructions legitimately reference
        // top/end/add (add reads top, compare reads end+add, store
        // writes add back) — they are part of the fold, not "elsewhere".
        // Excluding them here is essential: without it every canonical
        // diamond self-aborts (dead transform). Loop-carried uses via
        // phis / terminators / any other instruction still abort below.
        let mut skeleton_ids: BTreeSet<usize> =
            [top_id, end_id, add_id, store_id].into_iter().collect();
        // The join phi itself (as a flat instruction) legitimately
        // references the slow result — it is the phi being removed.
        if let Some(jb) = mir.blocks.get(&join) {
            for ins in &jb.instructions {
                if ins.def == Some(phi.def) && matches!(ins.op, MirOp::Phi { .. }) {
                    skeleton_ids.insert(ins.id);
                }
            }
        }
        if let Some(hb) = mir.blocks.get(&header) {
            for ins in &hb.instructions {
                if let MirOp::Compare { lhs, rhs } = &ins.op
                    && (*lhs == top_def
                        || *lhs == end_def
                        || *lhs == add_def
                        || *rhs == top_def
                        || *rhs == end_def
                        || *rhs == add_def)
                {
                    skeleton_ids.insert(ins.id);
                }
            }
        }
        let mut referenced_elsewhere = false;
        'scan: for def in &guarded {
            for ins in &mir.instructions {
                if slow_ids_pre.contains(&ins.id) || skeleton_ids.contains(&ins.id) {
                    continue;
                }
                if ins.uses.contains(def) {
                    if std::env::var_os("FRUITTER_THR_DEBUG").is_some() {
                        eprintln!(
                            "[thr-fold] skip obj={obj:?} def={def:?} used by instr id={} op={:?}",
                            ins.id, ins.op
                        );
                    }
                    referenced_elsewhere = true;
                    break 'scan;
                }
            }
            for (bid, block) in &mir.blocks {
                for (pi, p) in block.phis.iter().enumerate() {
                    if *bid == join && pi == phi_pos {
                        continue; // the phi being removed
                    }
                    if p.incoming.iter().any(|(_, v)| v == def) {
                        if std::env::var_os("FRUITTER_THR_DEBUG").is_some() {
                            eprintln!(
                                "[thr-fold] skip obj={obj:?} def={def:?} used by phi in block {bid:?}: {p:?}"
                            );
                        }
                        referenced_elsewhere = true;
                        break 'scan;
                    }
                }
                if *bid != header
                    && let MirTerminator::Branch { cond, .. } = &block.terminator
                {
                    let cond_refs = match cond {
                        BranchCond::Cmp { lhs, rhs, .. } => {
                            matches!(lhs, MirArg::Val(v) if v == def)
                                || matches!(rhs, MirArg::Val(v) if v == def)
                        }
                        BranchCond::Zero(v) | BranchCond::NonZero(v) => {
                            matches!(v, MirArg::Val(x) if x == def)
                        }
                        BranchCond::BitZero { val, .. } | BranchCond::BitNonZero { val, .. } => {
                            matches!(val, MirArg::Val(x) if x == def)
                        }
                        BranchCond::Unknown(_) => false,
                    };
                    if cond_refs {
                        if std::env::var_os("FRUITTER_THR_DEBUG").is_some() {
                            eprintln!(
                                "[thr-fold] skip obj={obj:?} def={def:?} used by terminator of block {bid:?}"
                            );
                        }
                        referenced_elsewhere = true;
                        break 'scan;
                    }
                }
            }
        }
        if referenced_elsewhere {
            continue;
        }

        // --- Apply the fold. ---
        // 1. Join phi uses -> fast object value (flat, blocks, phis, conds).
        rewrite_instrs(&mut mir.instructions, phi.def, obj);
        for block in mir.blocks.values_mut() {
            rewrite_instrs(&mut block.instructions, phi.def, obj);
            for p in block.phis.iter_mut() {
                for (_, v) in p.incoming.iter_mut() {
                    if *v == phi.def {
                        *v = obj;
                    }
                }
            }
            if let MirTerminator::Branch { cond, .. } = &mut block.terminator {
                match cond {
                    BranchCond::Cmp { lhs, rhs, .. } => {
                        for a in [lhs, rhs] {
                            if let MirArg::Val(v) = a
                                && *v == phi.def
                            {
                                *v = obj;
                            }
                        }
                    }
                    BranchCond::Zero(v) | BranchCond::NonZero(v) => {
                        if let MirArg::Val(x) = v
                            && *x == phi.def
                        {
                            *x = obj;
                        }
                    }
                    BranchCond::BitZero { val, .. } | BranchCond::BitNonZero { val, .. } => {
                        if let MirArg::Val(x) = val
                            && *x == phi.def
                        {
                            *x = obj;
                        }
                    }
                    BranchCond::Unknown(_) => {}
                }
            }
        }
        // 2. Drop the join phi.
        if let Some(jb) = mir.blocks.get_mut(&join)
            && phi_pos < jb.phis.len()
        {
            jb.phis.remove(phi_pos);
        }
        // 3. Header falls through to the fast block.
        if let Some(hb) = mir.blocks.get_mut(&header) {
            hb.terminator = MirTerminator::Fallthrough(fast);
        }
        // 4. Nop the skeleton + slow-block instructions; drop slow block.
        let slow_ids: BTreeSet<usize> = mir
            .blocks
            .get(&slow)
            .map(|b| b.instructions.iter().map(|i| i.id).collect())
            .unwrap_or_default();
        let mut nop_ids: BTreeSet<usize> = slow_ids;
        nop_ids.insert(top_id);
        nop_ids.insert(end_id);
        nop_ids.insert(add_id);
        nop_ids.insert(store_id);
        // The compare instruction feeding the old branch condition.
        if let Some(hb) = mir.blocks.get(&header) {
            for ins in &hb.instructions {
                if let MirOp::Compare { lhs, rhs } = &ins.op
                    && (*lhs == top_def
                        || *lhs == end_def
                        || *lhs == add_def
                        || *rhs == top_def
                        || *rhs == end_def
                        || *rhs == add_def)
                {
                    nop_ids.insert(ins.id);
                }
            }
        }
        mir.blocks.remove(&slow);
        for ins in mir.instructions.iter_mut() {
            if nop_ids.contains(&ins.id) {
                ins.op = MirOp::Nop;
                ins.uses = Vec::new();
                ins.def = None;
            }
        }
        for block in mir.blocks.values_mut() {
            for ins in block.instructions.iter_mut() {
                if nop_ids.contains(&ins.id) {
                    ins.op = MirOp::Nop;
                    ins.uses = Vec::new();
                    ins.def = None;
                }
            }
        }
    }
}

/// Phase U.3: SSA copy propagation for pure `Move`s. Rewrites every use
/// (instr uses, op operands, phi incoming, branch conditions) of a Move
/// def to its (transitively resolved) source; dead Moves/Consts are
/// then dropped by the removal sweep in `normalize`.
fn copy_propagate(mir: &mut MirFunction) {
    use fruitter_core::mir::MirArg;
    let mut rename: BTreeMap<ValueId, ValueId> = BTreeMap::new();
    let resolve0 = |v: ValueId, rename: &BTreeMap<ValueId, ValueId>| -> ValueId {
        let mut r = v;
        while let Some(&n) = rename.get(&r) {
            r = n;
        }
        r
    };
    for ins in &mir.instructions {
        if let MirOp::Move(src) = &ins.op
            && let Some(d) = ins.def
        {
            let root = resolve0(*src, &rename);
            if root != d {
                rename.insert(d, root);
            }
        }
    }
    if rename.is_empty() {
        return;
    }
    let resolve = |v: ValueId| resolve0(v, &rename);
    fn rewrite_op(op: &mut MirOp, rename: &BTreeMap<ValueId, ValueId>) {
        let r = |v: &mut ValueId| {
            let mut x = *v;
            while let Some(&n) = rename.get(&x) {
                x = n;
            }
            *v = x;
        };
        match op {
            MirOp::Phi { incoming } => {
                for (_, v) in incoming.iter_mut() {
                    r(v);
                }
            }
            MirOp::Move(v)
            | MirOp::DecompressPointer(v)
            | MirOp::LoadClassId(v)
            | MirOp::SmiTag(v)
            | MirOp::SmiUntag(v)
            | MirOp::BoxInt64(v)
            | MirOp::UnboxInt64(v)
            | MirOp::BoxDouble(v)
            | MirOp::UnboxDouble(v)
            | MirOp::IndirectCall(v) => r(v),
            MirOp::LocalStore { value, .. } => r(value),
            MirOp::StoreStaticField { value, .. } => r(value),
            MirOp::Arithmetic { args, .. } => {
                for a in args.iter_mut() {
                    if let MirArg::Val(v) = a {
                        r(v);
                    }
                }
            }
            MirOp::LoadField { base, .. } => r(base),
            MirOp::StoreField { base, value, .. } => {
                r(base);
                r(value);
            }
            MirOp::ArrayLoad { base, index } => {
                r(base);
                r(index);
            }
            MirOp::ArrayStore { base, index, value } => {
                r(base);
                r(index);
                r(value);
            }
            MirOp::CallStatic { args, .. } => {
                for a in args.iter_mut() {
                    r(a);
                }
            }
            MirOp::CallDispatchTable { receiver, args, .. } => {
                if let Some(rec) = receiver {
                    r(rec);
                }
                for a in args.iter_mut() {
                    r(a);
                }
            }
            MirOp::CallSwitchable { receiver, args, .. } => {
                if let Some(rec) = receiver {
                    r(rec);
                }
                for a in args.iter_mut() {
                    r(a);
                }
            }
            MirOp::CallClosure { closure, args } => {
                r(closure);
                for a in args.iter_mut() {
                    r(a);
                }
            }
            MirOp::Compare { lhs, rhs } => {
                r(lhs);
                r(rhs);
            }
            MirOp::Return(Some(v)) => r(v),
            _ => {}
        }
    }
    let apply = |instrs: &mut [fruitter_core::mir::MirInstr]| {
        for ins in instrs.iter_mut() {
            for u in ins.uses.iter_mut() {
                *u = resolve(*u);
            }
            rewrite_op(&mut ins.op, &rename);
        }
    };
    apply(&mut mir.instructions);
    for block in mir.blocks.values_mut() {
        for phi in block.phis.iter_mut() {
            for (_, v) in phi.incoming.iter_mut() {
                *v = resolve(*v);
            }
        }
        apply(&mut block.instructions);
        if let fruitter_core::mir::MirTerminator::Branch { cond, .. } = &mut block.terminator {
            use fruitter_core::mir::BranchCond;
            let arg = |a: &mut MirArg| {
                if let MirArg::Val(v) = a {
                    *v = resolve(*v);
                }
            };
            match cond {
                BranchCond::Cmp { lhs, rhs, .. } => {
                    arg(lhs);
                    arg(rhs);
                }
                BranchCond::Zero(v) | BranchCond::NonZero(v) => arg(v),
                BranchCond::BitZero { val, .. } | BranchCond::BitNonZero { val, .. } => arg(val),
                BranchCond::Unknown(_) => {}
            }
        }
    }
}

/// Count ValueId operands carried in op fields whose definition is a
/// ConstInt (entry constants materialized from immediates/xzr are not
/// in `uses` lists; other operands already are, and double-counting
/// them would break sole-use detection).
fn collect_op_operands(
    op: &MirOp,
    counts: &mut BTreeMap<ValueId, usize>,
    instrs: &[fruitter_core::mir::MirInstr],
    def_at: &BTreeMap<ValueId, usize>,
) {
    use fruitter_core::mir::MirArg;
    let mut bump = |v: ValueId| {
        if matches!(def_at.get(&v).and_then(|&i| instrs.get(i)), Some(ins) if matches!(ins.op, MirOp::ConstInt { .. }))
        {
            *counts.entry(v).or_default() += 1;
        }
    };
    match op {
        MirOp::Phi { incoming } => {
            for (_, v) in incoming {
                bump(*v);
            }
        }
        MirOp::DecompressPointer(v)
        | MirOp::LoadClassId(v)
        | MirOp::SmiTag(v)
        | MirOp::SmiUntag(v)
        | MirOp::BoxInt64(v)
        | MirOp::UnboxInt64(v)
        | MirOp::BoxDouble(v)
        | MirOp::UnboxDouble(v)
        | MirOp::IndirectCall(v)
        | MirOp::Move(v) => bump(*v),
        MirOp::LocalStore { value, .. } => bump(*value),
        MirOp::StoreStaticField { value, .. } => bump(*value),
        MirOp::Arithmetic { args, .. } => {
            for a in args {
                if let MirArg::Val(v) = a {
                    bump(*v);
                }
            }
        }
        MirOp::LoadField { base, .. } => bump(*base),
        MirOp::StoreField { base, value, .. } => {
            bump(*base);
            bump(*value);
        }
        MirOp::ArrayLoad { base, index } => {
            bump(*base);
            bump(*index);
        }
        MirOp::ArrayStore { base, index, value } => {
            bump(*base);
            bump(*index);
            bump(*value);
        }
        MirOp::CallStatic { args, .. } => {
            for a in args {
                bump(*a);
            }
        }
        MirOp::CallDispatchTable { receiver, args, .. }
        | MirOp::CallSwitchable { receiver, args, .. } => {
            if let Some(r) = receiver {
                bump(*r);
            }
            for a in args {
                bump(*a);
            }
        }
        MirOp::CallClosure { closure, args } => {
            bump(*closure);
            for a in args {
                bump(*a);
            }
        }
        MirOp::Compare { lhs, rhs } => {
            bump(*lhs);
            bump(*rhs);
        }
        MirOp::Return(Some(v)) => bump(*v),
        _ => {}
    }
}

pub fn normalize(mir: &mut MirFunction) -> usize {
    // Phase Q mem2reg: FP-relative stack slots are already SSA variables
    // (store def = slot value, load use = reaching slot value), so promote
    // LocalLoad/LocalStore to plain Moves and drop `slot[..]` text from HIR.
    fn promote(ins: &mut fruitter_core::mir::MirInstr) {
        match &ins.op {
            MirOp::LocalLoad { .. } => {
                if let Some(v) = ins.uses.first().copied() {
                    ins.op = MirOp::Move(v);
                }
            }
            MirOp::LocalStore { value, .. } => {
                let v = *value;
                ins.op = MirOp::Move(v);
            }
            _ => {}
        }
    }
    for ins in &mut mir.instructions {
        promote(ins);
    }
    for block in mir.blocks.values_mut() {
        for ins in &mut block.instructions {
            promote(ins);
        }
    }
    // Phase U.2 alloc collapse, then U.3 copy propagation. Collapse runs
    // on the flat list (global def lookup), then block instrs are
    // refreshed from flat by id so both views stay identical.
    let collapsed = collapse_inline_alloc(&mut mir.instructions);
    copy_propagate(mir);
    {
        let by_id: BTreeMap<usize, (MirOp, Vec<ValueId>)> = mir
            .instructions
            .iter()
            .map(|i| (i.id, (i.op.clone(), i.uses.clone())))
            .collect();
        for block in mir.blocks.values_mut() {
            for ins in &mut block.instructions {
                if let Some((op, uses)) = by_id.get(&ins.id) {
                    ins.op = op.clone();
                    ins.uses = uses.clone();
                }
            }
        }
    }
    // Phase U.2 completion: fold the THR fast/slow diamond around each
    // collapsed allocation (blocks structurally; flat Nops removed by
    // the sweep below).
    collapse_thr_diamonds(mir, &collapsed);

    // Plan v11 Phase B: fixpoint dead pure-op sweep. Each round
    // recomputes `use_counts` (instruction `uses`, op-field operands
    // via `collect_op_operands`, phi incoming values and BranchCond
    // operands) and drops pure, side-effect-free definitions nobody
    // reads. Iterating to a fixpoint (bounded at 4 rounds) removes
    // whole dead chains — e.g. the GDT prologue
    // `header_tags` load -> `ubfx(..., 12)` -> `+ offset` whose result
    // is never consumed once the dispatch load is gone — while a
    // definition with any remaining use survives every round.
    let mut total_removed = 0usize;
    for _round in 0..4 {
        let mut def_at: BTreeMap<ValueId, usize> = BTreeMap::new();
        for (i, ins) in mir.instructions.iter().enumerate() {
            if let Some(d) = ins.def {
                def_at.insert(d, i);
            }
        }

        // Never remove a definition that is still used elsewhere (its SSA value
        // would dangle and fail dominance verification).
        let mut use_counts: BTreeMap<ValueId, usize> = BTreeMap::new();
        for ins in &mir.instructions {
            for u in &ins.uses {
                *use_counts.entry(*u).or_default() += 1;
            }
            // Materialized entry constants (from xzr/immediates via resolve())
            // appear only in op fields, not in `uses` - count those too or
            // the removal sweep would delete live constants.
            collect_op_operands(&ins.op, &mut use_counts, &mir.instructions, &def_at);
        }
        // Phi incoming (block.phis) and BranchCond operands are real uses that
        // must keep their definitions alive through the removal sweep.
        {
            use fruitter_core::mir::{BranchCond, MirArg};
            for block in mir.blocks.values() {
                for phi in &block.phis {
                    for (_, v) in &phi.incoming {
                        *use_counts.entry(*v).or_default() += 1;
                    }
                }
                if let fruitter_core::mir::MirTerminator::Branch { cond, .. } = &block.terminator {
                    let mut bump = |a: &MirArg| {
                        if let MirArg::Val(v) = a {
                            *use_counts.entry(*v).or_default() += 1;
                        }
                    };
                    match cond {
                        BranchCond::Cmp { lhs, rhs, .. } => {
                            bump(lhs);
                            bump(rhs);
                        }
                        BranchCond::Zero(v) | BranchCond::NonZero(v) => bump(v),
                        BranchCond::BitZero { val, .. } | BranchCond::BitNonZero { val, .. } => {
                            bump(val)
                        }
                        BranchCond::Unknown(_) => {}
                    }
                }
            }
        }
        let def_unused = |ins: &fruitter_core::mir::MirInstr| -> bool {
            ins.def
                .is_none_or(|d| use_counts.get(&d).copied().unwrap_or(0) == 0)
        };

        let mut remove: BTreeSet<usize> = BTreeSet::new();
        for (i, ins) in mir.instructions.iter().enumerate() {
            match &ins.op {
                MirOp::SmiUntag(v) | MirOp::UnboxInt64(v) | MirOp::UnboxDouble(v) => {
                    if let Some(def_idx) = def_at.get(v) {
                        let producer = &mir.instructions[*def_idx].op;
                        let matches = matches!(
                            (producer, &ins.op),
                            (MirOp::SmiTag(_), MirOp::SmiUntag(_))
                                | (MirOp::BoxInt64(_), MirOp::UnboxInt64(_))
                                | (MirOp::BoxDouble(_), MirOp::UnboxDouble(_))
                        );
                        let producer_def = mir.instructions[*def_idx].def;
                        let producer_sole_use = producer_def
                            .is_some_and(|d| use_counts.get(&d).copied().unwrap_or(0) == 1);
                        if matches && producer_sole_use && def_unused(ins) {
                            remove.insert(i);
                            remove.insert(*def_idx);
                        }
                    }
                }
                // Pure, side-effect-free ops whose definition is dead.
                // `LoadField` is restricted to the `u32::MAX` header_tags
                // sentinel (the GDT-prologue load): a plain header read with
                // no surviving use. Real field loads are never swept here.
                MirOp::Nop
                | MirOp::Move(_)
                | MirOp::ConstInt { .. }
                | MirOp::Arithmetic { .. }
                | MirOp::LoadClassId(_)
                | MirOp::LoadField {
                    offset: u32::MAX, ..
                } if def_unused(ins) => {
                    remove.insert(i);
                }
                _ => {}
            }
        }
        if remove.is_empty() {
            break;
        }

        let before = mir.instructions.len();
        let removed_ids: BTreeSet<usize> = remove
            .iter()
            .filter_map(|i| mir.instructions.get(*i))
            .map(|ins| ins.id)
            .collect();
        let mut kept: Vec<_> = mir
            .instructions
            .iter()
            .enumerate()
            .filter(|(i, _)| !remove.contains(i))
            .map(|(_, ins)| ins.clone())
            .collect();
        let mut id_map: BTreeMap<usize, usize> = BTreeMap::new();
        for (i, ins) in kept.iter_mut().enumerate() {
            id_map.insert(ins.id, i);
            ins.id = i;
        }
        mir.instructions = kept;
        // Keep block-structured MIR in sync (drop removed, renumber kept).
        for block in mir.blocks.values_mut() {
            block
                .instructions
                .retain(|ins| !removed_ids.contains(&ins.id) && id_map.contains_key(&ins.id));
            for ins in &mut block.instructions {
                if let Some(new_id) = id_map.get(&ins.id) {
                    ins.id = *new_id;
                }
            }
        }
        total_removed += before - mir.instructions.len();
    }
    total_removed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::p3_type_inference::mk_test_mir;

    #[test]
    fn thr_diamond_collapses_to_box_double() {
        // Regression (guard self-abort): the safety scan in
        // `collapse_thr_diamonds` must exclude the diamond's own
        // skeleton instructions (add/compare/store legitimately use
        // top/end/add), otherwise every canonical diamond aborts and
        // the transform is dead code. Hand-built `0x20baf4`-shape MIR:
        // header branches on the THR bump compare to fast (store top,
        // sub obj, header_tags, payload) / slow (stub call) arms that
        // join at a phi.
        use fruitter_core::ids::{BlockId, FuncId};
        use fruitter_core::lir::RegOrSlot;
        use fruitter_core::mir::{
            BranchCond, MirArg, MirBlock, MirInstr, MirOp, MirPhi, MirTerminator,
        };
        use fruitter_core::types::DartType;
        let v = ValueId::new;
        let (thr, pv, top, end, add, _cmp, obj, hv, stubres, phi) =
            (v(0), v(1), v(2), v(3), v(4), v(5), v(6), v(7), v(8), v(9));
        let mk = |id: usize, op: MirOp, def: Option<ValueId>, uses: Vec<ValueId>| -> MirInstr {
            MirInstr {
                id,
                addr: Some(0x1000 + id as u64 * 4),
                op,
                def,
                uses,
                ty: DartType::bottom(),
                repr: Default::default(),
            }
        };
        let entry = vec![
            mk(0, MirOp::Param(RegOrSlot::Reg(26)), Some(thr), vec![]),
            mk(1, MirOp::ConstDouble { bits: 0 }, Some(pv), vec![]),
        ];
        let header = vec![
            mk(
                2,
                MirOp::LoadField {
                    base: thr,
                    offset: 0x60,
                },
                Some(top),
                vec![thr],
            ),
            mk(
                3,
                MirOp::LoadField {
                    base: thr,
                    offset: 0x68,
                },
                Some(end),
                vec![thr],
            ),
            mk(
                4,
                MirOp::Arithmetic {
                    op: "add".into(),
                    args: vec![MirArg::Val(top), MirArg::Imm(16)],
                },
                Some(add),
                vec![top],
            ),
            mk(
                5,
                MirOp::Compare { lhs: end, rhs: add },
                Some(_cmp),
                vec![end, add],
            ),
        ];
        let fast = vec![
            mk(
                6,
                MirOp::StoreField {
                    base: thr,
                    offset: 0x60,
                    value: add,
                },
                None,
                vec![thr, add],
            ),
            mk(
                7,
                MirOp::Arithmetic {
                    op: "sub".into(),
                    args: vec![MirArg::Val(add), MirArg::Imm(15)],
                },
                Some(obj),
                vec![add],
            ),
            mk(8, MirOp::ConstInt { value: 254300 }, Some(hv), vec![]),
            mk(
                9,
                MirOp::StoreField {
                    base: obj,
                    offset: u32::MAX,
                    value: hv,
                },
                None,
                vec![obj, hv],
            ),
            mk(
                10,
                MirOp::StoreField {
                    base: obj,
                    offset: 7,
                    value: pv,
                },
                None,
                vec![obj, pv],
            ),
        ];
        let slow = vec![mk(
            11,
            MirOp::CallStatic {
                target: None,
                selector: "AllocateDoubleStub".to_owned(),
                args: vec![],
            },
            Some(stubres),
            vec![],
        )];
        let join_instrs = vec![mk(12, MirOp::Return(Some(phi)), None, vec![phi])];
        let (b_entry, b_header, b_fast, b_slow, b_join) = (
            BlockId::new(0),
            BlockId::new(1),
            BlockId::new(2),
            BlockId::new(3),
            BlockId::new(4),
        );
        let mut blocks: BTreeMap<BlockId, MirBlock> = BTreeMap::new();
        let mut flat: Vec<MirInstr> = Vec::new();
        for (bid, instrs, terminator, phis) in [
            (b_entry, entry, MirTerminator::Fallthrough(b_header), vec![]),
            (
                b_header,
                header,
                MirTerminator::Branch {
                    cond: BranchCond::Unknown(String::new()),
                    then: b_slow,
                    otherwise: b_fast,
                },
                vec![],
            ),
            (b_fast, fast, MirTerminator::Fallthrough(b_join), vec![]),
            (
                b_slow,
                slow.clone(),
                MirTerminator::Fallthrough(b_join),
                vec![],
            ),
            (
                b_join,
                join_instrs,
                MirTerminator::Return,
                vec![MirPhi {
                    def: phi,
                    var: "p".to_owned(),
                    incoming: vec![(b_fast, obj), (b_slow, stubres)],
                }],
            ),
        ] {
            flat.extend(instrs.iter().cloned());
            blocks.insert(
                bid,
                MirBlock {
                    id: bid,
                    phis,
                    instructions: instrs,
                    terminator,
                },
            );
        }
        let _ = &slow;
        let mut mir = MirFunction {
            func_id: FuncId::new(0x1000),
            addr: 0x1000,
            name: "f".to_owned(),
            entry: b_entry,
            params: vec![(thr, RegOrSlot::Reg(26))],
            blocks,
            instructions: flat,
            value_info: BTreeMap::new(),
            owner_class_id: None,
            this_value: None,
            opaque_count: 0,
            unresolved_reg_count: 0,
        };
        normalize(&mut mir);
        assert!(
            !mir.blocks.contains_key(&b_slow),
            "slow stub block must be folded away: {:?}",
            mir.blocks.keys().collect::<Vec<_>>()
        );
        assert!(
            matches!(
                mir.blocks.get(&b_header).map(|b| &b.terminator),
                Some(MirTerminator::Fallthrough(f)) if *f == b_fast
            ),
            "header must fall through to the fast arm"
        );
        assert!(
            mir.blocks.get(&b_join).is_some_and(|b| b.phis.is_empty()),
            "join phi must be replaced by the fast object value"
        );
        assert!(
            mir.instructions
                .iter()
                .any(|i| matches!(i.op, MirOp::BoxDouble(p) if p == pv)),
            "collapsed allocation must read as boxDouble(payload)"
        );
        assert!(
            !mir.instructions.iter().any(|i| matches!(
                &i.op,
                MirOp::StoreField { base, offset: 0x60, .. } if *base == thr
            )),
            "THR top store scaffolding must be gone"
        );
        assert!(
            mir.instructions
                .iter()
                .any(|i| matches!(i.op, MirOp::Return(Some(r)) if r == obj)),
            "join uses must be rewritten from the phi to the fast object"
        );
        let errs = fruitter_core::verify_mir(&mir);
        assert!(errs.is_empty(), "mir must verify after the fold: {errs:?}");
    }

    #[test]
    fn alloc_object_collapse_keeps_first_field_store() {
        // Plan v10 Phase X.2 regression: collapsing a generic AllocObject
        // (cid != 61, 62) must NOT delete its first field StoreField —
        // only BoxDouble/BoxInt64 carry the payload in their own op.
        use fruitter_core::ids::FuncId;
        use fruitter_core::mir::{MirInstr, MirOp};
        use fruitter_core::types::DartType;
        let v = ValueId::new;
        let (pv, obj, hv) = (v(1), v(2), v(3));
        let mk = |id: usize, op: MirOp, def: Option<ValueId>, uses: Vec<ValueId>| MirInstr {
            id,
            addr: Some(0x1000 + id as u64 * 4),
            op,
            def,
            uses,
            ty: DartType::bottom(),
            repr: Default::default(),
        };
        let cid: i64 = 0x123;
        let mut mir = MirFunction {
            func_id: FuncId::new(0x1000),
            addr: 0x1000,
            name: "f".to_owned(),
            entry: Default::default(),
            params: Vec::new(),
            blocks: BTreeMap::new(),
            instructions: vec![
                mk(0, MirOp::ConstInt { value: 42 }, Some(pv), vec![]),
                mk(
                    1,
                    MirOp::Arithmetic {
                        op: "sub".into(),
                        args: vec![fruitter_core::mir::MirArg::Imm(16)],
                    },
                    Some(obj),
                    vec![],
                ),
                mk(2, MirOp::ConstInt { value: cid << 12 }, Some(hv), vec![]),
                mk(
                    3,
                    MirOp::StoreField {
                        base: obj,
                        offset: u32::MAX,
                        value: hv,
                    },
                    None,
                    vec![obj, hv],
                ),
                mk(
                    4,
                    MirOp::StoreField {
                        base: obj,
                        offset: 8,
                        value: pv,
                    },
                    None,
                    vec![obj, pv],
                ),
                mk(5, MirOp::Return(Some(obj)), None, vec![obj]),
            ],
            value_info: BTreeMap::new(),
            owner_class_id: None,
            this_value: None,
            opaque_count: 0,
            unresolved_reg_count: 0,
        };
        normalize(&mut mir);
        assert!(
            mir.instructions.iter().any(|i| matches!(
                &i.op,
                MirOp::AllocObject { class_id: Some(c), .. } if c.get() == cid as u64
            )),
            "generic allocation must collapse to AllocObject: {:?}",
            mir.instructions.iter().map(|i| &i.op).collect::<Vec<_>>()
        );
        assert!(
            mir.instructions.iter().any(|i| matches!(
                &i.op,
                MirOp::StoreField { base, offset: 8, value } if *base == obj && *value == pv
            )),
            "first field StoreField of AllocObject must be kept: {:?}",
            mir.instructions.iter().map(|i| &i.op).collect::<Vec<_>>()
        );
    }

    #[test]
    fn dead_gdt_prologue_chain_is_swept_to_fixpoint() {
        // Plan v11 Phase B regression: the dead
        // `header_tags -> ubfx(..., 12) -> + offset` chain in front of a
        // dispatch-table (GDT) call must vanish entirely, while a
        // second header_tags load whose value is returned survives.
        use fruitter_core::ids::{BlockId, FuncId};
        use fruitter_core::lir::RegOrSlot;
        use fruitter_core::mir::{MirArg, MirBlock, MirInstr, MirOp, MirTerminator};
        use fruitter_core::types::DartType;
        let v = ValueId::new;
        let (obj, ht, ub, add, live_ht, gdt) = (v(0), v(1), v(2), v(3), v(4), v(5));
        let mk = |id: usize, op: MirOp, def: Option<ValueId>, uses: Vec<ValueId>| MirInstr {
            id,
            addr: Some(0x1000 + id as u64 * 4),
            op,
            def,
            uses,
            ty: DartType::bottom(),
            repr: Default::default(),
        };
        let instrs = vec![
            mk(0, MirOp::Param(RegOrSlot::Reg(0)), Some(obj), vec![]),
            mk(
                1,
                MirOp::LoadField {
                    base: obj,
                    offset: u32::MAX,
                },
                Some(ht),
                vec![obj],
            ),
            mk(
                2,
                MirOp::Arithmetic {
                    op: "ubfx".into(),
                    args: vec![MirArg::Val(ht), MirArg::Imm(12)],
                },
                Some(ub),
                vec![ht],
            ),
            mk(
                3,
                MirOp::Arithmetic {
                    op: "add".into(),
                    args: vec![MirArg::Val(ub), MirArg::Imm(98815)],
                },
                Some(add),
                vec![ub],
            ),
            mk(
                4,
                MirOp::CallDispatchTable {
                    receiver: Some(obj),
                    selector_offset: 0x3,
                    class_hint: "GDT".to_owned(),
                    args: vec![],
                },
                Some(gdt),
                vec![obj],
            ),
            mk(
                5,
                MirOp::LoadField {
                    base: obj,
                    offset: u32::MAX,
                },
                Some(live_ht),
                vec![obj],
            ),
            mk(6, MirOp::Return(Some(live_ht)), None, vec![live_ht]),
        ];
        let entry = BlockId::new(0);
        let mut blocks: BTreeMap<BlockId, MirBlock> = BTreeMap::new();
        blocks.insert(
            entry,
            MirBlock {
                id: entry,
                phis: Vec::new(),
                instructions: instrs.clone(),
                terminator: MirTerminator::Return,
            },
        );
        let mut mir = MirFunction {
            func_id: FuncId::new(0x1000),
            addr: 0x1000,
            name: "f".to_owned(),
            entry,
            params: vec![(obj, RegOrSlot::Reg(0))],
            blocks,
            instructions: instrs,
            value_info: BTreeMap::new(),
            owner_class_id: None,
            this_value: None,
            opaque_count: 0,
            unresolved_reg_count: 0,
        };
        normalize(&mut mir);
        assert!(
            !mir.instructions
                .iter()
                .any(|i| matches!(i.def, Some(d) if d == ht || d == ub || d == add)),
            "dead GDT prologue chain must be swept: {:?}",
            mir.instructions.iter().map(|i| &i.op).collect::<Vec<_>>()
        );
        assert!(
            mir.instructions.iter().any(|i| matches!(
                &i.op,
                MirOp::LoadField {
                    offset: u32::MAX,
                    ..
                }
            ) && i.def == Some(live_ht)),
            "live header_tags load must survive: {:?}",
            mir.instructions.iter().map(|i| &i.op).collect::<Vec<_>>()
        );
        assert!(
            mir.instructions
                .iter()
                .any(|i| matches!(i.op, MirOp::CallDispatchTable { .. })),
            "side-effecting dispatch call must survive even when unused"
        );
        let errs = fruitter_core::verify_mir(&mir);
        assert!(errs.is_empty(), "mir must verify after the sweep: {errs:?}");
    }

    #[test]
    fn folds_smi_and_box_pairs_when_sole_use() {
        let mut mir = mk_test_mir();
        let removed = normalize(&mut mir);
        // The Nop is dropped; the SmiTag/SmiUntag pair survives because the
        // untagged result is returned (still used) — removing it would dangle.
        assert!(removed >= 1);
        assert!(
            mir.instructions
                .iter()
                .any(|i| matches!(i.op, MirOp::Return(Some(_)))),
            "return must survive normalization"
        );
    }
}
