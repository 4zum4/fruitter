//! Braun-style SSA construction (phi insertion at iterated dominance frontiers
//! + stack-based renaming) over a small variable-level IR.

use crate::cfg::{Cfg, Terminator};
use crate::ids::{BlockId, ValueId};
use crate::mir::{MirFunction, MirOp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VarStmt {
    pub label: String,
    pub def: Option<String>,
    pub uses: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VarProgram {
    pub entry: BlockId,
    pub blocks: BTreeMap<BlockId, (Terminator, Vec<VarStmt>)>,
}

impl VarProgram {
    pub fn cfg(&self) -> Cfg {
        let mut cfg = Cfg::new(self.entry);
        // Two passes: every target block must exist before an edge is added,
        // otherwise `add_edge` silently drops the predecessor link.
        for (id, (term, _)) in &self.blocks {
            cfg.add_block(*id, term.clone());
        }
        for (id, (term, _)) in &self.blocks {
            match term {
                Terminator::Fallthrough(t) => cfg.add_edge(*id, *t),
                Terminator::Branch { then, otherwise } => {
                    cfg.add_edge(*id, *then);
                    cfg.add_edge(*id, *otherwise);
                }
                Terminator::Return | Terminator::Unreachable => {}
            }
        }
        cfg
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SsaStmt {
    pub label: String,
    pub def: Option<ValueId>,
    pub uses: Vec<ValueId>,
    pub is_phi: bool,
    /// For phi nodes: predecessor block -> incoming value.
    pub incoming: BTreeMap<BlockId, ValueId>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SsaProgram {
    pub blocks: BTreeMap<BlockId, Vec<SsaStmt>>,
    pub def_block: BTreeMap<ValueId, BlockId>,
    /// Undefined-at-entry variables materialized as entry-block params:
    /// variable name -> SSA value.
    #[serde(default)]
    pub params: BTreeMap<String, ValueId>,
}

#[derive(Debug, Clone, Default)]
struct Renamer {
    stacks: BTreeMap<String, Vec<ValueId>>,
    next: u64,
    visited: BTreeSet<BlockId>,
    params: BTreeMap<String, ValueId>,
}

impl Renamer {
    fn fresh(&mut self) -> ValueId {
        let id = ValueId::new(self.next);
        self.next += 1;
        id
    }

    fn push(&mut self, name: &str, value: ValueId) {
        self.stacks.entry(name.to_owned()).or_default().push(value);
    }

    fn pop(&mut self, name: &str) {
        if let Some(s) = self.stacks.get_mut(name) {
            s.pop();
        }
    }

    fn current(&mut self, name: &str) -> ValueId {
        if let Some(v) = self.stacks.get(name).and_then(|s| s.last()).copied() {
            v
        } else {
            // Undefined use: materialize as an entry-block Param(RegOrSlot).
            let v = self.fresh();
            self.params.insert(name.to_owned(), v);
            self.push(name, v);
            v
        }
    }
}

/// Real basic-block starts over LIR: index 0, every branch target, and the
/// instruction right after every `Branch`/`Return` (Phase A invariant 1).
pub fn lir_block_starts(lir: &[crate::lir::LirInstruction]) -> Vec<usize> {
    let mut starts: BTreeSet<usize> = BTreeSet::new();
    if !lir.is_empty() {
        starts.insert(0);
    }
    let addr_to_idx: BTreeMap<u64, usize> = lir
        .iter()
        .enumerate()
        .map(|(i, ins)| (ins.addr, i))
        .collect();
    for (i, ins) in lir.iter().enumerate() {
        let is_branch = matches!(ins.op, crate::lir::LirOp::Branch { .. });
        let is_return = matches!(ins.op, crate::lir::LirOp::Return);
        if let crate::lir::LirOp::Branch {
            target: Some(t), ..
        } = &ins.op
            && let Some(&idx) = addr_to_idx.get(t)
        {
            starts.insert(idx);
        }
        if (is_branch || is_return) && i + 1 < lir.len() {
            starts.insert(i + 1);
        }
    }
    starts.into_iter().collect()
}

/// Build a variable-level program DIRECTLY from LIR (before any ValueId
/// exists). Variables are `RegOrSlot` names; slots are first-class vars.
pub fn var_program_from_lir(lir: &[crate::lir::LirInstruction]) -> VarProgram {
    use crate::lir::LirOp;
    if lir.is_empty() {
        return VarProgram {
            entry: BlockId::new(0),
            blocks: BTreeMap::new(),
        };
    }
    let starts = lir_block_starts(lir);
    let addr_to_idx: BTreeMap<u64, usize> = lir
        .iter()
        .enumerate()
        .map(|(i, ins)| (ins.addr, i))
        .collect();
    let block_of_idx = |idx: usize, starts: &[usize]| -> BlockId {
        let mut best = 0usize;
        for s in starts {
            if *s <= idx {
                best = *s;
            }
        }
        BlockId::new(best as u64)
    };
    let block_of_addr = |addr: u64, starts: &[usize]| -> Option<BlockId> {
        addr_to_idx.get(&addr).map(|&i| block_of_idx(i, starts))
    };

    let mut blocks: BTreeMap<BlockId, (Terminator, Vec<VarStmt>)> = BTreeMap::new();
    for (bi, start) in starts.iter().enumerate() {
        let end = starts.get(bi + 1).copied().unwrap_or(lir.len());
        let id = BlockId::new(*start as u64);
        let next = starts.get(bi + 1).map(|s| BlockId::new(*s as u64));
        let last = &lir[end - 1];
        let terminator = match &last.op {
            LirOp::Branch { kind, target } if &**kind == "b" => match target {
                Some(t) => block_of_addr(*t, &starts)
                    .map(Terminator::Fallthrough)
                    .unwrap_or(Terminator::Return),
                None => Terminator::Unreachable,
            },
            LirOp::Branch {
                target: Some(t), ..
            } => match block_of_addr(*t, &starts) {
                Some(then) => Terminator::Branch {
                    then,
                    otherwise: next.unwrap_or(id),
                },
                None => next
                    .map(Terminator::Fallthrough)
                    .unwrap_or(Terminator::Unreachable),
            },
            LirOp::Branch { .. } => Terminator::Unreachable,
            LirOp::Return => Terminator::Return,
            _ => next
                .map(Terminator::Fallthrough)
                .unwrap_or(Terminator::Return),
        };
        let stmts: Vec<VarStmt> = (*start..end)
            .flat_map(|i| {
                let ins = &lir[i];
                // External unconditional branch = ARM64 tail-call: pass r0 so
                // SSA inserts any needed Phi right before the tail-call.
                if i == end - 1
                    && let LirOp::Branch {
                        kind,
                        target: Some(t),
                    } = &ins.op
                    && &**kind == "b"
                    && block_of_addr(*t, &starts).is_none()
                {
                    return vec![VarStmt {
                        label: format!("i{i}"),
                        def: None,
                        uses: vec!["reg:0".to_owned()],
                    }];
                }
                // Phase T.4: expand SetupParameters into one VarStmt per
                // argument-shuffle pair so every FpSlot/param def survives
                // SSA construction (previously only defs.first()).
                if matches!(ins.op, crate::lir::LirOp::SetupParameters) {
                    let pairs = crate::lir::setup_param_pairs(&ins.text, ins.asm_lines());
                    if !pairs.is_empty() {
                        return pairs
                            .into_iter()
                            .map(|(u, d)| VarStmt {
                                label: format!("i{i}"),
                                def: Some(d.var_name()),
                                uses: vec![u.var_name()],
                            })
                            .collect::<Vec<_>>();
                    }
                }
                vec![VarStmt {
                    label: format!("i{i}"),
                    def: ins.defs().first().map(|d| d.var_name()),
                    uses: ins.uses().iter().map(|u| u.var_name()).collect(),
                }]
            })
            .collect();
        blocks.insert(id, (terminator, stmts));
    }
    VarProgram {
        entry: BlockId::new(0),
        blocks,
    }
}

/// Build a variable-level program from linear MIR. Block boundaries are
/// instruction addresses that are branch targets; every branch then has an
/// explicit fallthrough successor, so irreducible CFGs remain representable.
pub fn var_program_from_mir(mir: &MirFunction) -> VarProgram {
    let addr_of = |index: usize| -> u64 {
        mir.instructions
            .get(index)
            .and_then(|i| i.addr)
            .unwrap_or(index as u64)
    };
    let mut starts: BTreeSet<u64> = BTreeSet::new();
    starts.insert(addr_of(0));
    for (i, ins) in mir.instructions.iter().enumerate() {
        if let MirOp::Branch {
            target: Some(t), ..
        } = ins.op
        {
            starts.insert(t);
        }
        // Split after every Branch/Return as well (real basic blocks).
        if matches!(ins.op, MirOp::Branch { .. } | MirOp::Return(_))
            && i + 1 < mir.instructions.len()
        {
            starts.insert(addr_of(i + 1));
        }
    }
    let starts: Vec<usize> = (0..mir.instructions.len())
        .filter(|i| starts.contains(&addr_of(*i)))
        .collect();
    let block_of = |addr: u64| -> BlockId {
        let index = mir
            .instructions
            .iter()
            .position(|i| i.addr == Some(addr))
            .unwrap_or(0);
        let mut best = 0usize;
        for s in &starts {
            if *s <= index {
                best = *s;
            }
        }
        BlockId::new(best as u64)
    };

    let mut blocks: BTreeMap<BlockId, (Terminator, Vec<VarStmt>)> = BTreeMap::new();
    for (bi, start) in starts.iter().enumerate() {
        let end = starts
            .get(bi + 1)
            .copied()
            .unwrap_or(mir.instructions.len());
        let next = starts.get(bi + 1).map(|s| BlockId::new(*s as u64));
        let id = BlockId::new(*start as u64);
        let terminator = match &mir.instructions[end.saturating_sub(1)].op {
            MirOp::Branch {
                kind,
                target: Some(t),
            } if &**kind == "b" => Terminator::Fallthrough(block_of(*t)),
            MirOp::Branch {
                target: Some(t), ..
            } => Terminator::Branch {
                then: block_of(*t),
                otherwise: next.unwrap_or(id),
            },
            MirOp::Branch { .. } => next
                .map(Terminator::Fallthrough)
                .unwrap_or(Terminator::Return),
            MirOp::Return(_) => Terminator::Return,
            _ => next
                .map(Terminator::Fallthrough)
                .unwrap_or(Terminator::Return),
        };
        let stmts = mir.instructions[*start..end]
            .iter()
            .map(|ins| {
                let mut uses: Vec<String> =
                    ins.uses.iter().map(|v| format!("v{}", v.get())).collect();
                let mut def = ins.def.map(|v| format!("v{}", v.get()));
                match &ins.op {
                    // LocalSsaView: FP-relative stack slots are variables of
                    // their own, so a value stored in one block and loaded in
                    // another becomes a phi-able def/use pair.
                    MirOp::LocalLoad { offset } => {
                        uses.push(format!("slot{offset}"));
                    }
                    MirOp::LocalStore { offset, .. } => {
                        def = Some(format!("slot{offset}"));
                    }
                    _ => {}
                }
                VarStmt {
                    label: format!("i{}", ins.id),
                    def,
                    uses,
                }
            })
            .collect();
        blocks.insert(id, (terminator, stmts));
    }

    // Entry parameters: registers/stack slots that are used but never defined
    // in the function (arguments, captured values) get a dominating definition
    // in the entry block, so SSA verification measures real dominance
    // violations instead of undefined-use noise.
    let entry = BlockId::new(starts.first().copied().unwrap_or(0) as u64);
    let mut defined: BTreeSet<String> = BTreeSet::new();
    let mut used: BTreeSet<String> = BTreeSet::new();
    for (_, stmts) in blocks.values() {
        for s in stmts {
            if let Some(d) = &s.def {
                defined.insert(d.clone());
            }
            used.extend(s.uses.iter().cloned());
        }
    }
    let undefined: Vec<String> = used.difference(&defined).cloned().collect();
    if !undefined.is_empty()
        && let Some((_, entry_stmts)) = blocks.get_mut(&entry)
    {
        let params: Vec<VarStmt> = undefined
            .into_iter()
            .map(|name| VarStmt {
                label: format!("param:{name}"),
                def: Some(name),
                uses: Vec::new(),
            })
            .collect();
        let mut merged = params;
        merged.append(entry_stmts);
        *entry_stmts = merged;
    }

    VarProgram { entry, blocks }
}

/// Insert phis and rename a variable program into SSA form.
pub fn construct_ssa(program: &VarProgram) -> SsaProgram {
    let timing = std::env::var_os("FRUITTER_TIMING").is_some();
    let t0 = std::time::Instant::now();
    let cfg = program.cfg();
    let reachable = cfg.reachable();
    let df = cfg.dominance_frontiers();
    if timing {
        eprintln!("[timing] ssa df: {:?}", t0.elapsed());
    }

    // Bitset liveness (Phase W): identical fixed point to the previous
    // BTreeSet<String> version, but var names are interned to ids and
    // sets are word arrays - the String-set version dominated lift time
    // on functions with thousands of blocks. Results are converted back
    // to name sets for the phi-insertion code below.
    let block_list: Vec<BlockId> = reachable.iter().copied().collect();
    let block_index: BTreeMap<BlockId, usize> = block_list
        .iter()
        .enumerate()
        .map(|(i, b)| (*b, i))
        .collect();
    let mut var_names: Vec<String> = Vec::new();
    let mut var_index: BTreeMap<String, u32> = BTreeMap::new();
    let mut intern = |name: &str, var_names: &mut Vec<String>| -> u32 {
        if let Some(&id) = var_index.get(name) {
            id
        } else {
            let id = var_names.len() as u32;
            var_names.push(name.to_owned());
            var_index.insert(name.to_owned(), id);
            id
        }
    };
    for b in &block_list {
        if let Some((_, stmts)) = program.blocks.get(b) {
            for s in stmts {
                for u in &s.uses {
                    intern(u, &mut var_names);
                }
                if let Some(d) = &s.def {
                    intern(d, &mut var_names);
                }
            }
        }
    }
    let nvars = var_names.len();
    let words = nvars.div_ceil(64);
    let nb = block_list.len();
    let mut defs_bits: Vec<Vec<u64>> = vec![vec![0u64; words]; nb];
    let mut upward_bits: Vec<Vec<u64>> = vec![vec![0u64; words]; nb];
    for (bi, b) in block_list.iter().enumerate() {
        let mut defined_here: Vec<u64> = vec![0u64; words];
        if let Some((_, stmts)) = program.blocks.get(b) {
            for s in stmts {
                for u in &s.uses {
                    let id = var_index[u] as usize;
                    if defined_here[id / 64] >> (id % 64) & 1 == 0 {
                        upward_bits[bi][id / 64] |= 1u64 << (id % 64);
                    }
                }
                if let Some(d) = &s.def {
                    let id = var_index[d] as usize;
                    defined_here[id / 64] |= 1u64 << (id % 64);
                    defs_bits[bi][id / 64] |= 1u64 << (id % 64);
                }
            }
        }
    }
    let succ_idx: Vec<Vec<usize>> = block_list
        .iter()
        .map(|b| {
            cfg.blocks
                .get(b)
                .map(|blk| {
                    blk.succs
                        .iter()
                        .filter_map(|s| block_index.get(s).copied())
                        .collect()
                })
                .unwrap_or_default()
        })
        .collect();
    let mut live_bits: Vec<Vec<u64>> = vec![vec![0u64; words]; nb];
    let mut changed = true;
    while changed {
        changed = false;
        for bi in (0..nb).rev() {
            let mut next = upward_bits[bi].clone();
            for w in 0..words {
                let mut uni = 0u64;
                for &si in &succ_idx[bi] {
                    uni |= live_bits[si][w];
                }
                next[w] |= uni & !defs_bits[bi][w];
            }
            if next != live_bits[bi] {
                live_bits[bi] = next;
                changed = true;
            }
        }
    }
    let bits_to_set = |bits: &[u64]| -> BTreeSet<String> {
        let mut s = BTreeSet::new();
        for (id, name) in var_names.iter().enumerate() {
            if bits[id / 64] >> (id % 64) & 1 == 1 {
                s.insert(name.clone());
            }
        }
        s
    };
    let mut defs: BTreeMap<BlockId, BTreeSet<String>> = BTreeMap::new();
    let mut live_in: BTreeMap<BlockId, BTreeSet<String>> = BTreeMap::new();
    for (bi, b) in block_list.iter().enumerate() {
        defs.insert(*b, bits_to_set(&defs_bits[bi]));
        live_in.insert(*b, bits_to_set(&live_bits[bi]));
    }

    if timing {
        eprintln!("[timing] ssa liveness: {:?}", t0.elapsed());
    }
    let mut phis: BTreeMap<BlockId, BTreeSet<String>> = BTreeMap::new();
    for b in &reachable {
        phis.entry(*b).or_default();
    }
    let mut work: VecDeque<BlockId> = reachable.iter().copied().collect();
    while let Some(b) = work.pop_front() {
        let vars: Vec<String> = defs
            .get(&b)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .collect();
        for v in vars {
            for f in df.get(&b).into_iter().flatten() {
                if !reachable.contains(f) {
                    continue;
                }
                if !live_in.get(f).is_some_and(|s| s.contains(&v)) {
                    continue;
                }
                if phis.entry(*f).or_default().insert(v.clone()) {
                    // The new phi makes `f` a definer of v: propagate further.
                    defs.entry(*f).or_default().insert(v.clone());
                    work.push_back(*f);
                }
            }
        }
    }

    if timing {
        eprintln!("[timing] ssa phi-insert: {:?}", t0.elapsed());
    }
    let mut renamer = Renamer::default();
    let mut out: BTreeMap<BlockId, Vec<SsaStmt>> = BTreeMap::new();
    let mut def_block: BTreeMap<ValueId, BlockId> = BTreeMap::new();
    let mut phi_operands: BTreeMap<(BlockId, String, BlockId), ValueId> = BTreeMap::new();

    rename_block(
        program,
        &cfg,
        &phis,
        program.entry,
        &mut renamer,
        &mut out,
        &mut def_block,
        &mut phi_operands,
    );

    // Attach the recorded incoming values to their phi statements.
    for (block, stmts) in &mut out {
        let preds: Vec<BlockId> = cfg
            .blocks
            .get(block)
            .map(|b| b.preds.iter().copied().collect())
            .unwrap_or_default();
        let mut variables: Vec<String> = phis.get(block).into_iter().flatten().cloned().collect();
        variables.sort();
        for stmt in stmts.iter_mut().filter(|s| s.is_phi) {
            for p in &preds {
                if let Some(v) = phi_operands.get(&(*block, stmt.label.clone(), *p)) {
                    stmt.incoming.insert(*p, *v);
                }
            }
        }
    }

    // Values created on demand for undefined uses (`Renamer::current`) are
    // entry-block parameters by construction; record their def block so the
    // verifier does not report them as undefined.
    let mut missing: Vec<ValueId> = Vec::new();
    for stmts in out.values() {
        for s in stmts {
            for u in s.uses.iter().chain(s.incoming.values()) {
                if !def_block.contains_key(u) {
                    missing.push(*u);
                }
            }
        }
    }
    missing.sort();
    missing.dedup();
    for v in missing {
        def_block.insert(v, program.entry);
    }

    SsaProgram {
        blocks: out,
        def_block,
        params: renamer.params,
    }
}

#[allow(clippy::too_many_arguments)]
fn rename_block(
    program: &VarProgram,
    cfg: &Cfg,
    phis: &BTreeMap<BlockId, BTreeSet<String>>,
    block: BlockId,
    r: &mut Renamer,
    out: &mut BTreeMap<BlockId, Vec<SsaStmt>>,
    def_block: &mut BTreeMap<ValueId, BlockId>,
    phi_operands: &mut BTreeMap<(BlockId, String, BlockId), ValueId>,
) {
    if r.visited.contains(&block) {
        return;
    }
    r.visited.insert(block);

    let mut pushed: Vec<String> = Vec::new();
    let mut block_out = Vec::new();

    // Phi definitions first.
    let mut vars: Vec<String> = phis.get(&block).into_iter().flatten().cloned().collect();
    vars.sort();
    for v in &vars {
        let id = r.fresh();
        r.push(v, id);
        pushed.push(v.clone());
        def_block.insert(id, block);
        block_out.push(SsaStmt {
            label: v.clone(),
            def: Some(id),
            uses: Vec::new(),
            is_phi: true,
            incoming: BTreeMap::new(),
        });
    }

    if let Some((_, stmts)) = program.blocks.get(&block) {
        for s in stmts {
            let uses = s.uses.iter().map(|u| r.current(u)).collect();
            let def = s.def.as_ref().map(|d| {
                let id = r.fresh();
                r.push(d, id);
                pushed.push(d.clone());
                def_block.insert(id, block);
                id
            });
            block_out.push(SsaStmt {
                label: s.label.clone(),
                def,
                uses,
                is_phi: false,
                incoming: BTreeMap::new(),
            });
        }
    }
    out.insert(block, block_out);

    let succs: Vec<BlockId> = cfg
        .blocks
        .get(&block)
        .map(|b| b.succs.iter().copied().collect())
        .unwrap_or_default();
    for succ in succs {
        // Feed this predecessor's current values into the successor's phis.
        let mut succ_vars: Vec<String> = phis.get(&succ).into_iter().flatten().cloned().collect();
        succ_vars.sort();
        for v in succ_vars {
            let value = r.current(&v);
            phi_operands.insert((succ, v, block), value);
        }
        rename_block(program, cfg, phis, succ, r, out, def_block, phi_operands);
    }

    for v in pushed.iter().rev() {
        r.pop(v);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn diamond() -> VarProgram {
        let b = |id: u64, term: Terminator, stmts: Vec<VarStmt>| (BlockId::new(id), (term, stmts));
        VarProgram {
            entry: BlockId::new(0),
            blocks: BTreeMap::from([
                b(
                    0,
                    Terminator::Branch {
                        then: BlockId::new(1),
                        otherwise: BlockId::new(2),
                    },
                    vec![],
                ),
                b(
                    1,
                    Terminator::Fallthrough(BlockId::new(3)),
                    vec![VarStmt {
                        label: "left".into(),
                        def: Some("x".into()),
                        uses: vec![],
                    }],
                ),
                b(
                    2,
                    Terminator::Fallthrough(BlockId::new(3)),
                    vec![VarStmt {
                        label: "right".into(),
                        def: Some("x".into()),
                        uses: vec![],
                    }],
                ),
                b(
                    3,
                    Terminator::Return,
                    vec![VarStmt {
                        label: "use".into(),
                        def: None,
                        uses: vec!["x".into()],
                    }],
                ),
            ]),
        }
    }

    #[test]
    fn diamond_gets_phi_in_join() {
        let ssa = construct_ssa(&diamond());
        let join = &ssa.blocks[&BlockId::new(3)];
        assert!(join[0].is_phi);
        assert_eq!(join[0].incoming.len(), 2);
        assert_eq!(join[1].uses, vec![join[0].def.unwrap()]);
        assert_ne!(
            ssa.blocks[&BlockId::new(1)][0].def,
            ssa.blocks[&BlockId::new(2)][0].def
        );
    }

    #[test]
    fn loop_phi_has_backedge_operand() {
        // 0 -> 1; 1 -> 2; 2 -> 1 and 2 -> 3; i defined in 0 and incremented in 2.
        let program = VarProgram {
            entry: BlockId::new(0),
            blocks: BTreeMap::from([
                (
                    BlockId::new(0),
                    (
                        Terminator::Fallthrough(BlockId::new(1)),
                        vec![VarStmt {
                            label: "init".into(),
                            def: Some("i".into()),
                            uses: vec![],
                        }],
                    ),
                ),
                (
                    BlockId::new(1),
                    (Terminator::Fallthrough(BlockId::new(2)), vec![]),
                ),
                (
                    BlockId::new(2),
                    (
                        Terminator::Branch {
                            then: BlockId::new(1),
                            otherwise: BlockId::new(3),
                        },
                        vec![VarStmt {
                            label: "inc".into(),
                            def: Some("i".into()),
                            uses: vec!["i".into()],
                        }],
                    ),
                ),
                (
                    BlockId::new(3),
                    (
                        Terminator::Return,
                        vec![VarStmt {
                            label: "use".into(),
                            def: None,
                            uses: vec!["i".into()],
                        }],
                    ),
                ),
            ]),
        };
        let ssa = construct_ssa(&program);
        let header = &ssa.blocks[&BlockId::new(1)];
        assert!(header[0].is_phi, "loop header needs a phi: {header:?}");
        assert!(header[0].incoming.contains_key(&BlockId::new(0)));
        assert!(header[0].incoming.contains_key(&BlockId::new(2)));
    }

    #[test]
    fn irreducible_cfg_terminates() {
        // Two entries into each other's loop: classic irreducible CFG.
        let program = VarProgram {
            entry: BlockId::new(0),
            blocks: BTreeMap::from([
                (
                    BlockId::new(0),
                    (
                        Terminator::Branch {
                            then: BlockId::new(1),
                            otherwise: BlockId::new(2),
                        },
                        vec![],
                    ),
                ),
                (
                    BlockId::new(1),
                    (
                        Terminator::Fallthrough(BlockId::new(2)),
                        vec![VarStmt {
                            label: "a".into(),
                            def: Some("x".into()),
                            uses: vec![],
                        }],
                    ),
                ),
                (
                    BlockId::new(2),
                    (
                        Terminator::Branch {
                            then: BlockId::new(1),
                            otherwise: BlockId::new(3),
                        },
                        vec![VarStmt {
                            label: "b".into(),
                            def: Some("x".into()),
                            uses: vec![],
                        }],
                    ),
                ),
                (
                    BlockId::new(3),
                    (
                        Terminator::Return,
                        vec![VarStmt {
                            label: "use".into(),
                            def: None,
                            uses: vec!["x".into()],
                        }],
                    ),
                ),
            ]),
        };
        let ssa = construct_ssa(&program);
        // Liveness-filtered insertion may legitimately omit phis here (x is
        // redefined before any use on every path); what matters is that SSA
        // construction terminates and verifies cleanly.
        let cfg = program.cfg();
        assert!(
            crate::verify::verify_ssa(&cfg, &ssa).is_empty(),
            "{:?}",
            crate::verify::verify_ssa(&cfg, &ssa)
        );
    }
}
