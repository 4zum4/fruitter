//! Verifiers for MIR and SSA invariants. A failure is an error, never a guess.

use crate::cfg::Cfg;
use crate::ids::BlockId;
use crate::mir::{MirFunction, MirOp};
use crate::ssa::SsaProgram;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyError {
    pub message: String,
    pub func_id: Option<u64>,
    pub addr: Option<u64>,
}

fn err(mir: &MirFunction, addr: Option<u64>, message: String) -> VerifyError {
    VerifyError {
        message,
        func_id: Some(mir.func_id.get()),
        addr,
    }
}

fn check_call_receiver(
    mir: &MirFunction,
    ins: &crate::mir::MirInstr,
    errors: &mut Vec<VerifyError>,
) {
    let receiver = match &ins.op {
        MirOp::CallSwitchable { receiver, .. } | MirOp::CallDispatchTable { receiver, .. } => {
            *receiver
        }
        MirOp::CallClosure { closure, .. } => Some(*closure),
        _ => None,
    };
    if let Some(rec) = receiver
        && Some(rec) == ins.def
    {
        errors.push(err(
            mir,
            ins.addr,
            format!("call receiver must differ from def (receiver == def == {rec})"),
        ));
    }
}

pub fn verify_mir(mir: &MirFunction) -> Vec<VerifyError> {
    let mut errors = Vec::new();
    if mir.blocks.is_empty() {
        // Flat fallback for hand-built MIR in tests.
        let mut defs: BTreeSet<u64> = BTreeSet::new();
        let mut visible: BTreeSet<u64> = BTreeSet::new();
        for ins in &mir.instructions {
            if let Some(d) = ins.def
                && !defs.insert(d.get())
            {
                errors.push(err(
                    mir,
                    ins.addr,
                    format!("SSA violation: value {d} defined more than once"),
                ));
            }
            for u in &ins.uses {
                if !visible.contains(&u.get()) {
                    errors.push(err(
                        mir,
                        ins.addr,
                        format!("use of value {u} before its definition"),
                    ));
                }
            }
            if let Some(d) = ins.def {
                visible.insert(d.get());
            }
            check_call_receiver(mir, ins, &mut errors);
        }
        return errors;
    }

    let cfg: Cfg = mir.cfg();
    let dom = cfg.dominators();
    let dominates = |a: BlockId, b: BlockId| dom.get(&b).is_some_and(|s| s.contains(&a));
    let reachable = cfg.reachable();

    // def_block for every value (phis and params included).
    let mut def_block: BTreeMap<u64, BlockId> = BTreeMap::new();
    let mut def_pos: BTreeMap<u64, (BlockId, usize)> = BTreeMap::new();
    for (bid, block) in &mir.blocks {
        for phi in &block.phis {
            if def_block.insert(phi.def.get(), *bid).is_some() {
                errors.push(err(
                    mir,
                    None,
                    format!("SSA violation: value {} defined more than once", phi.def),
                ));
            }
            def_pos.insert(phi.def.get(), (*bid, 0));
        }
        for (i, ins) in block.instructions.iter().enumerate() {
            if matches!(ins.op, MirOp::Phi { .. }) {
                continue; // already registered from block.phis
            }
            if let Some(d) = ins.def {
                if def_block.contains_key(&d.get()) {
                    errors.push(err(
                        mir,
                        ins.addr,
                        format!("SSA violation: value {d} defined more than once"),
                    ));
                }
                def_block.insert(d.get(), *bid);
                def_pos.insert(d.get(), (*bid, i + 1));
            }
        }
    }

    for (bid, block) in &mir.blocks {
        if !reachable.contains(bid) {
            continue;
        }
        let preds: BTreeSet<BlockId> = cfg
            .blocks
            .get(bid)
            .map(|b| {
                b.preds
                    .iter()
                    .copied()
                    .filter(|p| reachable.contains(p))
                    .collect()
            })
            .unwrap_or_default();
        for phi in &block.phis {
            if phi.incoming.len() != preds.len() {
                errors.push(err(
                    mir,
                    None,
                    format!(
                        "phi for {} in {bid} has {} operands for {} predecessors",
                        phi.var,
                        phi.incoming.len(),
                        preds.len()
                    ),
                ));
            }
            for (pred, val) in &phi.incoming {
                match def_block.get(&val.get()) {
                    None => errors.push(err(mir, None, format!("phi operand {val} undefined"))),
                    Some(db) if !dominates(*db, *pred) && *db != *pred => {
                        errors.push(err(mir, None, format!("phi operand {val} defined in {db} does not dominate predecessor {pred}")));
                    }
                    _ => {}
                }
            }
        }
        for (i, ins) in block.instructions.iter().enumerate() {
            check_call_receiver(mir, ins, &mut errors);
            if matches!(&ins.op, MirOp::CallSwitchable { selector, .. } if selector.is_empty()) {
                errors.push(err(
                    mir,
                    ins.addr,
                    "switchable call without a selector".to_owned(),
                ));
            }
            if matches!(&ins.op, MirOp::OpaqueAsm { reason, .. } if reason.is_empty()) {
                errors.push(err(
                    mir,
                    ins.addr,
                    "opaque instruction without a reason (fail-loud violated)".to_owned(),
                ));
            }
            if matches!(ins.op, MirOp::Phi { .. }) {
                continue; // phi operands checked above via MirPhi
            }
            for u in &ins.uses {
                match def_pos.get(&u.get()) {
                    None => errors.push(err(mir, ins.addr, format!("use of undefined value {u}"))),
                    Some((db, pos)) => {
                        // pos: phi=0, instruction i (0-based) = i+1. A use in
                        // instruction i is dominated by an earlier def in the
                        // same block iff def_pos <= i.
                        let ok = if *db == *bid {
                            *pos <= i
                        } else {
                            dominates(*db, *bid)
                        };
                        if !ok {
                            errors.push(err(
                                mir,
                                ins.addr,
                                format!("definition of {u} in {db} does not dominate use in {bid}"),
                            ));
                        }
                    }
                }
            }
        }
    }
    errors
}

pub fn verify_ssa(cfg: &Cfg, ssa: &SsaProgram) -> Vec<VerifyError> {
    let mut errors = Vec::new();
    let mut defs: BTreeSet<u64> = BTreeSet::new();
    let def_blocks: BTreeMap<u64, BlockId> =
        ssa.def_block.iter().map(|(v, b)| (v.get(), *b)).collect();
    let dom = cfg.dominators();
    let dominates = |a: BlockId, b: BlockId| dom.get(&b).is_some_and(|s| s.contains(&a));
    let reachable = cfg.reachable();
    for (block, stmts) in &ssa.blocks {
        for stmt in stmts {
            if let Some(d) = stmt.def
                && !defs.insert(d.get())
            {
                errors.push(VerifyError {
                    message: format!("SSA violation: value {d} defined more than once"),
                    func_id: None,
                    addr: None,
                });
            }
            if stmt.is_phi {
                let preds: BTreeSet<BlockId> = cfg
                    .blocks
                    .get(block)
                    .map(|b| {
                        b.preds
                            .iter()
                            .copied()
                            .filter(|p| reachable.contains(p))
                            .collect()
                    })
                    .unwrap_or_default();
                for p in preds {
                    if !stmt.incoming.contains_key(&p) {
                        errors.push(VerifyError {
                            message: format!(
                                "phi for {} in {block} missing operand from {p}",
                                stmt.label
                            ),
                            func_id: None,
                            addr: None,
                        });
                    }
                }
                for (pred, val) in &stmt.incoming {
                    match def_blocks.get(&val.get()) {
                        None => errors.push(VerifyError {
                            message: format!("phi operand {val} undefined"),
                            func_id: None,
                            addr: None,
                        }),
                        Some(db) if !dominates(*db, *pred) && *db != *pred => {
                            errors.push(VerifyError {
                                message: format!(
                                    "phi operand {val} defined in {db} does not dominate predecessor {pred}"
                                ),
                                func_id: None,
                                addr: None,
                            });
                        }
                        _ => {}
                    }
                }
                continue;
            }
            for u in &stmt.uses {
                match def_blocks.get(&u.get()) {
                    None => errors.push(VerifyError {
                        message: format!("use of undefined value {u}"),
                        func_id: None,
                        addr: None,
                    }),
                    Some(db) if !dominates(*db, *block) => errors.push(VerifyError {
                        message: format!(
                            "definition of {u} in {db} does not dominate use in {block}"
                        ),
                        func_id: None,
                        addr: None,
                    }),
                    _ => {}
                }
            }
        }
    }
    errors
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::ValueId;
    use crate::mir::MirInstr;
    use crate::types::DartType;

    fn instr(id: usize, def: Option<u64>, uses: Vec<u64>, op: MirOp) -> MirInstr {
        MirInstr {
            id,
            addr: Some(id as u64),
            op,
            def: def.map(ValueId::new),
            uses: uses.into_iter().map(ValueId::new).collect(),
            ty: DartType::bottom(),
            repr: crate::types::Representation::Unknown,
        }
    }

    fn mir_with(instructions: Vec<MirInstr>) -> MirFunction {
        MirFunction {
            func_id: crate::ids::FuncId::new(1),
            addr: 1,
            name: "f".into(),
            entry: crate::ids::BlockId::new(0),
            params: Vec::new(),
            blocks: BTreeMap::new(),
            instructions,
            value_info: BTreeMap::new(),
            owner_class_id: None,
            this_value: None,
            opaque_count: 0,
            unresolved_reg_count: 0,
        }
    }

    #[test]
    fn detects_duplicate_definition() {
        let mir = mir_with(vec![
            instr(0, Some(0), vec![], MirOp::ConstNull),
            instr(1, Some(0), vec![], MirOp::ConstNull),
        ]);
        assert!(!verify_mir(&mir).is_empty());
    }

    #[test]
    fn detects_use_before_def() {
        let mir = mir_with(vec![instr(0, None, vec![7], MirOp::Move(ValueId::new(7)))]);
        assert!(
            verify_mir(&mir)
                .iter()
                .any(|e| e.message.contains("before"))
        );
    }

    #[test]
    fn detects_receiver_equal_def() {
        let mir = mir_with(vec![instr(
            0,
            Some(3),
            vec![3],
            MirOp::CallSwitchable {
                receiver: Some(ValueId::new(3)),
                selector: "[]".to_owned(),
                pool: None,
                args_desc: None,
                args: vec![],
            },
        )]);
        assert!(
            verify_mir(&mir)
                .iter()
                .any(|e| e.message.contains("receiver")),
            "{:?}",
            verify_mir(&mir)
        );
    }
}
