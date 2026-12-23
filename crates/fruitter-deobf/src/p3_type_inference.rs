//! Stage B pass 3: finite-lattice worklist type inference with widening and
//! side-channel `TypeConflict` diagnostics.
//!
//! Phase D rules: only hard facts (constants, allocs, box/unbox, checks)
//! enter `hard_type`; selector hints live ONLY in `ValueTypeInfo.soft_hints`
//! on the exact receiver `ValueId` and never infect `hard_type`.

use fruitter_core::ids::ValueId;
use fruitter_core::mir::{MirFunction, MirOp};
use fruitter_core::provenance::Provenance;
use fruitter_core::types::{
    DartType, PrimitiveKind, Representation, SoftConstraint, TypeConflict, ValueTypeInfo,
    join_value_info, join_with_hierarchy_diagnosed,
};
use std::collections::{BTreeMap, BTreeSet};

pub const SAFETY_ROUNDS: usize = 64;

pub fn parse_type_hint(hint: &str) -> DartType {
    let h = hint.trim();
    if h.starts_with("Map<") {
        DartType::map(
            DartType::primitive(PrimitiveKind::String),
            DartType::dynamic(),
        )
    } else if h.starts_with("List<") {
        DartType::list(DartType::dynamic())
    } else if h.contains("String") {
        DartType::primitive(PrimitiveKind::String)
    } else if h.contains("double") {
        DartType::primitive(PrimitiveKind::Double)
    } else if h.contains("int") {
        DartType::primitive(PrimitiveKind::Int)
    } else {
        DartType::dynamic()
    }
}

fn hard_fact(op: &MirOp) -> (DartType, Representation) {
    match op {
        MirOp::ConstNull => (
            DartType::primitive(PrimitiveKind::Null),
            Representation::Tagged,
        ),
        MirOp::ConstString { .. } => (
            DartType::primitive(PrimitiveKind::String),
            Representation::Tagged,
        ),
        MirOp::ConstInt { .. } => (
            DartType::primitive(PrimitiveKind::Int),
            Representation::UnboxedInt64,
        ),
        MirOp::ConstBool { .. } => (
            DartType::primitive(PrimitiveKind::Bool),
            Representation::Tagged,
        ),
        MirOp::ConstDouble { .. } => (
            DartType::primitive(PrimitiveKind::Double),
            Representation::UnboxedDouble,
        ),
        MirOp::BoxInt64(_) | MirOp::SmiTag(_) => (
            DartType::primitive(PrimitiveKind::Int),
            Representation::Tagged,
        ),
        MirOp::UnboxInt64(_) | MirOp::SmiUntag(_) => (
            DartType::primitive(PrimitiveKind::Int),
            Representation::UnboxedInt64,
        ),
        MirOp::BoxDouble(_) => (
            DartType::primitive(PrimitiveKind::Double),
            Representation::Tagged,
        ),
        MirOp::UnboxDouble(_) => (
            DartType::primitive(PrimitiveKind::Double),
            Representation::UnboxedDouble,
        ),
        MirOp::AllocObject { class_id, .. } => (
            class_id
                .map(DartType::exact_class)
                .unwrap_or_else(DartType::dynamic),
            Representation::Tagged,
        ),
        MirOp::LoadPool { note, .. } if note.contains("Map<") => (
            DartType::map(
                DartType::primitive(PrimitiveKind::String),
                DartType::dynamic(),
            ),
            Representation::Tagged,
        ),
        _ => (DartType::bottom(), Representation::Unknown),
    }
}

pub fn infer(
    mir: &mut MirFunction,
    hints: &BTreeMap<String, String>,
    conflicts: &mut Vec<TypeConflict>,
) {
    infer_with_classes(mir, hints, conflicts, &BTreeMap::new());
}

pub fn infer_with_classes(
    mir: &mut MirFunction,
    hints: &BTreeMap<String, String>,
    conflicts: &mut Vec<TypeConflict>,
    classes: &std::collections::BTreeMap<
        fruitter_core::ids::ClassId,
        fruitter_core::snapshot::ClassInfo,
    >,
) {
    // Seed hard facts only. func_hint is NOT forced into any ins.ty.
    for ins in &mut mir.instructions {
        let (ty, repr) = hard_fact(&ins.op);
        ins.ty = ty.clone();
        ins.repr = repr;
        if let Some(d) = ins.def {
            mir.value_info.insert(
                d,
                ValueTypeInfo {
                    repr,
                    hard_type: ty,
                    soft_hints: Vec::new(),
                },
            );
        }
    }

    // Soft hints: attach to the receiver ValueId of []/[]= calls only.
    if let Some(hint) = hints.get(&format!("{:x}", mir.addr)) {
        let suggested = parse_type_hint(hint);
        let receivers: Vec<ValueId> = mir
            .instructions
            .iter()
            .filter_map(|ins| match &ins.op {
                MirOp::CallSwitchable {
                    selector,
                    receiver: Some(rec),
                    ..
                } if selector == "[]" || selector == "[]=" => Some(*rec),
                _ => None,
            })
            .collect();
        for rec in receivers {
            let entry = mir.value_info.entry(rec).or_default();
            let sc = SoftConstraint {
                suggested_type: suggested.clone(),
                provenance: Provenance::SelectorJsonKey {
                    key: "[]".to_owned(),
                },
                score_bps: 8000,
            };
            if !entry.soft_hints.contains(&sc) {
                entry.soft_hints.push(sc);
            }
        }
    }

    for _ in 0..SAFETY_ROUNDS {
        let snapshot = mir.instructions.clone();
        let mut changed = false;
        for ins in &snapshot {
            if ins.uses.is_empty() {
                continue;
            }
            let mut incoming = ValueTypeInfo::default();
            for u in &ins.uses {
                if let Some(t) = mir.value_info.get(u) {
                    let t = t.clone();
                    incoming = join_value_info(&incoming, &t, mir.func_id, *u, conflicts);
                }
            }
            if matches!(
                incoming.hard_type.core,
                fruitter_core::types::CoreType::Bottom
            ) {
                continue;
            }
            let next_hard = join_with_hierarchy_diagnosed(
                &ins.ty,
                &incoming.hard_type,
                classes,
                mir.func_id,
                ins.def.unwrap_or(ins.uses[0]),
                conflicts,
            );
            let next_repr = if ins.repr == Representation::Unknown {
                incoming.repr
            } else {
                ins.repr
            };
            if next_hard != ins.ty || next_repr != ins.repr {
                if let Some(target) = mir.instructions.iter_mut().find(|x| x.id == ins.id) {
                    target.ty = next_hard.clone();
                    target.repr = next_repr;
                }
                if let Some(d) = ins.def {
                    let entry = mir.value_info.entry(d).or_insert_with(|| ValueTypeInfo {
                        repr: next_repr,
                        hard_type: next_hard.clone(),
                        soft_hints: Vec::new(),
                    });
                    entry.hard_type = next_hard.clone();
                    if entry.repr == Representation::Unknown {
                        entry.repr = next_repr;
                    }
                }
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    for ins in &mut mir.instructions {
        if let Some(d) = ins.def
            && let Some(info) = mir.value_info.get(&d)
        {
            ins.ty = info.hard_type.clone();
            ins.repr = info.repr;
        }
    }
    mir.sync_blocks_from_flat();

    // Dedup conflicts by (value, reason) — worklist rounds revisit joins.
    let mut seen: BTreeSet<(u64, String)> = BTreeSet::new();
    conflicts.retain(|c| seen.insert((c.value_id.get(), c.reason.clone())));
}

/// Phase R inter-procedural step: propagate return types along
/// `CallStatic` edges to a bounded deterministic fixpoint. Seeds come from
/// callees' `Return` value types and from `FunctionType.result_type`
/// (Phase P signature metadata). Sorted iteration + hard round cap keep
/// the result byte-identical regardless of thread count.
pub fn propagate_returns(
    mirs: &mut BTreeMap<String, MirFunction>,
    model: &fruitter_core::snapshot::SnapshotModel,
    conflicts: &mut Vec<TypeConflict>,
) {
    use fruitter_core::types::CoreType;
    // Exact class-name resolution for signature result types.
    let mut class_by_name: BTreeMap<String, fruitter_core::ids::ClassId> = BTreeMap::new();
    for (cid, c) in &model.classes {
        class_by_name.entry(c.name.clone()).or_insert(*cid);
    }
    let seed_for = |f: &fruitter_core::snapshot::FunctionInfo| -> DartType {
        let Some(sig) = &f.signature else {
            return DartType::bottom();
        };
        let Some(name) = &sig.result_type_name else {
            return DartType::bottom();
        };
        match name.as_str() {
            "int" => DartType::primitive(PrimitiveKind::Int),
            "double" => DartType::primitive(PrimitiveKind::Double),
            "String" => DartType::primitive(PrimitiveKind::String),
            "bool" => DartType::primitive(PrimitiveKind::Bool),
            "Null" => DartType::primitive(PrimitiveKind::Null),
            _ => class_by_name
                .get(name)
                .map(|cid| DartType::exact_class(*cid))
                .unwrap_or_else(DartType::bottom),
        }
    };
    let compute_returns =
        |mirs: &BTreeMap<String, MirFunction>| -> BTreeMap<fruitter_core::ids::FuncId, DartType> {
            let mut out: BTreeMap<fruitter_core::ids::FuncId, DartType> = BTreeMap::new();
            for f in model.functions.values() {
                let seed = seed_for(f);
                if !matches!(seed.core, CoreType::Bottom) {
                    out.insert(f.id, seed);
                }
            }
            for mir in mirs.values() {
                for ins in &mir.instructions {
                    if let MirOp::Return(Some(v)) = &ins.op
                        && let Some(info) = mir.value_info.get(v)
                        && !matches!(info.hard_type.core, CoreType::Bottom)
                    {
                        let e = out
                            .entry(mir.func_id)
                            .or_insert_with(|| info.hard_type.clone());
                        if *e != info.hard_type {
                            *e = fruitter_core::types::join(e, &info.hard_type);
                        }
                    }
                }
            }
            out
        };

    for _round in 0..8 {
        let returns = compute_returns(mirs);
        // Per-function updates depend only on the round's `returns`
        // snapshot, so mirs can be processed in parallel; conflicts are
        // merged back in BTreeMap (sorted-key) order for determinism.
        use rayon::prelude::*;
        let mut mir_vec: Vec<&mut MirFunction> = mirs.values_mut().collect();
        let per_mir: Vec<(bool, Vec<TypeConflict>)> = mir_vec
            .par_iter_mut()
            .map(|mir| {
                let mut local_conflicts = Vec::new();
                let mut touched = false;
                for idx in 0..mir.instructions.len() {
                    let (target, def) = match &mir.instructions[idx].op {
                        MirOp::CallStatic { target, .. } => (*target, mir.instructions[idx].def),
                        _ => continue,
                    };
                    let (Some(t), Some(d)) = (target, def) else {
                        continue;
                    };
                    let Some(rt) = returns.get(&t) else {
                        continue;
                    };
                    if matches!(rt.core, CoreType::Bottom) {
                        continue;
                    }
                    let cur = mir
                        .value_info
                        .get(&d)
                        .map(|i| i.hard_type.clone())
                        .unwrap_or_else(|| mir.instructions[idx].ty.clone());
                    let joined = join_with_hierarchy_diagnosed(
                        &cur,
                        rt,
                        &model.classes,
                        mir.func_id,
                        d,
                        &mut local_conflicts,
                    );
                    if joined != cur {
                        mir.instructions[idx].ty = joined.clone();
                        let entry = mir.value_info.entry(d).or_default();
                        entry.hard_type = joined;
                        touched = true;
                    }
                }
                if touched {
                    mir.sync_blocks_from_flat();
                }
                (touched, local_conflicts)
            })
            .collect();
        let mut changed = false;
        for (touched, mut cf) in per_mir {
            changed |= touched;
            conflicts.append(&mut cf);
        }
        if !changed {
            break;
        }
    }
    // Dedup conflicts by (value, reason).
    let mut seen: BTreeSet<(u64, String)> = BTreeSet::new();
    conflicts.retain(|c| seen.insert((c.value_id.get(), c.reason.clone())));
}

/// Seed return type for one function from its `FunctionType` signature
/// (Plan v12: GUI pre-seeds its per-function `return_types` map from
/// `FunctionInfo.signature.result_type_name` at load time so single-function
/// lifts match CLI `propagate_returns` quality without a full analysis).
pub fn signature_return_type(
    f: &fruitter_core::snapshot::FunctionInfo,
    model: &fruitter_core::snapshot::SnapshotModel,
) -> DartType {
    let Some(sig) = &f.signature else {
        return DartType::bottom();
    };
    let Some(name) = &sig.result_type_name else {
        return DartType::bottom();
    };
    match name.as_str() {
        "int" => DartType::primitive(PrimitiveKind::Int),
        "double" => DartType::primitive(PrimitiveKind::Double),
        "String" => DartType::primitive(PrimitiveKind::String),
        "bool" => DartType::primitive(PrimitiveKind::Bool),
        "Null" => DartType::primitive(PrimitiveKind::Null),
        _ => model
            .classes
            .values()
            .find(|c| &c.name == name)
            .map(|c| DartType::exact_class(c.id))
            .unwrap_or_else(DartType::bottom),
    }
}

/// Pre-seeded `FuncId -> return type` map from signature metadata alone
/// (no lifting; GUI Rule 22 quick-view parity).
pub fn signature_return_types(
    model: &fruitter_core::snapshot::SnapshotModel,
) -> BTreeMap<fruitter_core::ids::FuncId, DartType> {
    let mut out = BTreeMap::new();
    for f in model.functions.values() {
        let ty = signature_return_type(f, model);
        if !matches!(ty.core, fruitter_core::types::CoreType::Bottom) {
            out.insert(f.id, ty);
        }
    }
    out
}

/// GUI single-function inference (Plan v12, Rule 22): local inference plus
/// call-site joins against a precomputed `return_types` table (signature
/// seeds, or the lightweight table from `analyze_lightweight`). Mirrors
/// what `propagate_returns` would have done inter-procedurally, without
/// needing every other function's MIR resident.
pub fn infer_single_function_with_returns(
    mir: &mut MirFunction,
    model: &fruitter_core::snapshot::SnapshotModel,
    hints: &BTreeMap<String, String>,
    return_types: &BTreeMap<fruitter_core::ids::FuncId, DartType>,
    conflicts: &mut Vec<TypeConflict>,
) {
    infer_with_classes(mir, hints, conflicts, &model.classes);
    let mut touched = false;
    for idx in 0..mir.instructions.len() {
        let (target, def) = match &mir.instructions[idx].op {
            MirOp::CallStatic { target, .. } => (*target, mir.instructions[idx].def),
            _ => continue,
        };
        let (Some(t), Some(d)) = (target, def) else {
            continue;
        };
        let Some(rt) = return_types.get(&t) else {
            continue;
        };
        if matches!(rt.core, fruitter_core::types::CoreType::Bottom) {
            continue;
        }
        let cur = mir
            .value_info
            .get(&d)
            .map(|i| i.hard_type.clone())
            .unwrap_or_else(|| mir.instructions[idx].ty.clone());
        let joined =
            join_with_hierarchy_diagnosed(&cur, rt, &model.classes, mir.func_id, d, conflicts);
        if joined != cur {
            mir.instructions[idx].ty = joined.clone();
            let entry = mir.value_info.entry(d).or_default();
            entry.hard_type = joined;
            touched = true;
        }
    }
    if touched {
        mir.sync_blocks_from_flat();
    }
    // Dedup conflicts by (value, reason), matching infer/propagate.
    let mut seen: BTreeSet<(u64, String)> = BTreeSet::new();
    conflicts.retain(|c| seen.insert((c.value_id.get(), c.reason.clone())));
}

/// Program-wide field type synthesis keyed by `(class_hint, offset)`.
pub fn field_types(mirs: &BTreeMap<String, MirFunction>) -> BTreeMap<String, DartType> {
    let mut by_def_op: BTreeMap<ValueId, String> = BTreeMap::new();
    let mut out: BTreeMap<(String, u32), DartType> = BTreeMap::new();
    for mir in mirs.values() {
        by_def_op.clear();
        for ins in &mir.instructions {
            if let Some(d) = ins.def
                && let MirOp::AllocObject { class_hint, .. } = &ins.op
            {
                by_def_op.insert(d, class_hint.clone());
            }
        }
        for ins in &mir.instructions {
            let (base, offset, value_ty) = match &ins.op {
                MirOp::StoreField {
                    base,
                    offset,
                    value,
                } => (*base, *offset, Some(*value)),
                MirOp::LoadField { base, offset } => (*base, *offset, ins.def),
                _ => continue,
            };
            let Some(class) = by_def_op.get(&base) else {
                continue;
            };
            let ty = value_ty
                .and_then(|v| mir.value_info.get(&v))
                .map(|i| i.hard_type.clone())
                .unwrap_or_else(|| ins.ty.clone());
            if matches!(ty.core, fruitter_core::types::CoreType::Bottom) {
                continue;
            }
            let entry = out.entry((class.clone(), offset)).or_insert(ty.clone());
            if *entry != ty {
                *entry = fruitter_core::types::join(entry, &ty);
            }
        }
    }
    out.into_iter()
        .map(|((c, o), t)| (format!("{c}:0x{o:x}"), t))
        .collect()
}

pub fn mk_test_mir() -> MirFunction {
    use fruitter_core::ids::{BlockId, FuncId};
    let mut mir = MirFunction {
        func_id: FuncId::new(0x1000),
        addr: 0x1000,
        name: "f".to_owned(),
        entry: BlockId::new(0),
        params: Vec::new(),
        blocks: BTreeMap::new(),
        instructions: Vec::new(),
        value_info: BTreeMap::new(),
        owner_class_id: None,
        this_value: None,
        opaque_count: 0,
        unresolved_reg_count: 0,
    };
    let mut push = |id: usize, op: MirOp, def: Option<u64>, uses: Vec<u64>| {
        mir.instructions.push(fruitter_core::mir::MirInstr {
            id,
            addr: Some(0x1000 + id as u64 * 4),
            op,
            def: def.map(ValueId::new),
            uses: uses.into_iter().map(ValueId::new).collect(),
            ty: DartType::bottom(),
            repr: Representation::Unknown,
        });
    };
    push(0, MirOp::ConstInt { value: 7 }, Some(0), vec![]);
    push(1, MirOp::SmiTag(ValueId::new(0)), Some(1), vec![0]);
    push(2, MirOp::SmiUntag(ValueId::new(1)), Some(2), vec![1]);
    push(3, MirOp::Nop, None, vec![]);
    push(4, MirOp::Return(Some(ValueId::new(2))), None, vec![2]);
    mir
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn infers_primitive_propagation() {
        let mut mir = mk_test_mir();
        let mut conflicts = Vec::new();
        infer(&mut mir, &BTreeMap::new(), &mut conflicts);
        assert!(mir.value_info.values().any(|t| matches!(
            t.hard_type.core,
            fruitter_core::types::CoreType::Primitive(PrimitiveKind::Int)
        )));
        assert!(
            mir.instructions
                .iter()
                .all(|i| !matches!(i.op, MirOp::OpaqueAsm { .. }))
        );
    }

    #[test]
    fn return_types_propagate_across_call_static() {
        use fruitter_core::ids::{FuncId, PoolIdx};
        let _ = PoolIdx::new(0);
        // Callee returns ConstInt; caller stores CallStatic result in v10.
        let mut callee = mk_test_mir();
        callee.func_id = FuncId::new(0x2000);
        callee.addr = 0x2000;
        let mut caller = mk_test_mir();
        caller.instructions = vec![fruitter_core::mir::MirInstr {
            id: 0,
            addr: Some(0x1000),
            op: MirOp::CallStatic {
                target: Some(FuncId::new(0x2000)),
                selector: "callee".to_owned(),
                args: vec![],
            },
            def: Some(ValueId::new(10)),
            uses: vec![],
            ty: DartType::bottom(),
            repr: Representation::Unknown,
        }];
        caller
            .value_info
            .insert(ValueId::new(10), ValueTypeInfo::default());
        // Callee's Return uses v2 (SmiUntag of ConstInt) -> Int.
        let mut conflicts = Vec::new();
        infer(&mut callee, &BTreeMap::new(), &mut conflicts);
        let mut mirs: BTreeMap<String, MirFunction> = BTreeMap::from([
            (format!("{:08x}", callee.addr), callee),
            (format!("{:08x}", caller.addr), caller),
        ]);
        let model = fruitter_core::snapshot::SnapshotModel::default();
        propagate_returns(&mut mirs, &model, &mut conflicts);
        let caller = &mirs["00001000"];
        assert!(matches!(
            caller.value_info[&ValueId::new(10)].hard_type.core,
            fruitter_core::types::CoreType::Primitive(PrimitiveKind::Int)
        ));
    }

    #[test]
    fn map_hint_is_soft_only_and_never_infects_hard_type() {
        let mut mir = mk_test_mir();
        // receiver value 0 (ConstInt), [] call with a fresh def.
        mir.instructions.push(fruitter_core::mir::MirInstr {
            id: 10,
            addr: Some(0x1100),
            op: MirOp::CallSwitchable {
                receiver: Some(ValueId::new(0)),
                selector: "[]".to_owned(),
                pool: None,
                args_desc: None,
                args: Vec::new(),
            },
            def: Some(ValueId::new(10)),
            uses: vec![ValueId::new(0)],
            ty: DartType::bottom(),
            repr: Representation::Unknown,
        });
        mir.value_info
            .insert(ValueId::new(10), ValueTypeInfo::default());
        let hints = BTreeMap::from([("1000".to_owned(), "Map<String, dynamic>".to_owned())]);
        let mut conflicts = Vec::new();
        infer(&mut mir, &hints, &mut conflicts);
        let receiver_info = &mir.value_info[&ValueId::new(0)];
        assert!(
            receiver_info.soft_hints.iter().any(|h| matches!(
                h.suggested_type.core,
                fruitter_core::types::CoreType::Map(_, _)
            )),
            "soft hint must land on receiver: {receiver_info:?}"
        );
        // hard_type of the receiver stays its ConstInt fact.
        assert!(matches!(
            receiver_info.hard_type.core,
            fruitter_core::types::CoreType::Primitive(PrimitiveKind::Int)
        ));
        // The call's own hard type is NOT Map (hint never forced into ty).
        let call_info = &mir.value_info[&ValueId::new(10)];
        assert!(!matches!(
            call_info.hard_type.core,
            fruitter_core::types::CoreType::Map(_, _)
        ));
    }
}
