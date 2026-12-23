//! Fruitter deobfuscation engine: deterministic two-stage passes, finite
//! lattice type inference and thresholded rename resolution.

pub mod p0_classifier;
pub mod p1_abi_normalize;
pub mod p2_fingerprint;
pub mod p2b_graph_propagate;
pub mod p3_type_inference;
pub mod p4_anchors;
pub mod p4_selector_json;
pub mod p5_rename_resolver;
pub mod pairing;

use fruitter_core::ids::FuncId;
use fruitter_core::pass::PassManager;
use fruitter_core::provenance::{AnnotatedName, DEFAULT_MIN_CONFIDENCE, RenameVote, SymbolKey};
use fruitter_core::snapshot::SnapshotModel;
use fruitter_core::types::DartType;
use fruitter_core::types::TypeConflict;
use fruitter_core::{MirFunction, verify_mir, verify_ssa};
use fruitter_lifter::{ArchLifter, arm64};
use p0_classifier::{ObfuscationClassifier, is_obfuscated};
use p2_fingerprint::{FuzzySdkFingerprintPass, SignatureDb};
use p4_anchors::ChannelAndEndpointExtractor;
use p4_selector_json::SelectorJsonPass;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DeobfResult {
    pub functions: BTreeMap<String, AnnotatedName>,
    pub fields: BTreeMap<String, AnnotatedName>,
    pub provenance_counts: BTreeMap<String, usize>,
    pub opaque_ratio: f64,
    pub opaque_instructions: usize,
    pub total_instructions: usize,
    pub normalized_instructions: usize,
    pub type_conflicts: Vec<TypeConflict>,
    pub verify_errors: Vec<String>,
    pub lifted_functions: usize,
    pub pass_votes: usize,
    pub per_pass: BTreeMap<String, usize>,
    pub min_confidence: f32,
    pub warnings: Vec<String>,
    /// Typed, normalized MIR retained for the emitters (keyed by `addr:08x`).
    pub mirs: BTreeMap<String, MirFunction>,
    pub ssa_functions: usize,
    pub ssa_phi_nodes: usize,
    pub ssa_verify_errors: Vec<String>,
    pub anchors: Vec<AnchorFinding>,
    pub unresolved_reg_ratio: f64,
    pub unresolved_instructions: usize,
    pub effective_unsolved_ratio: f64,
    pub call_graph_resolution_rate: f64,
    pub resolved_call_sites: usize,
    pub dynamic_call_sites: usize,
    pub field_types: BTreeMap<String, DartType>,
    /// HIR structural verification errors (Rule 7); filled by the emit
    /// layer in the CLI (deobf cannot depend on emit).
    #[serde(default)]
    pub hir_verify_errors: Vec<String>,
    /// Structured/total instruction counts from the single HIR emission
    /// pass over all MIRs (filled by the emit layer; 0 = not computed).
    #[serde(default, skip)]
    pub hir_structured_instructions: usize,
    #[serde(default, skip)]
    pub hir_total_instructions: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorFinding {
    pub kind: String,
    pub value: String,
}

fn symbol_key_addr(key: &SymbolKey) -> Option<u64> {
    if let SymbolKey::Function { addr } = key {
        Some(*addr)
    } else {
        None
    }
}

/// Shared vote collection + rename resolution used by both the CLI
/// pipeline and `analyze_lightweight` (Plan v12 parity, Rule 22):
/// identical passes, one-to-one fingerprint constraint and resolver
/// thresholds, so GUI renames match CLI renames vote-for-vote.
fn resolve_votes(
    model: &SnapshotModel,
    ids: &[FuncId],
    sig_db: Option<&SignatureDb>,
    min_conf: f32,
    min_json_keys: usize,
    penalize_mismatch: bool,
) -> (
    BTreeMap<FuncId, AnnotatedName>,
    BTreeMap<String, AnnotatedName>,
    Vec<RenameVote>,
    fruitter_core::pass::PassReport,
) {
    let mut manager = PassManager::new();
    manager.add(Box::new(ObfuscationClassifier));
    manager.add(Box::new(FuzzySdkFingerprintPass {
        db: sig_db.cloned(),
        penalize_mismatch,
        ..Default::default()
    }));
    manager.add(Box::new(ChannelAndEndpointExtractor::new(model)));
    manager.add(Box::new(SelectorJsonPass::new(min_json_keys)));
    let mut report = manager.run(model, ids);

    let mut func_votes: Vec<RenameVote> = report
        .votes
        .iter()
        .filter(|v| symbol_key_addr(&v.key).is_some())
        .cloned()
        .collect();
    // One-to-one fingerprint constraint: a single corpus signature may
    // rename at most one target function. Identical sibling methods
    // (measured on Immich: the same sig matched 3 distinct gesture
    // recognizer callbacks) otherwise produce duplicate false positives.
    // Keep the highest-scored vote per sig_id (ties: smallest address).
    {
        use fruitter_core::provenance::Provenance;
        let mut by_sig: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (i, v) in func_votes.iter().enumerate() {
            let sig_id = match &v.provenance {
                Provenance::SdkCorpusMatch { sig_id, .. } => Some(sig_id.clone()),
                Provenance::FuzzyFingerprint { sig_id } => Some(sig_id.clone()),
                _ => None,
            };
            if let Some(id) = sig_id {
                by_sig.entry(id).or_default().push(i);
            }
        }
        let mut drop_idx: std::collections::BTreeSet<usize> = std::collections::BTreeSet::new();
        for idxs in by_sig.values() {
            if idxs.len() < 2 {
                continue;
            }
            let keep = idxs
                .iter()
                .min_by(|a, b| {
                    let (va, vb) = (&func_votes[**a], &func_votes[**b]);
                    vb.score_millis
                        .cmp(&va.score_millis)
                        .then_with(|| symbol_key_addr(&va.key).cmp(&symbol_key_addr(&vb.key)))
                })
                .copied()
                .unwrap();
            for i in idxs {
                if *i != keep {
                    drop_idx.insert(*i);
                }
            }
        }
        if !drop_idx.is_empty() {
            let mut kept = Vec::with_capacity(func_votes.len() - drop_idx.len());
            for (i, v) in func_votes.into_iter().enumerate() {
                if !drop_idx.contains(&i) {
                    kept.push(v);
                }
            }
            func_votes = kept;
        }
    }
    // BinDiff-style iterative call-graph + class-guided propagation from
    // high-confidence fingerprint anchors (runs identically for CLI and GUI).
    if let Some(db) = sig_db {
        let prop_votes = p2b_graph_propagate::propagate(model, db, &func_votes, penalize_mismatch);
        report
            .per_pass
            .insert("p2b_graph_propagate".to_owned(), prop_votes.len());
        report.votes.extend(prop_votes.iter().cloned());
        func_votes.extend(prop_votes);
    }
    let field_votes: Vec<RenameVote> = report
        .votes
        .iter()
        .filter(|v| matches!(v.key, SymbolKey::Field { .. }))
        .cloned()
        .collect();

    let mut resolved = p5_rename_resolver::resolve_functions(func_votes.clone(), model, min_conf);
    for f in model.functions.values() {
        resolved
            .entry(f.id)
            .or_insert_with(|| AnnotatedName::original(&f.raw_name));
    }
    let fields = p5_rename_resolver::resolve_fields(field_votes, min_conf);
    (resolved, fields, func_votes, report)
}

pub fn analyze(model: &SnapshotModel, sig_db: Option<&SignatureDb>, min_conf: f32) -> DeobfResult {
    analyze_with_options(model, sig_db, min_conf, 3, false)
}

pub fn analyze_with_options(
    model: &SnapshotModel,
    sig_db: Option<&SignatureDb>,
    min_conf: f32,
    min_json_keys: usize,
    penalize_mismatch: bool,
) -> DeobfResult {
    let min_conf = if min_conf.is_finite() {
        min_conf.clamp(0.0, 1.0)
    } else {
        DEFAULT_MIN_CONFIDENCE
    };
    let mut ids: Vec<FuncId> = model
        .functions
        .keys()
        .copied()
        .filter(|id| !model.functions[id].is_stub)
        .collect();
    ids.sort();

    let (resolved, fields, func_votes, report) = resolve_votes(
        model,
        &ids,
        sig_db,
        min_conf,
        min_json_keys,
        penalize_mismatch,
    );

    // MIR passes: lift -> normalize -> finite-lattice inference -> verify.
    let lifter = arm64();
    let mut hints: BTreeMap<String, String> = BTreeMap::new();
    for v in &func_votes {
        if matches!(v.candidate.as_str(), "fromJson" | "toJson")
            && let Some(addr) = symbol_key_addr(&v.key)
        {
            hints
                .entry(format!("{addr:x}"))
                .or_insert_with(|| "Map<String, dynamic>".to_owned());
        }
    }

    let mut mirs: BTreeMap<String, MirFunction> = BTreeMap::new();
    let mut conflicts = Vec::new();
    let mut verify_errors = Vec::new();
    let mut opaque_instructions = 0usize;
    let mut unresolved_instructions = 0usize;
    let mut total_instructions = 0usize;
    let mut normalized_instructions = 0usize;
    let mut ssa_functions = 0usize;
    let mut ssa_phi_nodes = 0usize;
    let mut ssa_verify_errors = Vec::new();
    let mut resolved_call_sites = 0usize;
    let mut dynamic_call_sites = 0usize;
    // Parallel lift/SSA/MIR pipeline (Phase K follow-up): per-function
    // work is independent; results are folded back in `ids` order so
    // every aggregate (and the mirs map insertion order) is identical
    // regardless of thread count.
    {
        use rayon::prelude::*;
        struct LiftedOne {
            key: String,
            mir: MirFunction,
            ssa_errors: Vec<String>,
            phi_nodes: usize,
            opaque: usize,
            unresolved: usize,
            total: usize,
            resolved_calls: usize,
            dynamic_calls: usize,
            normalized: usize,
            conflicts: Vec<TypeConflict>,
            verify_errors: Vec<String>,
        }
        let lifted_all: Vec<Option<LiftedOne>> = ids
            .par_iter()
            .map(|id| {
                let f = model.functions.get(id)?;
                let lifted = lifter.lift(model, f);
                let ssa_errors: Vec<String> = verify_ssa(&lifted.cfg, &lifted.ssa)
                    .iter()
                    .map(|err| format!("{:x}: {}", f.addr, err.message))
                    .collect();
                let phi_nodes = lifted
                    .ssa
                    .blocks
                    .values()
                    .flat_map(|stmts| stmts.iter())
                    .filter(|s| s.is_phi)
                    .count();
                let mut mir = lifted.mir;
                let (opaque, unresolved, total) = (
                    mir.opaque_count,
                    mir.unresolved_reg_count,
                    mir.instructions.len(),
                );
                let (mut resolved_calls, mut dynamic_calls) = (0usize, 0usize);
                for ins in &mir.instructions {
                    use fruitter_core::mir::MirOp;
                    match &ins.op {
                        MirOp::CallStatic {
                            target: Some(_), ..
                        }
                        | MirOp::CallRuntimeStub {
                            target: Some(_), ..
                        } => {
                            resolved_calls += 1;
                        }
                        MirOp::CallSwitchable { .. }
                        | MirOp::CallDispatchTable { .. }
                        | MirOp::CallClosure { .. }
                        | MirOp::CallStatic { .. }
                        | MirOp::CallRuntimeStub { .. }
                        | MirOp::IndirectCall(_) => {
                            dynamic_calls += 1;
                        }
                        _ => {}
                    }
                }
                let normalized = p1_abi_normalize::normalize(&mut mir);
                let mut local_conflicts = Vec::new();
                p3_type_inference::infer_with_classes(
                    &mut mir,
                    &hints,
                    &mut local_conflicts,
                    &model.classes,
                );
                let verify_errors: Vec<String> = verify_mir(&mir)
                    .iter()
                    .map(|err| format!("{:x}: {}", f.addr, err.message))
                    .collect();
                Some(LiftedOne {
                    key: format!("{:08x}", f.addr),
                    mir,
                    ssa_errors,
                    phi_nodes,
                    opaque,
                    unresolved,
                    total,
                    resolved_calls,
                    dynamic_calls,
                    normalized,
                    conflicts: local_conflicts,
                    verify_errors,
                })
            })
            .collect();
        for one in lifted_all.into_iter().flatten() {
            ssa_verify_errors.extend(one.ssa_errors);
            ssa_phi_nodes += one.phi_nodes;
            ssa_functions += 1;
            opaque_instructions += one.opaque;
            unresolved_instructions += one.unresolved;
            total_instructions += one.total;
            resolved_call_sites += one.resolved_calls;
            dynamic_call_sites += one.dynamic_calls;
            normalized_instructions += one.normalized;
            conflicts.extend(one.conflicts);
            verify_errors.extend(one.verify_errors);
            mirs.insert(one.key, one.mir);
        }
    }
    // Phase R: inter-procedural return-type propagation (deterministic
    // fixpoint over sorted FuncIds; seeds include FunctionType signatures).
    p3_type_inference::propagate_returns(&mut mirs, model, &mut conflicts);

    let field_types = p3_type_inference::field_types(&mirs);
    let call_graph_resolution_rate = {
        let den = resolved_call_sites + dynamic_call_sites;
        if den == 0 {
            0.0
        } else {
            resolved_call_sites as f64 / den as f64
        }
    };

    let mut provenance_counts: BTreeMap<String, usize> = BTreeMap::new();
    for a in resolved.values() {
        if a.resolved_name != a.raw_name {
            *provenance_counts
                .entry(format!("{:?}", a.provenance))
                .or_default() += 1;
        }
    }

    let obf_count = ids
        .iter()
        .filter(|id| {
            model
                .functions
                .get(id)
                .is_some_and(|f| is_obfuscated(&f.raw_name))
        })
        .count();
    let mut warnings = model.warnings.clone();
    warnings.push(format!(
        "functions analyzed: {}, obfuscated names detected: {}, votes: {}",
        ids.len(),
        obf_count,
        report.votes.len()
    ));

    DeobfResult {
        functions: resolved
            .into_iter()
            .map(|(id, a)| (format!("{:08x}", id.get()), a))
            .collect(),
        fields,
        provenance_counts,
        opaque_ratio: if total_instructions == 0 {
            0.0
        } else {
            opaque_instructions as f64 / total_instructions as f64
        },
        opaque_instructions,
        total_instructions,
        unresolved_reg_ratio: if total_instructions == 0 {
            0.0
        } else {
            unresolved_instructions as f64 / total_instructions as f64
        },
        unresolved_instructions,
        effective_unsolved_ratio: if total_instructions == 0 {
            0.0
        } else {
            (opaque_instructions + unresolved_instructions) as f64 / total_instructions as f64
        },
        call_graph_resolution_rate,
        resolved_call_sites,
        dynamic_call_sites,
        field_types,
        hir_verify_errors: Vec::new(),
        hir_structured_instructions: 0,
        hir_total_instructions: 0,
        normalized_instructions,
        type_conflicts: conflicts,
        verify_errors,
        lifted_functions: mirs.len(),
        pass_votes: report.votes.len(),
        per_pass: report.per_pass,
        min_confidence: min_conf,
        warnings,
        mirs,
        ssa_functions,
        ssa_phi_nodes,
        ssa_verify_errors,
        anchors: p4_anchors::channel_strings(model)
            .into_iter()
            .map(|value| AnchorFinding {
                kind: "PlatformChannel".to_owned(),
                value,
            })
            .chain(
                p4_anchors::endpoint_strings(model)
                    .into_iter()
                    .map(|value| AnchorFinding {
                        kind: "Endpoint".to_owned(),
                        value,
                    }),
            )
            .collect(),
    }
}

/// Streaming cousin of [`DeobfResult`] for long-lived GUI sessions
/// (Plan v12, Rule 22): identical vote resolution and per-function
/// lift/normalize/infer statistics, but **no bulk `mirs` map is retained** —
/// each function's MIR is dropped as soon as its summary is recorded, so a
/// 155k-function app costs summaries only, never gigabytes of MIR.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LightweightDeobfResult {
    pub functions: BTreeMap<String, AnnotatedName>,
    pub fields: BTreeMap<String, AnnotatedName>,
    pub field_types: BTreeMap<String, DartType>,
    /// `FuncId -> return type` after signature seeding + lightweight
    /// fixpoint over `CallStatic` return-dependency summaries.
    pub return_types: BTreeMap<FuncId, DartType>,
    pub anchors: Vec<AnchorFinding>,
    pub provenance_counts: BTreeMap<String, usize>,
    pub opaque_ratio: f64,
    pub opaque_instructions: usize,
    pub total_instructions: usize,
    pub unresolved_instructions: usize,
    pub normalized_instructions: usize,
    pub unresolved_reg_ratio: f64,
    pub effective_unsolved_ratio: f64,
    pub lifted_functions: usize,
    pub type_conflict_count: usize,
    pub pass_votes: usize,
    pub per_pass: BTreeMap<String, usize>,
    pub min_confidence: f32,
    pub warnings: Vec<String>,
    /// True when `cancel` fired mid-scan; statistics are partial.
    pub cancelled: bool,
}

/// Per-function summary retained by the streaming pass (replaces the MIR).
struct FnSummary {
    id: FuncId,
    /// Concrete return type joined from `Return` values (pre-propagation).
    concrete_return: Option<DartType>,
    /// `Return` value is the def of a `CallStatic` to this target: the
    /// function's return type follows the target's (dependency edge).
    return_dep: Option<FuncId>,
    field_types: BTreeMap<String, DartType>,
    opaque: usize,
    unresolved: usize,
    total: usize,
    normalized: usize,
    resolved_calls: usize,
    dynamic_calls: usize,
    conflicts: usize,
}

/// GUI entry point (Plan v12 Phase 0/5): same passes/resolver as
/// [`analyze_with_options`], streaming lift+normalize+infer per function
/// on `pool` (or the global rayon pool), honouring `cancel` and reporting
/// `(done, total)` through `progress`. MIRs are never retained.
#[allow(clippy::too_many_arguments)]
pub fn analyze_lightweight(
    model: &SnapshotModel,
    sig_db: Option<&SignatureDb>,
    min_conf: f32,
    min_json_keys: usize,
    penalize_mismatch: bool,
    pool: Option<&rayon::ThreadPool>,
    cancel: &std::sync::atomic::AtomicBool,
    progress: &(dyn Fn(usize, usize) + Sync + Send),
) -> LightweightDeobfResult {
    use fruitter_core::types::CoreType;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let min_conf = if min_conf.is_finite() {
        min_conf.clamp(0.0, 1.0)
    } else {
        DEFAULT_MIN_CONFIDENCE
    };
    let mut ids: Vec<FuncId> = model
        .functions
        .keys()
        .copied()
        .filter(|id| !model.functions[id].is_stub)
        .collect();
    ids.sort();
    let total_ids = ids.len();

    // Rule 23 (v12.2 #3): Pass 0–4 vote collection inside `resolve_votes`
    // must run on the caller's bounded pool, never the global rayon pool
    // (which would saturate every core behind the GUI's back).
    let run_votes = || {
        resolve_votes(
            model,
            &ids,
            sig_db,
            min_conf,
            min_json_keys,
            penalize_mismatch,
        )
    };
    let (resolved, fields, func_votes, report) = match pool {
        Some(pool) => pool.install(run_votes),
        None => run_votes(),
    };

    let lifter = arm64();
    let mut hints: BTreeMap<String, String> = BTreeMap::new();
    for v in &func_votes {
        if matches!(v.candidate.as_str(), "fromJson" | "toJson")
            && let Some(addr) = symbol_key_addr(&v.key)
        {
            hints
                .entry(format!("{addr:x}"))
                .or_insert_with(|| "Map<String, dynamic>".to_owned());
        }
    }

    let done = AtomicUsize::new(0);
    let summarize = |id: &FuncId| -> Option<FnSummary> {
        if cancel.load(Ordering::Relaxed) {
            return None;
        }
        let f = model.functions.get(id)?;
        let lifted = lifter.lift(model, f);
        let mut mir = lifted.mir;
        let (opaque, unresolved, total) = (
            mir.opaque_count,
            mir.unresolved_reg_count,
            mir.instructions.len(),
        );
        let (mut resolved_calls, mut dynamic_calls) = (0usize, 0usize);
        for ins in &mir.instructions {
            use fruitter_core::mir::MirOp;
            match &ins.op {
                MirOp::CallStatic {
                    target: Some(_), ..
                }
                | MirOp::CallRuntimeStub {
                    target: Some(_), ..
                } => resolved_calls += 1,
                MirOp::CallSwitchable { .. }
                | MirOp::CallDispatchTable { .. }
                | MirOp::CallClosure { .. }
                | MirOp::CallStatic { .. }
                | MirOp::CallRuntimeStub { .. }
                | MirOp::IndirectCall(_) => dynamic_calls += 1,
                _ => {}
            }
        }
        let normalized = p1_abi_normalize::normalize(&mut mir);
        let mut conflicts = Vec::new();
        p3_type_inference::infer_with_classes(&mut mir, &hints, &mut conflicts, &model.classes);
        let conflict_count = conflicts.len();

        // Return summary: concrete joined type + CallStatic dependency.
        let mut concrete_return: Option<DartType> = None;
        let mut return_dep: Option<FuncId> = None;
        let def_op: BTreeMap<_, _> = mir
            .instructions
            .iter()
            .filter_map(|ins| ins.def.map(|d| (d, &ins.op)))
            .collect();
        for ins in &mir.instructions {
            if let fruitter_core::mir::MirOp::Return(Some(v)) = &ins.op {
                if let Some(info) = mir.value_info.get(v)
                    && !matches!(info.hard_type.core, CoreType::Bottom)
                {
                    concrete_return = Some(match concrete_return {
                        None => info.hard_type.clone(),
                        Some(prev) => fruitter_core::types::join(&prev, &info.hard_type),
                    });
                }
                if let Some(fruitter_core::mir::MirOp::CallStatic {
                    target: Some(t), ..
                }) = def_op.get(v).copied()
                {
                    return_dep = Some(*t);
                }
            }
        }

        // Field types for this function only (mirrors `field_types` logic
        // over a one-function universe; merged by join below).
        let mut by_def_op: BTreeMap<fruitter_core::ids::ValueId, String> = BTreeMap::new();
        for ins in &mir.instructions {
            if let Some(d) = ins.def
                && let fruitter_core::mir::MirOp::AllocObject { class_hint, .. } = &ins.op
            {
                by_def_op.insert(d, class_hint.clone());
            }
        }
        let mut field_types: BTreeMap<String, DartType> = BTreeMap::new();
        for ins in &mir.instructions {
            let (base, offset, value_ty) = match &ins.op {
                fruitter_core::mir::MirOp::StoreField {
                    base,
                    offset,
                    value,
                } => (*base, *offset, Some(*value)),
                fruitter_core::mir::MirOp::LoadField { base, offset } => (*base, *offset, ins.def),
                _ => continue,
            };
            let Some(class) = by_def_op.get(&base) else {
                continue;
            };
            let ty = value_ty
                .and_then(|v| mir.value_info.get(&v))
                .map(|i| i.hard_type.clone())
                .unwrap_or_else(|| ins.ty.clone());
            if matches!(ty.core, CoreType::Bottom) {
                continue;
            }
            let key = format!("{class}:0x{offset:x}");
            let entry = field_types.entry(key).or_insert_with(|| ty.clone());
            if *entry != ty {
                *entry = fruitter_core::types::join(entry, &ty);
            }
        }

        let n = done.fetch_add(1, Ordering::Relaxed) + 1;
        progress(n, total_ids);
        Some(FnSummary {
            id: *id,
            concrete_return,
            return_dep,
            field_types,
            opaque,
            unresolved,
            total,
            normalized,
            resolved_calls,
            dynamic_calls,
            conflicts: conflict_count,
        })
        // `mir` dropped here — the streaming guarantee.
    };

    let summaries: Vec<Option<FnSummary>> = {
        use rayon::prelude::*;
        let run = |ids: &[FuncId]| ids.par_iter().map(&summarize).collect::<Vec<_>>();
        match pool {
            Some(p) => p.install(|| run(&ids)),
            None => run(&ids),
        }
    };
    let cancelled = cancel.load(Ordering::Relaxed);

    // Lightweight return-type fixpoint over summaries only.
    let mut return_types = p3_type_inference::signature_return_types(model);
    for s in summaries.iter().flatten() {
        if let Some(ty) = &s.concrete_return {
            let e = return_types.entry(s.id).or_insert_with(|| ty.clone());
            if *e != *ty {
                *e = fruitter_core::types::join(e, ty);
            }
        }
    }
    for _ in 0..8 {
        let mut changed = false;
        for s in summaries.iter().flatten() {
            let Some(dep) = s.return_dep else { continue };
            let Some(dep_ty) = return_types.get(&dep).cloned() else {
                continue;
            };
            let e = return_types.entry(s.id).or_insert_with(|| dep_ty.clone());
            if *e != dep_ty {
                let joined = fruitter_core::types::join(e, &dep_ty);
                if joined != *e {
                    *e = joined;
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }

    let (mut opaque_instructions, mut unresolved_instructions) = (0usize, 0usize);
    let (mut total_instructions, mut normalized_instructions) = (0usize, 0usize);
    let (mut resolved_call_sites, mut dynamic_call_sites) = (0usize, 0usize);
    let mut type_conflict_count = 0usize;
    let mut field_types: BTreeMap<String, DartType> = BTreeMap::new();
    let mut lifted = 0usize;
    for s in summaries.iter().flatten() {
        lifted += 1;
        opaque_instructions += s.opaque;
        unresolved_instructions += s.unresolved;
        total_instructions += s.total;
        normalized_instructions += s.normalized;
        resolved_call_sites += s.resolved_calls;
        dynamic_call_sites += s.dynamic_calls;
        type_conflict_count += s.conflicts;
        for (k, ty) in &s.field_types {
            let e = field_types.entry(k.clone()).or_insert_with(|| ty.clone());
            if *e != *ty {
                *e = fruitter_core::types::join(e, ty);
            }
        }
    }

    let mut provenance_counts: BTreeMap<String, usize> = BTreeMap::new();
    for a in resolved.values() {
        if a.resolved_name != a.raw_name {
            *provenance_counts
                .entry(format!("{:?}", a.provenance))
                .or_default() += 1;
        }
    }
    let obf_count = ids
        .iter()
        .filter(|id| {
            model
                .functions
                .get(id)
                .is_some_and(|f| is_obfuscated(&f.raw_name))
        })
        .count();
    let mut warnings = model.warnings.clone();
    warnings.push(format!(
        "functions analyzed (lightweight): {}, obfuscated names detected: {}, votes: {}",
        ids.len(),
        obf_count,
        report.votes.len()
    ));
    if cancelled {
        warnings.push("analyze_lightweight cancelled by caller; statistics are partial".into());
    }

    // Call-site counters mirror analyze()'s; the lightweight surface omits
    // them (the GUI derives call-graph stats from its `XrefIndex`).
    let _ = (resolved_call_sites, dynamic_call_sites);

    LightweightDeobfResult {
        functions: resolved
            .into_iter()
            .map(|(id, a)| (format!("{:08x}", id.get()), a))
            .collect(),
        fields,
        field_types,
        return_types,
        anchors: p4_anchors::channel_strings(model)
            .into_iter()
            .map(|value| AnchorFinding {
                kind: "PlatformChannel".to_owned(),
                value,
            })
            .chain(
                p4_anchors::endpoint_strings(model)
                    .into_iter()
                    .map(|value| AnchorFinding {
                        kind: "Endpoint".to_owned(),
                        value,
                    }),
            )
            .collect(),
        provenance_counts,
        opaque_ratio: if total_instructions == 0 {
            0.0
        } else {
            opaque_instructions as f64 / total_instructions as f64
        },
        opaque_instructions,
        total_instructions,
        unresolved_instructions,
        normalized_instructions,
        unresolved_reg_ratio: if total_instructions == 0 {
            0.0
        } else {
            unresolved_instructions as f64 / total_instructions as f64
        },
        effective_unsolved_ratio: if total_instructions == 0 {
            0.0
        } else {
            (opaque_instructions + unresolved_instructions) as f64 / total_instructions as f64
        },
        lifted_functions: lifted,
        type_conflict_count,
        pass_votes: report.votes.len(),
        per_pass: report.per_pass,
        min_confidence: min_conf,
        warnings,
        cancelled,
    }
}
