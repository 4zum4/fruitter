//! Fruitter deobfuscation engine: deterministic two-stage passes, finite
//! lattice type inference and thresholded rename resolution.

pub mod p0_classifier;
pub mod p1_abi_normalize;
pub mod p2_fingerprint;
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

    let mut manager = PassManager::new();
    manager.add(Box::new(ObfuscationClassifier));
    manager.add(Box::new(FuzzySdkFingerprintPass {
        db: sig_db.cloned(),
        penalize_mismatch,
        ..Default::default()
    }));
    manager.add(Box::new(ChannelAndEndpointExtractor::new(model)));
    manager.add(Box::new(SelectorJsonPass::new(min_json_keys)));
    let report = manager.run(model, &ids);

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
