//! Stage A pass 2b: BinDiff-style iterative call-graph + class-guided
//! propagation from high-confidence fingerprint anchors (`SdkCorpusMatch` /
//! `PairedSameApp`).
//!
//! Why: `p2_fingerprint` requires rare-constant or strong standalone anchors,
//! so it misses small/constant-less helper methods even when their owner class
//! or caller/callee neighbors are already firmly anchored. This pass aligns
//! remaining obfuscated methods inside unanimously-anchored classes and across
//! direct call-graph edges (including ARM64 tail-calls) using a re-weighted
//! local + relational similarity score with contradiction penalties and 1-to-1
//! greedy matching.

use crate::p0_classifier::is_obfuscated;
use crate::p2_fingerprint::{
    Signature, SignatureDb, callee_sizes, cfg_shape, features, idf_jaccard_bp, multiset_jaccard_bp,
    op_bigrams, structural_bp, weighted_jaccard_bp,
};
use fruitter_core::ids::{ClassId, FuncId};
use fruitter_core::lir::LirOp;
use fruitter_core::provenance::{Provenance, RenameVote, SymbolKey};
use fruitter_core::snapshot::{FunctionInfo, SnapshotModel};
use std::collections::{BTreeMap, BTreeSet, HashSet};

const MAX_ROUNDS: usize = 6;
const RARE_DF_LIMIT: u32 = 8;
const CONTRADICTION_PENALTY_BP: u32 = 2500;
const NEIGHBOR_BONUS_BP: u32 = 800;
const NEIGHBOR_BONUS_CAP_BP: u32 = 1600;

fn sig_identity(sig: &Signature) -> String {
    format!("{}::{}::{}", sig.uri, sig.class_name, sig.name)
}

fn name_prefix(s: &str) -> &'static str {
    for p in ["get:", "set:", "init:", "dyn:"] {
        if s.starts_with(p) {
            return p;
        }
    }
    ""
}

fn valid_sig_name(name: &str) -> bool {
    !name.is_empty() && name != "<anonymous closure>" && !name.ends_with('>')
}

struct FuncFeatures {
    constants: BTreeSet<String>,
    selectors: BTreeSet<String>,
    bigrams: BTreeSet<String>,
    callee_sizes: Vec<usize>,
    cfg_blocks: u16,
    cfg_edges: u16,
    insns: usize,
}

impl FuncFeatures {
    fn of(model: &SnapshotModel, f: &FunctionInfo) -> Self {
        let (constants, selectors) = features(model, f);
        let bigrams = op_bigrams(f);
        let callee_sizes = callee_sizes(model, f);
        let (cfg_blocks, cfg_edges) = cfg_shape(f);
        Self {
            constants,
            selectors,
            bigrams,
            callee_sizes,
            cfg_blocks,
            cfg_edges,
            insns: f.instructions.len(),
        }
    }
}

fn pair_score_bp(
    db: &SignatureDb,
    ff: &FuncFeatures,
    fid: FuncId,
    sig: &Signature,
    matched: &BTreeMap<FuncId, &Signature>,
    target_callees: &BTreeMap<FuncId, BTreeSet<FuncId>>,
    target_callers: &BTreeMap<FuncId, BTreeSet<FuncId>>,
) -> (u32, u32, u32) {
    let op_bp = weighted_jaccard_bp(&ff.bigrams, &sig.op_bigrams);
    let size_bp = structural_bp(ff.insns, sig.instruction_count);

    let mut weighted_sum: u32 = op_bp * 35 + size_bp * 20;
    let mut total_weight: u32 = 35 + 20;

    if sig.cfg_blocks > 0 {
        let blk_bp = structural_bp(ff.cfg_blocks as usize, sig.cfg_blocks as usize);
        let edge_bp = structural_bp(ff.cfg_edges as usize, sig.cfg_edges as usize);
        let cfg_bp = (blk_bp + edge_bp) / 2;
        weighted_sum += cfg_bp * 15;
        total_weight += 15;
    }

    if !ff.callee_sizes.is_empty() || !sig.callee_sizes.is_empty() {
        let callee_bp = multiset_jaccard_bp(&ff.callee_sizes, &sig.callee_sizes);
        weighted_sum += callee_bp * 10;
        total_weight += 10;
    }

    if !ff.constants.is_empty() || !sig.constants.is_empty() {
        let const_bp = idf_jaccard_bp(&ff.constants, &sig.constants, &db.constant_df);
        weighted_sum += const_bp * 25;
        total_weight += 25;
    }

    if !ff.selectors.is_empty() || !sig.selectors.is_empty() {
        let sel_bp = weighted_jaccard_bp(&ff.selectors, &sig.selectors);
        weighted_sum += sel_bp * 15;
        total_weight += 15;
    }

    let mut score = weighted_sum / total_weight;

    // Rare-constant contradiction penalty: if either side owns a rare constant
    // (df <= 8) absent from the other, penalize heavily.
    let f_has_extra_rare = ff.constants.iter().any(|c| {
        !sig.constants.contains(c)
            && db.constant_df.get(c).copied().unwrap_or(u32::MAX) <= RARE_DF_LIMIT
    });
    let s_has_extra_rare = sig.constants.iter().any(|c| {
        !ff.constants.contains(c)
            && db.constant_df.get(c).copied().unwrap_or(u32::MAX) <= RARE_DF_LIMIT
    });
    if f_has_extra_rare || s_has_extra_rare {
        score = score.saturating_sub(CONTRADICTION_PENALTY_BP);
    }

    // Matched-neighbor agreement bonus (both callee and caller directions).
    let mut agreeing_neighbors = 0u32;
    if let Some(callees) = target_callees.get(&fid) {
        for c in callees {
            if let Some(csig) = matched.get(c)
                && sig.callee_identities.contains(&sig_identity(csig))
            {
                agreeing_neighbors += 1;
            }
        }
    }
    if let Some(callers) = target_callers.get(&fid) {
        for p in callers {
            if let Some(psig) = matched.get(p)
                && sig.caller_identities.contains(&sig_identity(psig))
            {
                agreeing_neighbors += 1;
            }
        }
    }
    let bonus = (agreeing_neighbors * NEIGHBOR_BONUS_BP).min(NEIGHBOR_BONUS_CAP_BP);
    score = score.saturating_add(bonus).min(10_000);

    (score, size_bp, op_bp)
}

fn build_target_call_graph(
    model: &SnapshotModel,
) -> (
    BTreeMap<FuncId, BTreeSet<FuncId>>,
    BTreeMap<FuncId, BTreeSet<FuncId>>,
) {
    let mut callees: BTreeMap<FuncId, BTreeSet<FuncId>> = BTreeMap::new();
    let mut callers: BTreeMap<FuncId, BTreeSet<FuncId>> = BTreeMap::new();
    for f in model.functions.values() {
        if f.is_stub {
            continue;
        }
        let internal_addrs: HashSet<u64> = f.instructions.iter().map(|i| i.addr).collect();
        let mut out: BTreeSet<FuncId> = BTreeSet::new();
        for &cid in &f.callees {
            if model.functions.contains_key(&cid) {
                out.insert(cid);
            }
        }
        for ins in &f.instructions {
            match &ins.op {
                LirOp::Call(c) => {
                    if let Some(t) = c.target {
                        let tid = FuncId::new(t);
                        if model.functions.contains_key(&tid) {
                            out.insert(tid);
                        }
                    }
                }
                LirOp::Branch {
                    target: Some(t), ..
                } => {
                    let tid = FuncId::new(*t);
                    if tid != f.id
                        && !internal_addrs.contains(t)
                        && model.functions.contains_key(&tid)
                    {
                        out.insert(tid);
                    }
                }
                _ => {}
            }
        }
        if !out.is_empty() {
            for &tid in &out {
                callers.entry(tid).or_default().insert(f.id);
            }
            callees.insert(f.id, out);
        }
    }
    (callees, callers)
}

#[derive(Clone)]
struct Proposal<'a> {
    func_id: FuncId,
    sig: &'a Signature,
    score_bp: u32,
    via: String,
}

/// Run iterative BinDiff-style class-guided + call-graph neighbor propagation
/// starting from high-confidence `p2_fingerprint` seed votes.
pub fn propagate(
    model: &SnapshotModel,
    db: &SignatureDb,
    seed_votes: &[RenameVote],
    penalize_mismatch: bool,
) -> Vec<RenameVote> {
    // Build initial anchor map from seed fingerprint votes.
    let mut matched: BTreeMap<FuncId, &Signature> = BTreeMap::new();
    let mut claimed_identities: BTreeSet<String> = BTreeSet::new();
    for v in seed_votes {
        if v.score_millis < 750 {
            continue;
        }
        let (SymbolKey::Function { addr }, sig_opt) = (&v.key, &v.provenance) else {
            continue;
        };
        let fid = FuncId::new(*addr);
        if matched.contains_key(&fid) {
            continue;
        }
        let sig = match sig_opt {
            Provenance::SdkCorpusMatch { sig_id, .. } => db.signatures.get(sig_id),
            Provenance::PairedSameApp { uri } => db
                .signatures
                .values()
                .find(|s| &s.uri == uri && s.name == v.candidate),
            _ => None,
        };
        if let Some(s) = sig {
            matched.insert(fid, s);
            claimed_identities.insert(sig_identity(s));
        }
    }
    if matched.is_empty() {
        return Vec::new();
    }

    let (target_callees, target_callers) = build_target_call_graph(model);

    // Corpus lookup indices.
    let mut by_class: BTreeMap<(String, String), Vec<&Signature>> = BTreeMap::new();
    let mut by_identity: BTreeMap<String, Vec<&Signature>> = BTreeMap::new();
    for sig in db.signatures.values() {
        if !valid_sig_name(&sig.name) {
            continue;
        }
        if !sig.class_name.is_empty() {
            by_class
                .entry((sig.uri.clone(), sig.class_name.clone()))
                .or_default()
                .push(sig);
        }
        by_identity.entry(sig_identity(sig)).or_default().push(sig);
    }

    // Lazily cached features for candidate target functions.
    let mut feat_cache: BTreeMap<FuncId, FuncFeatures> = BTreeMap::new();
    let get_feats = |fid: FuncId, cache: &mut BTreeMap<FuncId, FuncFeatures>| -> Option<()> {
        if cache.contains_key(&fid) {
            return Some(());
        }
        let f = model.functions.get(&fid)?;
        cache.insert(fid, FuncFeatures::of(model, f));
        Some(())
    };

    let mut emitted: Vec<RenameVote> = Vec::new();
    let class_ids: Vec<ClassId> = model.classes.keys().copied().collect();

    for round in 1..=MAX_ROUNDS {
        let mut proposals: Vec<Proposal<'_>> = Vec::new();

        // Strategy A: Class-Guided Alignment.
        for cid in &class_ids {
            let Some(class_info) = model.classes.get(cid) else {
                continue;
            };
            let mut votes_by_corpus_class: BTreeMap<(&str, &str), usize> = BTreeMap::new();
            let mut total_class_anchors = 0usize;
            for fid in &class_info.function_ids {
                if let Some(sig) = matched.get(fid)
                    && !sig.class_name.is_empty()
                {
                    *votes_by_corpus_class
                        .entry((sig.uri.as_str(), sig.class_name.as_str()))
                        .or_default() += 1;
                    total_class_anchors += 1;
                }
            }
            if total_class_anchors == 0 {
                continue;
            }
            let Some((&(uri, cname), &top_count)) =
                votes_by_corpus_class.iter().max_by_key(|(_, c)| *c)
            else {
                continue;
            };
            // Unanimous with 1 anchor, or >= 75% majority with >= 2 anchors.
            let consensus_ok = (total_class_anchors == 1 && top_count == 1)
                || (total_class_anchors >= 2 && top_count * 4 >= total_class_anchors * 3);
            if !consensus_ok {
                continue;
            }
            let Some(corpus_sigs) = by_class.get(&(uri.to_owned(), cname.to_owned())) else {
                continue;
            };
            let target_sz = class_info.function_ids.len().max(1);
            let corpus_sz = corpus_sigs.len().max(1);
            if target_sz > corpus_sz * 4 || corpus_sz > target_sz * 4 {
                continue;
            }
            let unmatched_funcs: Vec<&FunctionInfo> = class_info
                .function_ids
                .iter()
                .filter(|fid| !matched.contains_key(fid))
                .filter_map(|fid| model.functions.get(fid))
                .filter(|f| !f.is_stub && !f.is_closure && is_obfuscated(&f.raw_name))
                .collect();
            let unmatched_sigs: Vec<&Signature> = corpus_sigs
                .iter()
                .copied()
                .filter(|s| !claimed_identities.contains(&sig_identity(s)))
                .collect();
            if unmatched_funcs.is_empty() || unmatched_sigs.is_empty() {
                continue;
            }
            let unique_remaining = unmatched_funcs.len() == 1 && unmatched_sigs.len() == 1;
            let mut local_props: Vec<Proposal<'_>> = Vec::new();
            for f in &unmatched_funcs {
                if get_feats(f.id, &mut feat_cache).is_none() {
                    continue;
                }
                let ff = &feat_cache[&f.id];
                let f_pref = name_prefix(&f.raw_name);
                let mut scored: Vec<(&Signature, u32, u32, u32)> = Vec::new();
                for &sig in &unmatched_sigs {
                    if name_prefix(&sig.name) != f_pref {
                        continue;
                    }
                    let (score, size_bp, op_bp) = pair_score_bp(
                        db,
                        ff,
                        f.id,
                        sig,
                        &matched,
                        &target_callees,
                        &target_callers,
                    );
                    if score > 0 {
                        scored.push((sig, score, size_bp, op_bp));
                    }
                }
                scored.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.id.cmp(&b.0.id)));
                let Some(&(best_sig, best_score, best_size_bp, best_op_bp)) = scored.first() else {
                    continue;
                };
                let best_ident = sig_identity(best_sig);
                let second_score = scored
                    .iter()
                    .skip(1)
                    .find(|(s, _, _, _)| sig_identity(s) != best_ident)
                    .map(|(_, sc, _, _)| *sc)
                    .unwrap_or(0);
                let margin = best_score.saturating_sub(second_score);
                let accept = if ff.insns >= 6
                    && best_score >= 7800
                    && ((second_score == 0 && best_score >= 8200) || margin >= 700)
                {
                    true
                } else {
                    ff.insns >= 4
                        && unique_remaining
                        && total_class_anchors >= 2
                        && best_score >= 8200
                        && best_size_bp >= 8000
                        && best_op_bp >= 8000
                };
                if accept {
                    local_props.push(Proposal {
                        func_id: f.id,
                        sig: best_sig,
                        score_bp: best_score,
                        via: format!("class:{cname}:r{round}"),
                    });
                }
            }
            // Resolve class proposals 1-to-1 greedily.
            local_props.sort_by(|a, b| {
                b.score_bp
                    .cmp(&a.score_bp)
                    .then_with(|| a.func_id.cmp(&b.func_id))
                    .then_with(|| a.sig.id.cmp(&b.sig.id))
            });
            let mut local_funcs: BTreeSet<FuncId> = BTreeSet::new();
            let mut local_idents: BTreeSet<String> = BTreeSet::new();
            for p in local_props {
                let ident = sig_identity(p.sig);
                if local_funcs.insert(p.func_id) && local_idents.insert(ident) {
                    proposals.push(p);
                }
            }
        }

        // Strategy B: Call-Graph Neighbor Propagation.
        for (&anchor_fid, &anchor_sig) in &matched {
            // Forward: anchor -> callee.
            if !anchor_sig.callee_identities.is_empty()
                && let Some(t_callees) = target_callees.get(&anchor_fid)
            {
                let uf: Vec<&FunctionInfo> = t_callees
                    .iter()
                    .filter(|fid| !matched.contains_key(fid))
                    .filter_map(|fid| model.functions.get(fid))
                    .filter(|f| {
                        !f.is_stub
                            && !f.is_closure
                            && is_obfuscated(&f.raw_name)
                            && f.instructions.len() >= 6
                    })
                    .collect();
                let us: Vec<&Signature> = anchor_sig
                    .callee_identities
                    .iter()
                    .filter(|ident| !claimed_identities.contains(*ident))
                    .filter_map(|ident| by_identity.get(ident))
                    .flat_map(|v| v.iter().copied())
                    .collect();
                if !uf.is_empty() && !us.is_empty() && uf.len() <= 16 && us.len() <= 24 {
                    for f in &uf {
                        if get_feats(f.id, &mut feat_cache).is_none() {
                            continue;
                        }
                        let ff = &feat_cache[&f.id];
                        let f_pref = name_prefix(&f.raw_name);
                        let mut scored: Vec<(&Signature, u32)> = Vec::new();
                        for &sig in &us {
                            if name_prefix(&sig.name) != f_pref {
                                continue;
                            }
                            let (score, _, _) = pair_score_bp(
                                db,
                                ff,
                                f.id,
                                sig,
                                &matched,
                                &target_callees,
                                &target_callers,
                            );
                            if score > 0 {
                                scored.push((sig, score));
                            }
                        }
                        scored.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.id.cmp(&b.0.id)));
                        let Some(&(best_sig, best_score)) = scored.first() else {
                            continue;
                        };
                        let best_ident = sig_identity(best_sig);
                        let second_score = scored
                            .iter()
                            .skip(1)
                            .find(|(s, _)| sig_identity(s) != best_ident)
                            .map(|(_, sc)| *sc)
                            .unwrap_or(0);
                        let margin = best_score.saturating_sub(second_score);
                        if best_score >= 8200
                            && ((second_score == 0 && best_score >= 8500) || margin >= 800)
                        {
                            proposals.push(Proposal {
                                func_id: f.id,
                                sig: best_sig,
                                score_bp: best_score,
                                via: format!("callee_of:{}:r{round}", anchor_sig.name),
                            });
                        }
                    }
                }
            }

            // Backward: caller -> anchor.
            if !anchor_sig.caller_identities.is_empty()
                && let Some(t_callers) = target_callers.get(&anchor_fid)
            {
                let uf: Vec<&FunctionInfo> = t_callers
                    .iter()
                    .filter(|fid| !matched.contains_key(fid))
                    .filter_map(|fid| model.functions.get(fid))
                    .filter(|f| {
                        !f.is_stub
                            && !f.is_closure
                            && is_obfuscated(&f.raw_name)
                            && f.instructions.len() >= 8
                    })
                    .collect();
                let us: Vec<&Signature> = anchor_sig
                    .caller_identities
                    .iter()
                    .filter(|ident| !claimed_identities.contains(*ident))
                    .filter_map(|ident| by_identity.get(ident))
                    .flat_map(|v| v.iter().copied())
                    .collect();
                if !uf.is_empty() && !us.is_empty() && uf.len() <= 6 && us.len() <= 8 {
                    for f in &uf {
                        if get_feats(f.id, &mut feat_cache).is_none() {
                            continue;
                        }
                        let ff = &feat_cache[&f.id];
                        let f_pref = name_prefix(&f.raw_name);
                        let mut scored: Vec<(&Signature, u32)> = Vec::new();
                        for &sig in &us {
                            if name_prefix(&sig.name) != f_pref {
                                continue;
                            }
                            let (score, _, _) = pair_score_bp(
                                db,
                                ff,
                                f.id,
                                sig,
                                &matched,
                                &target_callees,
                                &target_callers,
                            );
                            if score > 0 {
                                scored.push((sig, score));
                            }
                        }
                        scored.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.id.cmp(&b.0.id)));
                        let Some(&(best_sig, best_score)) = scored.first() else {
                            continue;
                        };
                        let best_ident = sig_identity(best_sig);
                        let second_score = scored
                            .iter()
                            .skip(1)
                            .find(|(s, _)| sig_identity(s) != best_ident)
                            .map(|(_, sc)| *sc)
                            .unwrap_or(0);
                        let margin = best_score.saturating_sub(second_score);
                        if best_score >= 8600 && (second_score == 0 || margin >= 1000) {
                            proposals.push(Proposal {
                                func_id: f.id,
                                sig: best_sig,
                                score_bp: best_score,
                                via: format!("caller_of:{}:r{round}", anchor_sig.name),
                            });
                        }
                    }
                }
            }
        }

        // Global deterministic 1-to-1 resolution for this round.
        proposals.sort_by(|a, b| {
            b.score_bp
                .cmp(&a.score_bp)
                .then_with(|| a.func_id.cmp(&b.func_id))
                .then_with(|| a.sig.id.cmp(&b.sig.id))
        });

        let mut added = 0usize;
        for p in proposals {
            let ident = sig_identity(p.sig);
            if matched.contains_key(&p.func_id) || claimed_identities.contains(&ident) {
                continue;
            }
            let Some(f) = model.functions.get(&p.func_id) else {
                continue;
            };
            let mut score_millis = (p.score_bp / 10).clamp(760, 920);
            if penalize_mismatch {
                score_millis = score_millis * 800 / 1000;
            }
            matched.insert(p.func_id, p.sig);
            claimed_identities.insert(ident);
            emitted.push(RenameVote::new(
                SymbolKey::Function { addr: f.addr },
                p.sig.name.clone(),
                Provenance::GraphPropagated {
                    sig_id: p.sig.id.clone(),
                    uri: p.sig.uri.clone(),
                    via: p.via.clone(),
                },
                score_millis,
                format!("p2b_graph_propagate: score_bp={} via={}", p.score_bp, p.via),
            ));
            added += 1;
        }
        if added == 0 {
            break;
        }
    }

    emitted
}

#[cfg(test)]
mod tests {
    use super::*;
    use fruitter_core::lir::LirInstruction;
    use fruitter_core::snapshot::ClassInfo;

    fn mk_func(
        addr: u64,
        name: &str,
        uri: &str,
        class_name: &str,
        class_id: Option<ClassId>,
        lines: &[&str],
    ) -> FunctionInfo {
        let mut f = FunctionInfo::new(addr);
        f.raw_name = name.to_owned();
        f.library_uri = uri.to_owned();
        f.class_name = class_name.to_owned();
        f.class_id = class_id;
        f.instructions = lines
            .iter()
            .enumerate()
            .map(|(i, t)| LirInstruction::new(addr + 4 * i as u64, *t, vec![]))
            .collect();
        f
    }

    #[test]
    fn class_guided_alignment_recovers_constantless_sibling() {
        // Source (plain) model: class Auth with anchored `login` + constant-less `validate`.
        let mut src = SnapshotModel::default();
        let cid = ClassId::new(10);
        let login_lines = [
            "r0 = \"auth_token_unique_xyz\"",
            "r1 = 1",
            "add r2, r1, #2",
            "cmp r2, #3",
            "b.eq #0x1018",
            "r0 = 0",
            "ret",
        ];
        let val_lines = [
            "r0 = 1",
            "r1 = 2",
            "add r2, r0, r1",
            "sub r3, r2, #1",
            "cmp r3, #0",
            "b.ne #0x201c",
            "r0 = 0",
            "ret",
        ];
        let f_login = mk_func(
            0x1000,
            "login",
            "package:sdk/auth.dart",
            "Auth",
            Some(cid),
            &login_lines,
        );
        let f_val = mk_func(
            0x2000,
            "validate",
            "package:sdk/auth.dart",
            "Auth",
            Some(cid),
            &val_lines,
        );
        src.functions.insert(f_login.id, f_login);
        src.functions.insert(f_val.id, f_val);
        let db = SignatureDb::from_model(&src, false);

        // Target (obf) model: obfuscated class + obfuscated method names.
        let mut tgt = SnapshotModel::default();
        let tcid = ClassId::new(99);
        let mut t_login = mk_func(0x3000, "aB", "", "xY", Some(tcid), &login_lines);
        t_login.constants.insert("auth_token_unique_xyz".to_owned());
        let t_val = mk_func(0x4000, "cD", "", "xY", Some(tcid), &val_lines);
        tgt.functions.insert(t_login.id, t_login);
        tgt.functions.insert(t_val.id, t_val);
        tgt.classes.insert(
            tcid,
            ClassInfo {
                id: tcid,
                name: "xY".to_owned(),
                library_uri: String::new(),
                super_name: None,
                interfaces: vec![],
                mixins: vec![],
                size: None,
                source_file: String::new(),
                fields: BTreeSet::new(),
                function_ids: BTreeSet::from([FuncId::new(0x3000), FuncId::new(0x4000)]),
            },
        );
        let login_sig_id = db
            .signatures
            .values()
            .find(|s| s.name == "login")
            .unwrap()
            .id
            .clone();
        let seed = vec![RenameVote::new(
            SymbolKey::Function { addr: 0x3000 },
            "login",
            Provenance::SdkCorpusMatch {
                sig_id: login_sig_id,
                uri: "package:sdk/auth.dart".to_owned(),
            },
            900,
            "seed",
        )];

        let out1 = propagate(&tgt, &db, &seed, false);
        let out2 = propagate(&tgt, &db, &seed, false);
        assert_eq!(out1, out2, "propagation must be deterministic");
        assert!(
            out1.iter()
                .any(|v| v.key == (SymbolKey::Function { addr: 0x4000 })
                    && v.candidate == "validate"),
            "expected validate propagated: {out1:?}"
        );
    }

    #[test]
    fn call_graph_propagation_recovers_dwarf_callee_and_enforces_prefix() {
        let mut src = SnapshotModel::default();
        let caller_lines = [
            "r0 = \"unique_anchor_str\"",
            "r1 = 1",
            "add r2, r1, #2",
            "bl #0x2000",
            "cmp r0, #0",
            "b.eq #0x101c",
            "r0 = 0",
            "ret",
        ];
        let callee_lines = [
            "r0 = 1",
            "r1 = 2",
            "add r2, r0, r1",
            "sub r3, r2, #1",
            "cmp r3, #0",
            "b.ne #0x201c",
            "r0 = 0",
            "ret",
        ];
        let mut s_caller = mk_func(
            0x1000,
            "dispatch",
            "package:sdk/net.dart",
            "Net",
            None,
            &caller_lines,
        );
        s_caller.instructions[3] =
            LirInstruction::new(0x100c, "bl #0x2000", vec!["bl #0x2000".to_owned()]);
        let s_callee = mk_func(
            0x2000,
            "encodeFrame",
            "package:sdk/net.dart",
            "Net",
            None,
            &callee_lines,
        );
        src.functions.insert(s_caller.id, s_caller);
        src.functions.insert(s_callee.id, s_callee);
        let db = SignatureDb::from_model(&src, false);

        // Target DWARF model (no class info, sub_<hex> name).
        let mut tgt = SnapshotModel::default();
        let mut t_caller = mk_func(0x5000, "sub_5000", "", "", None, &caller_lines);
        t_caller.instructions[3] =
            LirInstruction::new(0x500c, "bl #0x6000", vec!["bl #0x6000".to_owned()]);
        t_caller.callees.insert(FuncId::new(0x6000));
        let t_callee = mk_func(0x6000, "sub_6000", "", "", None, &callee_lines);
        tgt.functions.insert(t_caller.id, t_caller);
        tgt.functions.insert(t_callee.id, t_callee);

        let caller_sig_id = db
            .signatures
            .values()
            .find(|s| s.name == "dispatch")
            .unwrap()
            .id
            .clone();
        let seed = vec![RenameVote::new(
            SymbolKey::Function { addr: 0x5000 },
            "dispatch",
            Provenance::SdkCorpusMatch {
                sig_id: caller_sig_id,
                uri: "package:sdk/net.dart".to_owned(),
            },
            900,
            "seed",
        )];

        let out = propagate(&tgt, &db, &seed, false);
        assert!(
            out.iter()
                .any(|v| v.key == (SymbolKey::Function { addr: 0x6000 })
                    && v.candidate == "encodeFrame"),
            "expected DWARF callee encodeFrame propagated: {out:?}"
        );

        // Prefix mismatch (`get:` vs plain) must be rejected.
        let mut tgt_getter = tgt.clone();
        tgt_getter
            .functions
            .get_mut(&FuncId::new(0x6000))
            .unwrap()
            .raw_name = "get:aBc".to_owned();
        let out_pref = propagate(&tgt_getter, &db, &seed, false);
        assert!(
            out_pref.is_empty(),
            "getter must not match plain method: {out_pref:?}"
        );
    }
}
