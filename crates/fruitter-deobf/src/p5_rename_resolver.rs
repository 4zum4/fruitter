//! Stage B pass 5: deterministic rename resolution. Every candidate vote is
//! sorted before selection; below `min_confidence` nothing is renamed and the
//! candidates are emitted as `hint:` metadata instead.

use crate::p0_classifier::is_obfuscated;
use fruitter_core::ids::FuncId;
use fruitter_core::provenance::{AnnotatedName, Hint, Provenance, RenameVote};
use fruitter_core::snapshot::SnapshotModel;
use std::collections::BTreeMap;

#[derive(Debug, Clone)]
struct Candidate {
    name: String,
    provenance: Provenance,
    score_millis: u32,
    reason: String,
}

fn group_votes(votes: Vec<RenameVote>) -> BTreeMap<String, Vec<RenameVote>> {
    let mut grouped: BTreeMap<String, Vec<RenameVote>> = BTreeMap::new();
    for v in votes {
        grouped.entry(v.key.sort_key()).or_default().push(v);
    }
    for group in grouped.values_mut() {
        group.sort_by(|a, b| a.cmp_deterministic(b));
    }
    grouped
}

fn candidates(votes: &[RenameVote]) -> Vec<Candidate> {
    let mut out: Vec<Candidate> = Vec::new();
    for v in votes {
        if let Some(existing) = out.iter_mut().find(|c| c.name == v.candidate) {
            if v.score_millis > existing.score_millis {
                existing.score_millis = v.score_millis;
                existing.provenance = v.provenance.clone();
                existing.reason = v.reason.clone();
            }
            continue;
        }
        out.push(Candidate {
            name: v.candidate.clone(),
            provenance: v.provenance.clone(),
            score_millis: v.score_millis,
            reason: v.reason.clone(),
        });
    }
    out.sort_by(|a, b| {
        b.score_millis
            .cmp(&a.score_millis)
            .then_with(|| {
                b.provenance
                    .base_weight()
                    .partial_cmp(&a.provenance.base_weight())
                    .unwrap()
            })
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.provenance.cmp(&b.provenance))
    });
    out
}

fn hints(candidates: &[Candidate]) -> Vec<Hint> {
    let mut out: Vec<Hint> = candidates
        .iter()
        .map(|c| Hint {
            candidate: c.name.clone(),
            provenance: c.provenance.clone(),
            score_millis: c.score_millis,
        })
        .collect();
    out.sort_by(|a, b| {
        b.score_millis
            .cmp(&a.score_millis)
            .then_with(|| a.candidate.cmp(&b.candidate))
            .then_with(|| a.provenance.cmp(&b.provenance))
    });
    out.truncate(8);
    out
}

pub fn resolve_functions(
    votes: Vec<RenameVote>,
    model: &SnapshotModel,
    min_conf: f32,
) -> BTreeMap<FuncId, AnnotatedName> {
    let threshold = (min_conf.clamp(0.0, 1.0) * 1000.0).round() as u32;
    let mut out = BTreeMap::new();
    for (key, group) in group_votes(votes) {
        let addr = match key
            .strip_prefix("F:")
            .and_then(|s| u64::from_str_radix(s, 16).ok())
        {
            Some(a) => a,
            None => continue,
        };
        let id = FuncId::new(addr);
        let Some(f) = model.functions.get(&id) else {
            continue;
        };
        let cands = candidates(&group);
        let all_hints = hints(&cands);
        let best = cands.first().cloned();
        let raw_obf = is_obfuscated(&f.raw_name);
        let annotated = match best {
            Some(best) if best.score_millis >= threshold && best.name != f.raw_name => {
                AnnotatedName {
                    raw_name: f.raw_name.clone(),
                    resolved_name: best.name,
                    is_obfuscated: raw_obf,
                    provenance: best.provenance,
                    score_millis: best.score_millis,
                    hints: all_hints,
                }
            }
            _ => AnnotatedName {
                raw_name: f.raw_name.clone(),
                resolved_name: f.raw_name.clone(),
                is_obfuscated: raw_obf,
                provenance: Provenance::OriginalSnapshot,
                score_millis: 0,
                hints: all_hints,
            },
        };
        out.insert(id, annotated);
    }
    out
}

pub fn resolve_fields(votes: Vec<RenameVote>, min_conf: f32) -> BTreeMap<String, AnnotatedName> {
    let threshold = (min_conf.clamp(0.0, 1.0) * 1000.0).round() as u32;
    let mut out = BTreeMap::new();
    for (key, group) in group_votes(votes) {
        if !key.starts_with("D:") {
            continue;
        }
        let cands = candidates(&group);
        let raw = cands
            .first()
            .map(|_| format!("field_{}", key.rsplit(':').next().unwrap_or("0")))
            .unwrap_or_else(|| key.clone());
        let best = cands.first().cloned();
        let annotated = match best {
            Some(b) if b.score_millis >= threshold => AnnotatedName {
                raw_name: raw,
                resolved_name: b.name,
                is_obfuscated: true,
                provenance: b.provenance,
                score_millis: b.score_millis,
                hints: hints(&cands),
            },
            _ => AnnotatedName {
                raw_name: raw,
                resolved_name: format!("/* hint: {} */ field", key),
                is_obfuscated: true,
                provenance: Provenance::OriginalSnapshot,
                score_millis: 0,
                hints: hints(&cands),
            },
        };
        out.insert(key, annotated);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use fruitter_core::provenance::{SymbolKey, to_millis};
    use fruitter_core::snapshot::FunctionInfo;

    fn model() -> SnapshotModel {
        let mut m = SnapshotModel::default();
        let mut f = FunctionInfo::new(0x1000);
        f.raw_name = "a".to_owned();
        m.functions.insert(f.id, f);
        m
    }

    #[test]
    fn applies_threshold_and_keeps_hints() {
        let low = RenameVote::new(
            SymbolKey::Function { addr: 0x1000 },
            "maybe",
            Provenance::StructuralFallback,
            to_millis(0.40),
            "weak",
        );
        let resolved = resolve_functions(vec![low], &model(), 0.75);
        let a = &resolved[&FuncId::new(0x1000)];
        assert_eq!(a.resolved_name, "a");
        assert_eq!(a.hints.len(), 1);

        let high = RenameVote::new(
            SymbolKey::Function { addr: 0x1000 },
            "fromJson",
            Provenance::PairedGroundTruth {
                uri: "package:demo/main.dart".to_owned(),
            },
            to_millis(0.95),
            "paired",
        );
        let resolved = resolve_functions(vec![high], &model(), 0.75);
        assert_eq!(resolved[&FuncId::new(0x1000)].resolved_name, "fromJson");
    }

    #[test]
    fn sort_is_independent_of_vote_order() {
        let a = RenameVote::new(
            SymbolKey::Function { addr: 0x1000 },
            "x",
            Provenance::StringAnchor {
                literal: "x".into(),
            },
            700,
            "r1",
        );
        let b = RenameVote::new(
            SymbolKey::Function { addr: 0x1000 },
            "y",
            Provenance::PairedGroundTruth { uri: "u".into() },
            900,
            "r2",
        );
        let m = model();
        let r1 = resolve_functions(vec![a.clone(), b.clone()], &m, 0.75);
        let r2 = resolve_functions(vec![b, a], &m, 0.75);
        assert_eq!(
            serde_json::to_string(&r1).unwrap(),
            serde_json::to_string(&r2).unwrap()
        );
    }
}
