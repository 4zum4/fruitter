//! Hybrid reconciliation between two frontends. Conflicts are recorded as
//! warnings; the primary frontend always wins on addresses.

use fruitter_core::provenance::Provenance;
use fruitter_core::snapshot::{SnapshotModel, SnapshotSource};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileWarning {
    pub func_id: u64,
    pub primary: String,
    pub secondary: String,
    pub reason: String,
}

pub struct HybridReconciler;

impl HybridReconciler {
    /// Merge `secondary` names into `primary`. Names are only taken when the
    /// secondary source agrees with a non-obfuscated primary name; ambiguity
    /// is logged instead of guessed.
    pub fn reconcile(
        primary: &SnapshotModel,
        secondary: &SnapshotModel,
    ) -> (SnapshotModel, Vec<ReconcileWarning>) {
        let mut merged = primary.clone();
        merged.source = SnapshotSource::Merged;
        let mut warnings = Vec::new();

        for (id, other) in &secondary.functions {
            match primary.functions.get(id) {
                None => warnings.push(ReconcileWarning {
                    func_id: id.get(),
                    primary: "<missing>".to_owned(),
                    secondary: other.raw_name.clone(),
                    reason: "secondary function address not present in primary".to_owned(),
                }),
                Some(main) if main.raw_name != other.raw_name => {
                    if looks_obfuscated(&main.raw_name) && !looks_obfuscated(&other.raw_name) {
                        if let Some(f) = merged.functions.get_mut(id) {
                            f.constants.insert(format!(
                                "merged-name:{}:{}",
                                Provenance::MergedFrontend {
                                    source: "jadart".to_owned()
                                }
                                .base_weight(),
                                other.raw_name
                            ));
                        }
                    } else {
                        warnings.push(ReconcileWarning {
                            func_id: id.get(),
                            primary: main.raw_name.clone(),
                            secondary: other.raw_name.clone(),
                            reason: "conflicting names, neither clearly obfuscated".to_owned(),
                        });
                    }
                }
                Some(_) => {}
            }
        }

        for (idx, entry) in &secondary.pool {
            if !merged.pool.contains_key(idx) {
                merged.pool.insert(*idx, entry.clone());
            }
        }
        merged.warnings.extend(
            warnings
                .iter()
                .map(|w| format!("reconcile @ {}: {}", w.func_id, w.reason)),
        );
        (merged, warnings)
    }
}

fn looks_obfuscated(name: &str) -> bool {
    let n = name.trim_matches(|c: char| !c.is_alphanumeric());
    n.len() <= 3 && n.chars().any(|c| c.is_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fruitter_core::ids::{FuncId, PoolIdx};
    use fruitter_core::snapshot::{FunctionInfo, PoolEntry};

    fn model(name: &str) -> SnapshotModel {
        let mut m = SnapshotModel::default();
        let mut f = FunctionInfo::new(0x100);
        f.raw_name = name.to_owned();
        m.functions.insert(FuncId::new(0x100), f);
        m.pool.insert(PoolIdx::new(8), PoolEntry::Null);
        m
    }

    #[test]
    fn takes_unobfuscated_name_and_logs_conflict() {
        let (merged, warns) = HybridReconciler::reconcile(&model("a"), &model("fromJson"));
        let f = &merged.functions[&FuncId::new(0x100)];
        assert!(f.constants.iter().any(|c| c.contains("fromJson")));
        assert!(warns.is_empty());

        let (_, warns) = HybridReconciler::reconcile(&model("alpha"), &model("beta"));
        assert_eq!(warns.len(), 1);
    }
}
