//! Pair functions between an obfuscated build and its unobfuscated twin.
//!
//! Obfuscation changes class and method names but not the order in which the
//! compiler emits functions inside a library. We use `(library URI, ordinal)`
//! as the primary identity, falling back to `(library, class, ordinal)` when
//! both sides kept a readable class name. Content similarity is reported as a
//! confidence so a silent mismatch never masquerades as ground truth.

use crate::p2_fingerprint::{features, fnv1a};
use fruitter_core::ids::FuncId;
use fruitter_core::snapshot::{FunctionInfo, SnapshotModel};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PairedFunction {
    pub plain: u64,
    pub obfuscated: u64,
    pub uri: String,
    pub ordinal: u32,
    pub confidence: f32,
}

fn index_by_uri(model: &SnapshotModel) -> BTreeMap<String, Vec<&FunctionInfo>> {
    let mut groups: BTreeMap<String, Vec<&FunctionInfo>> = BTreeMap::new();
    for f in model.functions.values().filter(|f| !f.is_stub) {
        groups.entry(f.library_uri.clone()).or_default().push(f);
    }
    for v in groups.values_mut() {
        v.sort_by_key(|f| f.addr);
    }
    groups
}

fn jaccard(a: &std::collections::BTreeSet<String>, b: &std::collections::BTreeSet<String>) -> f32 {
    if a.is_empty() && b.is_empty() {
        return 0.0;
    }
    let inter = a.intersection(b).count() as f32;
    let union = a.union(b).count() as f32;
    if union == 0.0 { 0.0 } else { inter / union }
}

pub fn pair_functions(plain: &SnapshotModel, obf: &SnapshotModel) -> Vec<PairedFunction> {
    let plain_groups = index_by_uri(plain);
    let obf_groups = index_by_uri(obf);
    let mut out = Vec::new();
    for (uri, plain_funcs) in &plain_groups {
        let Some(obf_funcs) = obf_groups.get(uri) else {
            continue;
        };
        for (ordinal, (pf, of)) in plain_funcs.iter().zip(obf_funcs.iter()).enumerate() {
            let (pconst, psel) = features(plain, pf);
            let (oconst, osel) = features(obf, of);
            let confidence = 0.6 * jaccard(&pconst, &oconst) + 0.4 * jaccard(&psel, &osel);
            out.push(PairedFunction {
                plain: pf.addr,
                obfuscated: of.addr,
                uri: uri.clone(),
                ordinal: ordinal as u32,
                confidence,
            });
        }
    }
    out.sort_by(|a, b| {
        a.uri
            .cmp(&b.uri)
            .then_with(|| a.ordinal.cmp(&b.ordinal))
            .then_with(|| a.plain.cmp(&b.plain))
    });
    out
}

/// Stable identity string for a function, independent of obfuscated names.
pub fn function_identity(uri: &str, ordinal: u32) -> String {
    format!("{:016x}", fnv1a(&format!("{uri}\u{1f}{ordinal:08x}")))
}

pub fn lookup_plain(plain: &SnapshotModel, addr: u64) -> Option<&FunctionInfo> {
    plain.functions.get(&FuncId::new(addr))
}

pub fn lookup_obf(obf: &SnapshotModel, addr: u64) -> Option<&FunctionInfo> {
    obf.functions.get(&FuncId::new(addr))
}
