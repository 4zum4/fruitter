//! Stage A pass 0: distinguish genuinely obfuscated symbols from originals.
//! The classifier never renames by itself; it only supplies an `is_obfuscated`
//! signal to the resolver and leaves readable names untouched.

use fruitter_core::ids::FuncId;
use fruitter_core::pass::{Pass, PassStage};
use fruitter_core::provenance::{Provenance, RenameVote, SymbolKey};
use fruitter_core::snapshot::SnapshotModel;

/// Operators, constructors and framework lifecycle names that the obfuscator
/// cannot change (they are referenced by the VM / by dynamic invocation).
pub const INVARIANT_NAMES: &[&str] = &[
    "[]",
    "[]=",
    "==",
    "+",
    "-",
    "*",
    "/",
    "<",
    ">",
    "<=",
    ">=",
    "%",
    "~",
    "hashCode",
    "toString",
    "noSuchMethod",
    "call",
    "main",
    "build",
    "initState",
    "dispose",
    "setState",
    "didChangeDependencies",
    "fromJson",
    "toJson",
    "invokeMethod",
    "then",
    "catchError",
    "whenComplete",
    "runApp",
    "init",
    "visit",
    "accept",
];

pub fn is_obfuscated(name: &str) -> bool {
    let n = name.trim();
    if n.is_empty() || INVARIANT_NAMES.contains(&n) {
        return false;
    }
    // DWARF-synthesized anonymous function names (`sub_<hex>`).
    if n.strip_prefix("sub_")
        .is_some_and(|h| !h.is_empty() && h.chars().all(|c| c.is_ascii_hexdigit()))
    {
        return true;
    }
    // Dart --obfuscate produces very short identifiers with *mixed* case
    // (wFb, rFb, Xgd, dNa) as well as lowercase ones (a, x1).
    if (1..=4).contains(&n.len())
        && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && n.chars().any(|c| c.is_ascii_alphabetic())
        && !n.contains("::")
    {
        // Exclude common short readable identifiers / enum constants.
        if !matches!(
            n.to_ascii_lowercase().as_str(),
            "get" | "set" | "run" | "int" | "map" | "new" | "var" | "csv"
        ) {
            return true;
        }
    }
    // Longer random-looking identifiers: very few vowels and no word separator.
    let lower = n.to_ascii_lowercase();
    let vowels = lower
        .chars()
        .filter(|c| matches!(c, 'a' | 'e' | 'i' | 'o' | 'u' | 'y'))
        .count();
    let letters = lower.chars().filter(|c| c.is_ascii_alphabetic()).count();
    letters >= 5 && vowels * 5 <= letters && !n.contains('_') && !n.contains('$')
}

pub struct ObfuscationClassifier;

impl Pass for ObfuscationClassifier {
    fn name(&self) -> &'static str {
        "p0_classifier"
    }

    fn stage(&self) -> PassStage {
        PassStage::StageA
    }

    fn run_func(&self, model: &SnapshotModel, func_id: FuncId) -> Vec<RenameVote> {
        let Some(f) = model.functions.get(&func_id) else {
            return Vec::new();
        };
        if !is_obfuscated(&f.raw_name) {
            return Vec::new();
        }
        let mut votes = Vec::new();
        // A preserved `package:` URI is a legitimate (weak) provenance source:
        // it tells us which library the function belongs to even when the
        // method name itself was mangled.
        if !f.library_uri.is_empty() {
            let file = f.library_uri.rsplit('/').next().unwrap_or(&f.library_uri);
            let stem = file.split('.').next().unwrap_or(file);
            if !stem.is_empty() && !is_obfuscated(stem) {
                votes.push(RenameVote::new(
                    SymbolKey::Function { addr: f.addr },
                    format!("{stem}::<anon@{:x}>", f.addr),
                    Provenance::LibraryUriPreserved {
                        uri: f.library_uri.clone(),
                    },
                    500,
                    "library URI survived obfuscation",
                ));
            }
        }
        votes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_short_and_readable_names() {
        assert!(is_obfuscated("a"));
        assert!(is_obfuscated("x1"));
        assert!(is_obfuscated("qzrkx"));
        assert!(!is_obfuscated("fromJson"));
        assert!(!is_obfuscated("[]"));
        assert!(!is_obfuscated("build"));
        assert!(!is_obfuscated("main"));
        assert!(is_obfuscated("sub_1a2b3c"));
        assert!(!is_obfuscated("subscribe"));
    }
}
