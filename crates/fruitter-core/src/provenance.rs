//! Provenance and confidence bookkeeping. No name is ever emitted without a
//! reason and a heuristic score.

use crate::ids::{ClassId, FuncId};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;

/// Threshold below which a rename is only emitted as a `// hint:` comment.
pub const DEFAULT_MIN_CONFIDENCE: f32 = 0.75;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Provenance {
    /// Name came straight from the snapshot (unobfuscated build or Dart VM intrinsic).
    OriginalSnapshot,
    /// `package:` library URI survived obfuscation.
    LibraryUriPreserved { uri: String },
    /// Two independent frontends agreed (Blutter + Jadart).
    MergedFrontend { source: String },
    /// Weighted fuzzy fingerprint of pool constants + callee profile.
    FuzzyFingerprint { sig_id: String },
    /// `[]` / `[]=` selector pattern with a constant string key.
    SelectorJsonKey { key: String },
    /// MethodChannel / EventChannel literal.
    PlatformChannel { channel: String },
    /// Constant string literal anchored in a pool or instruction.
    StringAnchor { literal: String },
    /// Finite-lattice type-flow inference.
    TypeFlowInferred,
    /// Structural fallback: only used as a tie-breaker, never as sole evidence.
    StructuralFallback,
    /// Matched against a real unobfuscated build of the same app (`siggen`).
    PairedGroundTruth { uri: String },
    /// User supplied signature database.
    SignatureDb { sig_id: String },
    /// Cross-app SDK corpus match (`db.paired == false`): the DB came from a
    /// DIFFERENT app/SDK corpus than the target (`app1_sigs -> app2_obf`).
    SdkCorpusMatch { sig_id: String, uri: String },
    /// Same-app paired match (`db.paired == true`): upper-bound evaluation only.
    PairedSameApp { uri: String },
}

impl Provenance {
    /// Stable weight used by the deterministic rename resolver. Weights are
    /// intentionally conservative; they are calibrated in Phase 3 against a
    /// real obfuscated/plain build pair.
    pub fn base_weight(&self) -> f32 {
        match self {
            Self::OriginalSnapshot => 1.0,
            Self::LibraryUriPreserved { .. } => 0.90,
            Self::MergedFrontend { .. } => 0.92,
            Self::PairedGroundTruth { .. } => 0.95,
            Self::PairedSameApp { .. } => 0.95,
            Self::SdkCorpusMatch { .. } => 0.88,
            Self::SignatureDb { .. } => 0.88,
            Self::SelectorJsonKey { .. } => 0.86,
            Self::PlatformChannel { .. } => 0.84,
            Self::StringAnchor { .. } => 0.70,
            Self::FuzzyFingerprint { .. } => 0.78,
            Self::TypeFlowInferred => 0.65,
            Self::StructuralFallback => 0.30,
        }
    }
}

/// Deterministic hint ordering: `(-score, name, provenance)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hint {
    pub candidate: String,
    pub provenance: Provenance,
    /// Stored as millesimal integer to keep JSON byte-for-byte deterministic
    /// (no floating point formatting differences).
    pub score_millis: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnnotatedName {
    pub raw_name: String,
    pub resolved_name: String,
    pub is_obfuscated: bool,
    pub provenance: Provenance,
    pub score_millis: u32,
    /// Sorted by `(-score_millis, candidate, provenance)`.
    pub hints: Vec<Hint>,
}

impl AnnotatedName {
    pub fn original(name: impl Into<String>) -> Self {
        let name = name.into();
        Self {
            raw_name: name.clone(),
            resolved_name: name,
            is_obfuscated: false,
            provenance: Provenance::OriginalSnapshot,
            score_millis: 1000,
            hints: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SymbolKey {
    Function { addr: u64 },
    Class { class_id: u64 },
    Field { class_id: u64, offset: u32 },
    Library { uri: String },
}

impl SymbolKey {
    pub fn sort_key(&self) -> String {
        match self {
            Self::Function { addr } => format!("F:{addr:016x}"),
            Self::Class { class_id } => format!("C:{class_id:016x}"),
            Self::Field { class_id, offset } => format!("D:{class_id:016x}:{offset:08x}"),
            Self::Library { uri } => format!("L:{uri}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenameVote {
    pub key: SymbolKey,
    pub candidate: String,
    pub provenance: Provenance,
    pub score_millis: u32,
    pub func_id: Option<FuncId>,
    pub class_id: Option<ClassId>,
    pub reason: String,
}

impl RenameVote {
    pub fn new(
        key: SymbolKey,
        candidate: impl Into<String>,
        provenance: Provenance,
        score_millis: u32,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            key,
            candidate: candidate.into(),
            provenance,
            score_millis,
            func_id: None,
            class_id: None,
            reason: reason.into(),
        }
    }

    /// Votes are sorted by `(-score, -weight, candidate, provenance, reason)`.
    pub fn cmp_deterministic(&self, other: &Self) -> Ordering {
        other
            .score_millis
            .cmp(&self.score_millis)
            .then_with(|| {
                other
                    .provenance
                    .base_weight()
                    .partial_cmp(&self.provenance.base_weight())
                    .unwrap_or(Ordering::Equal)
            })
            .then_with(|| self.candidate.cmp(&other.candidate))
            .then_with(|| self.provenance.cmp(&other.provenance))
            .then_with(|| self.reason.cmp(&other.reason))
    }
}

pub fn to_millis(score: f32) -> u32 {
    if !score.is_finite() {
        return 0;
    }
    (score.clamp(0.0, 1.0) * 1000.0).round() as u32
}
