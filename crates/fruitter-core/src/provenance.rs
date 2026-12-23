//! Provenance and confidence bookkeeping. No name is ever emitted without a
//! reason and a heuristic score.

use crate::ids::{ClassId, FuncId, ValueId};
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
    /// BinDiff-style call-graph / class-guided iterative propagation from
    /// high-confidence fingerprint anchors (`p2b_graph_propagate`).
    GraphPropagated {
        sig_id: String,
        uri: String,
        via: String,
    },
    /// User rename applied at the GUI/overlay layer only (Plan v12, Rule 24).
    /// MUST stay last: the derived `Ord` order of every variant above is a
    /// tie-breaker in the deterministic rename resolver, and this variant
    /// never participates in `PassManager` voting — it only labels names
    /// already resolved into `NameOverlay`.
    UserRenamed,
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
            Self::GraphPropagated { .. } => 0.85,
            Self::SignatureDb { .. } => 0.88,
            Self::SelectorJsonKey { .. } => 0.86,
            Self::PlatformChannel { .. } => 0.84,
            Self::StringAnchor { .. } => 0.70,
            Self::FuzzyFingerprint { .. } => 0.78,
            Self::TypeFlowInferred => 0.65,
            Self::StructuralFallback => 0.30,
            Self::UserRenamed => 1.0,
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

/// True object byte offset for a raw tagged-pointer immediate (Plan v12,
/// Rule 24): heap pointers carry a +1 tag, so odd immediates address byte
/// `offset + 1` and negative immediates wrap through the tag word.
/// Single source of truth shared by `NameOverlay` keys and the emitters.
pub fn normalized_byte_offset(offset: u32) -> i64 {
    let signed = offset as i32;
    if signed < 0 {
        (signed + 1) as i64
    } else if offset % 2 == 1 {
        (offset + 1) as i64
    } else {
        offset as i64
    }
}

/// Normalized field-overlay key component for a raw load/store offset.
pub fn normalized_field_offset(offset: u32) -> u32 {
    normalized_byte_offset(offset) as u32
}

/// User-editable name/comment overlay (Plan v12, Rules 22/24). Lives above
/// the analysis layers: emitters consult it through `EmitContext`, the
/// rename resolver and `hir_verify` never see it. `revision` bumps on every
/// mutation so caches can tell stale renders apart without diffing maps.
///
/// Serde: JSON object keys must be strings, so tuple keys are encoded as
/// `"<a>:<b>"` decimal pairs (deterministic, round-trippable).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NameOverlay {
    pub funcs: std::collections::BTreeMap<FuncId, String>,
    pub classes: std::collections::BTreeMap<ClassId, String>,
    /// Keyed by `(ClassId, normalized_byte_offset)` — see
    /// [`normalized_field_offset`]; always write via
    /// [`NameOverlay::set_field`] / read via [`NameOverlay::field_name`].
    pub fields: std::collections::BTreeMap<(ClassId, u32), String>,
    pub locals: std::collections::BTreeMap<(FuncId, ValueId), String>,
    pub comments: std::collections::BTreeMap<(FuncId, u64), String>,
    pub revision: u64,
}

impl NameOverlay {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.funcs.is_empty()
            && self.classes.is_empty()
            && self.fields.is_empty()
            && self.locals.is_empty()
            && self.comments.is_empty()
    }

    fn set<K: Ord>(map: &mut std::collections::BTreeMap<K, String>, key: K, name: &str) -> bool {
        let name = name.trim();
        if name.is_empty() {
            return map.remove(&key).is_some();
        }
        match map.get(&key) {
            Some(old) if old == name => false,
            _ => {
                map.insert(key, name.to_owned());
                true
            }
        }
    }

    /// Insert/remove (`name == ""` clears) a function rename.
    pub fn set_func(&mut self, id: FuncId, name: &str) -> bool {
        let changed = Self::set(&mut self.funcs, id, name);
        if changed {
            self.revision += 1;
        }
        changed
    }

    pub fn set_class(&mut self, id: ClassId, name: &str) -> bool {
        let changed = Self::set(&mut self.classes, id, name);
        if changed {
            self.revision += 1;
        }
        changed
    }

    /// `raw_offset` is the MIR load/store offset; stored normalized.
    pub fn set_field(&mut self, id: ClassId, raw_offset: u32, name: &str) -> bool {
        let changed = Self::set(
            &mut self.fields,
            (id, normalized_field_offset(raw_offset)),
            name,
        );
        if changed {
            self.revision += 1;
        }
        changed
    }

    pub fn set_local(&mut self, func: FuncId, value: ValueId, name: &str) -> bool {
        let changed = Self::set(&mut self.locals, (func, value), name);
        if changed {
            self.revision += 1;
        }
        changed
    }

    pub fn set_comment(&mut self, func: FuncId, addr: u64, text: &str) -> bool {
        let changed = Self::set(&mut self.comments, (func, addr), text);
        if changed {
            self.revision += 1;
        }
        changed
    }

    pub fn func_name(&self, id: FuncId) -> Option<&str> {
        self.funcs.get(&id).map(String::as_str)
    }

    pub fn class_name(&self, id: ClassId) -> Option<&str> {
        self.classes.get(&id).map(String::as_str)
    }

    /// `raw_offset` is the MIR load/store offset (normalized internally).
    pub fn field_name(&self, id: ClassId, raw_offset: u32) -> Option<&str> {
        self.fields
            .get(&(id, normalized_field_offset(raw_offset)))
            .map(String::as_str)
    }

    pub fn local_name(&self, func: FuncId, value: ValueId) -> Option<&str> {
        self.locals.get(&(func, value)).map(String::as_str)
    }

    pub fn comment(&self, func: FuncId, addr: u64) -> Option<&str> {
        self.comments.get(&(func, addr)).map(String::as_str)
    }

    /// Overlay-applied copy of an [`AnnotatedName`] (provenance becomes
    /// [`Provenance::UserRenamed`]); `None` when no overlay entry applies.
    pub fn applied(name: &AnnotatedName, overlay_name: &str) -> AnnotatedName {
        AnnotatedName {
            raw_name: name.raw_name.clone(),
            resolved_name: overlay_name.to_owned(),
            is_obfuscated: name.is_obfuscated,
            provenance: Provenance::UserRenamed,
            score_millis: 1000,
            hints: name.hints.clone(),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct NameOverlaySerde {
    funcs: std::collections::BTreeMap<String, String>,
    classes: std::collections::BTreeMap<String, String>,
    fields: std::collections::BTreeMap<String, String>,
    locals: std::collections::BTreeMap<String, String>,
    comments: std::collections::BTreeMap<String, String>,
    revision: u64,
}

impl Serialize for NameOverlay {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let conv = |pairs: Vec<(String, String)>| pairs.into_iter().collect();
        NameOverlaySerde {
            funcs: conv(
                self.funcs
                    .iter()
                    .map(|(k, v)| (k.get().to_string(), v.clone()))
                    .collect(),
            ),
            classes: conv(
                self.classes
                    .iter()
                    .map(|(k, v)| (k.get().to_string(), v.clone()))
                    .collect(),
            ),
            fields: conv(
                self.fields
                    .iter()
                    .map(|((c, o), v)| (format!("{}:{}", c.get(), o), v.clone()))
                    .collect(),
            ),
            locals: conv(
                self.locals
                    .iter()
                    .map(|((f, v), s)| (format!("{}:{}", f.get(), v.get()), s.clone()))
                    .collect(),
            ),
            comments: conv(
                self.comments
                    .iter()
                    .map(|((f, a), s)| (format!("{}:{}", f.get(), a), s.clone()))
                    .collect(),
            ),
            revision: self.revision,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for NameOverlay {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;
        let raw = NameOverlaySerde::deserialize(deserializer)?;
        let num = |s: &str, what: &str| -> Result<u64, D::Error> {
            s.parse::<u64>()
                .map_err(|_| D::Error::custom(format!("invalid {what} key {s:?}")))
        };
        let pair = |s: &str, what: &str| -> Result<(u64, u64), D::Error> {
            let (a, b) = s
                .split_once(':')
                .ok_or_else(|| D::Error::custom(format!("invalid {what} key {s:?}")))?;
            Ok((num(a, what)?, num(b, what)?))
        };
        let mut out = NameOverlay {
            revision: raw.revision,
            ..Default::default()
        };
        for (k, v) in raw.funcs {
            out.funcs.insert(FuncId::new(num(&k, "func")?), v);
        }
        for (k, v) in raw.classes {
            out.classes.insert(ClassId::new(num(&k, "class")?), v);
        }
        for (k, v) in raw.fields {
            let (c, o) = pair(&k, "field")?;
            out.fields.insert((ClassId::new(c), o as u32), v);
        }
        for (k, v) in raw.locals {
            let (f, val) = pair(&k, "local")?;
            out.locals.insert((FuncId::new(f), ValueId::new(val)), v);
        }
        for (k, v) in raw.comments {
            let (f, a) = pair(&k, "comment")?;
            out.comments.insert((FuncId::new(f), a), v);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_renamed_is_last_and_full_weight() {
        // `Ord` tie-breaking for older variants must not move.
        assert!(Provenance::UserRenamed > Provenance::PairedSameApp { uri: String::new() });
        assert_eq!(Provenance::UserRenamed.base_weight(), 1.0);
    }

    #[test]
    fn overlay_serde_roundtrip_and_revision() {
        let mut o = NameOverlay::new();
        assert!(o.set_func(FuncId::new(0x1000), "login"));
        assert!(!o.set_func(FuncId::new(0x1000), "login")); // no-op: no bump
        assert!(o.set_field(ClassId::new(7), 0x0d, "title")); // odd -> normalized 0xe
        assert!(o.set_local(FuncId::new(0x1000), ValueId::new(3), "user"));
        assert!(o.set_comment(FuncId::new(0x1000), 0x1010, "entry point"));
        assert_eq!(o.revision, 4);
        assert_eq!(o.field_name(ClassId::new(7), 0x0d), Some("title"));
        assert_eq!(o.field_name(ClassId::new(7), 0x0e), Some("title"));
        assert_eq!(o.field_name(ClassId::new(8), 0x0d), None);
        let json = serde_json::to_string(&o).unwrap();
        let back: NameOverlay = serde_json::from_str(&json).unwrap();
        assert_eq!(back, o);
        assert!(o.set_func(FuncId::new(0x1000), "")); // clear
        assert_eq!(o.func_name(FuncId::new(0x1000)), None);
    }
}
