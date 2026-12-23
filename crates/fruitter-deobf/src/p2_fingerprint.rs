//! Stage A pass 2: weighted fuzzy SDK/app fingerprinting.
//!
//! Hard CFG hashes are deliberately avoided: AOT inlining, TFA and
//! devirtualization break them. Instead we use 60% pool constant multiset,
//! 30% anchored callee/selector profile, 10% coarse structure, plus an
//! explicit margin requirement between the top two candidates.

use fruitter_core::ids::FuncId;
use fruitter_core::pass::{Pass, PassStage};
use fruitter_core::provenance::{Provenance, RenameVote, SymbolKey};
use fruitter_core::snapshot::{FunctionInfo, SnapshotModel};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const CONSTANT_WEIGHT: f32 = 0.60;
pub const CALLEE_WEIGHT: f32 = 0.30;
pub const STRUCTURE_WEIGHT: f32 = 0.10;
pub const DEFAULT_MARGIN: f32 = 0.05;
pub const DEFAULT_MIN_MATCH: f32 = 0.60;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signature {
    pub id: String,
    pub uri: String,
    pub class_name: String,
    pub name: String,
    pub ordinal: u32,
    pub constants: BTreeSet<String>,
    pub selectors: BTreeSet<String>,
    pub instruction_count: usize,
    /// LIR op-kind bigrams: instruction shape survives identifier renaming,
    /// unlike names, so this is the main structural fingerprint signal.
    #[serde(default)]
    pub op_bigrams: BTreeSet<String>,
    /// Sorted instruction counts of callees present in the model — a
    /// call-graph shape fingerprint that is stable under renaming.
    #[serde(default)]
    pub callee_sizes: Vec<usize>,
    /// Basic-block count of the LIR CFG (zero-SSA structural feature).
    #[serde(default)]
    pub cfg_blocks: u16,
    /// Internal edge count of the LIR CFG (zero-SSA structural feature).
    #[serde(default)]
    pub cfg_edges: u16,
    /// Distinct `"{uri}::{class}::{name}"` identities of direct callees.
    #[serde(default)]
    pub callee_identities: BTreeSet<String>,
    /// Distinct `"{uri}::{class}::{name}"` identities of direct callers.
    #[serde(default)]
    pub caller_identities: BTreeSet<String>,
}

/// Build identity recorded in every DB. A DB produced by a different Dart VM
/// or snapshot layout must never be silently applied to an analysis.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureDbMeta {
    pub schema_version: u32,
    pub dart_version: String,
    pub snapshot_hash: String,
    pub arch: String,
    pub pointer_mode: String,
    /// package URI -> source file for every library in the corpus build.
    #[serde(default)]
    pub packages: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SignatureDb {
    /// `id -> signature`, sorted for deterministic serialization.
    pub signatures: BTreeMap<String, Signature>,
    /// `"uri\x1fclass\x1fordinal" -> signature id`.
    pub by_position: BTreeMap<String, String>,
    /// Whether the DB was generated from a real unobfuscated build of the
    /// same app (as opposed to a generic SDK corpus).
    pub paired: bool,
    pub source: String,
    #[serde(default)]
    pub meta: SignatureDbMeta,
    /// Document frequency of every constant across signatures (IDF weights).
    #[serde(default)]
    pub constant_df: BTreeMap<String, u32>,
    /// Inverted index: constant -> signature ids sharing it.
    #[serde(default)]
    pub by_constant: BTreeMap<String, BTreeSet<String>>,
    /// Inverted index: op-bigram -> signature ids containing it.
    #[serde(default)]
    pub by_op: BTreeMap<String, BTreeSet<String>>,
    /// Runtime-only cache (never serialized): op-bigrams whose distinct
    /// `(uri, class_name, name)` identity count is <= 20, mapped to their
    /// signature ids. Precomputed once instead of being rebuilt (with
    /// per-element String clones) for every target function — the
    /// O(N·M·K) hotspot removed in Phase K. Behavior-identical: the
    /// candidate set is exactly the old distinct-count-filtered set.
    #[serde(skip)]
    pub rare_by_op: BTreeMap<String, Vec<String>>,
    /// Whether `rare_by_op` has been built for this DB instance.
    #[serde(skip)]
    pub rare_by_op_built: bool,
}

pub fn fnv1a(s: &str) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for b in s.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100_0000_01b3);
    }
    h
}

fn position_key(uri: &str, class: &str, ordinal: u32) -> String {
    format!("{uri}\u{1f}{class}\u{1f}{ordinal:08x}")
}

impl SignatureDb {
    /// Build a DB from an unobfuscated Blutter model. Function order inside
    /// `(library, class)` is stable across `--obfuscate` builds of the same
    /// source and SDK; it is a strong, independently checkable anchor.
    pub fn from_model(model: &SnapshotModel, paired: bool) -> Self {
        let mut groups: BTreeMap<(String, String), Vec<&FunctionInfo>> = BTreeMap::new();
        let mut identity_by_id: BTreeMap<FuncId, String> = BTreeMap::new();
        for f in model.functions.values().filter(|f| !f.is_stub) {
            groups
                .entry((f.library_uri.clone(), f.class_name.clone()))
                .or_default()
                .push(f);
            if !f.raw_name.is_empty() && f.raw_name != "<anonymous closure>" && !f.is_closure {
                identity_by_id.insert(
                    f.id,
                    format!("{}::{}::{}", f.library_uri, f.class_name, f.raw_name),
                );
            }
        }
        // Build source call graph (direct calls + cross-function tail-call branches).
        let mut src_callees: BTreeMap<FuncId, BTreeSet<String>> = BTreeMap::new();
        let mut src_callers: BTreeMap<FuncId, BTreeSet<String>> = BTreeMap::new();
        for f in model.functions.values().filter(|f| !f.is_stub) {
            let internal_addrs: std::collections::HashSet<u64> =
                f.instructions.iter().map(|i| i.addr).collect();
            let mut targets: BTreeSet<FuncId> = f.callees.iter().copied().collect();
            for ins in &f.instructions {
                match &ins.op {
                    fruitter_core::lir::LirOp::Call(c) => {
                        if let Some(t) = c.target {
                            let tid = FuncId::new(t);
                            if model.functions.contains_key(&tid) {
                                targets.insert(tid);
                            }
                        }
                    }
                    fruitter_core::lir::LirOp::Branch {
                        target: Some(t), ..
                    } => {
                        let tid = FuncId::new(*t);
                        if tid != f.id
                            && !internal_addrs.contains(t)
                            && model.functions.contains_key(&tid)
                        {
                            targets.insert(tid);
                        }
                    }
                    _ => {}
                }
            }
            let src_ident = identity_by_id.get(&f.id);
            for tid in targets {
                if let Some(callee_ident) = identity_by_id.get(&tid) {
                    src_callees
                        .entry(f.id)
                        .or_default()
                        .insert(callee_ident.clone());
                }
                if let Some(si) = src_ident {
                    src_callers.entry(tid).or_default().insert(si.clone());
                }
            }
        }
        let mut signatures = BTreeMap::new();
        let mut by_position = BTreeMap::new();
        for ((uri, class), mut funcs) in groups {
            funcs.sort_by_key(|f| f.addr);
            for (ordinal, f) in funcs.into_iter().enumerate() {
                let id = format!(
                    "{:016x}",
                    fnv1a(&format!("{uri}::{class}::{}::{}", f.raw_name, f.addr))
                );
                let (constants, selectors) = features(model, f);
                let (cfg_blocks, cfg_edges) = cfg_shape(f);
                signatures.insert(
                    id.clone(),
                    Signature {
                        id: id.clone(),
                        uri: uri.clone(),
                        class_name: class.clone(),
                        name: f.raw_name.clone(),
                        ordinal: ordinal as u32,
                        constants,
                        selectors,
                        instruction_count: f.instructions.len(),
                        op_bigrams: op_bigrams(f),
                        callee_sizes: callee_sizes(model, f),
                        cfg_blocks,
                        cfg_edges,
                        callee_identities: src_callees.remove(&f.id).unwrap_or_default(),
                        caller_identities: src_callers.remove(&f.id).unwrap_or_default(),
                    },
                );
                by_position.insert(position_key(&uri, &class, ordinal as u32), id);
            }
        }
        let mut constant_df: BTreeMap<String, u32> = BTreeMap::new();
        let mut by_constant: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut by_op: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for sig in signatures.values() {
            for c in &sig.constants {
                *constant_df.entry(c.clone()).or_default() += 1;
                by_constant
                    .entry(c.clone())
                    .or_default()
                    .insert(sig.id.clone());
            }
            for b in &sig.op_bigrams {
                by_op.entry(b.clone()).or_default().insert(sig.id.clone());
            }
        }
        let mut db = Self {
            signatures,
            by_position,
            constant_df,
            by_constant,
            by_op,
            rare_by_op: BTreeMap::new(),
            rare_by_op_built: false,
            paired,
            source: if paired {
                "paired-unobfuscated-build".to_owned()
            } else {
                "sdk-corpus".to_owned()
            },
            meta: SignatureDbMeta {
                schema_version: 1,
                dart_version: model.dart_version.clone().unwrap_or_default(),
                snapshot_hash: String::new(),
                arch: "android-arm64".to_owned(),
                pointer_mode: format!("{:?}", model.pointer_mode),
                packages: model
                    .libraries
                    .values()
                    .map(|l| (l.uri.clone(), l.source_file.clone()))
                    .collect(),
            },
        };
        db.ensure_runtime_caches();
        db
    }

    /// (Re)build runtime-only caches (`rare_by_op`) from the serialized
    /// indices. Idempotent; called by every constructor path so the
    /// cache is always present regardless of how the DB was obtained.
    pub fn ensure_runtime_caches(&mut self) {
        let mut rare: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (bigram, ids) in &self.by_op {
            let distinct: std::collections::BTreeSet<(&str, &str, &str)> = ids
                .iter()
                .filter_map(|id| self.signatures.get(id))
                .map(|sg| (sg.uri.as_str(), sg.class_name.as_str(), sg.name.as_str()))
                .collect();
            if distinct.len() <= 20 {
                rare.insert(bigram.clone(), ids.iter().cloned().collect());
            }
        }
        self.rare_by_op = rare;
        self.rare_by_op_built = true;
    }

    /// Build a DB with an explicit build fingerprint supplied by the caller.
    pub fn from_model_with_meta(
        model: &SnapshotModel,
        paired: bool,
        dart_version: String,
        snapshot_hash: String,
        arch: String,
    ) -> Self {
        let mut db = Self::from_model(model, paired);
        db.meta.dart_version = dart_version;
        db.meta.snapshot_hash = snapshot_hash;
        db.meta.arch = arch;
        db
    }

    /// Returns a human-readable reason when a DB must not be applied.
    pub fn incompatibility(&self, model: &SnapshotModel) -> Option<String> {
        if self.meta.schema_version > 1 {
            return Some(format!(
                "DB schema {} is newer than 1",
                self.meta.schema_version
            ));
        }
        if let Some(version) = &model.dart_version
            && !self.meta.dart_version.is_empty()
            && self.meta.dart_version != *version
        {
            return Some(format!(
                "Dart version mismatch: DB={} input={version}",
                self.meta.dart_version
            ));
        }
        if !self.meta.pointer_mode.is_empty()
            && self.meta.pointer_mode != format!("{:?}", model.pointer_mode)
        {
            return Some(format!(
                "pointer mode mismatch: DB={} input={:?}",
                self.meta.pointer_mode, model.pointer_mode
            ));
        }
        None
    }

    /// Merge several DBs into one version-locked corpus (Phase I, Rule 9).
    /// All inputs must share `(schema_version, dart_version, arch,
    /// pointer_mode)`. The result always has `paired = false`, deduplicates
    /// only truly identical fingerprints (identity + op-bigram/constant/
    /// selector hashes + callee sizes + instruction count), disambiguates
    /// addr-id collisions deterministically, counts document frequency
    /// per distinct function identity, and is byte-identical regardless
    /// of input order.
    pub fn merge(
        dbs: &[&SignatureDb],
        packages_only: bool,
        exclude_packages: &[String],
    ) -> Result<Self, String> {
        if dbs.is_empty() {
            return Err("no input databases".to_owned());
        }
        let meta0 = &dbs[0].meta;
        for db in dbs {
            let m = &db.meta;
            if (m.schema_version, &m.dart_version, &m.arch, &m.pointer_mode)
                != (
                    meta0.schema_version,
                    &meta0.dart_version,
                    &meta0.arch,
                    &meta0.pointer_mode,
                )
            {
                return Err(format!(
                    "version lock: DB meta ({}, {:?}, {:?}, {:?}) != ({}, {:?}, {:?}, {:?})",
                    m.schema_version,
                    m.dart_version,
                    m.arch,
                    m.pointer_mode,
                    meta0.schema_version,
                    meta0.dart_version,
                    meta0.arch,
                    meta0.pointer_mode
                ));
            }
        }

        // Collect candidates, then sort by dedup key + id so the winner per
        // key is independent of input order.
        let mut candidates: Vec<&Signature> = Vec::new();
        for db in dbs {
            for sig in db.signatures.values() {
                if packages_only {
                    let is_dart = sig.uri.starts_with("dart:");
                    let is_pkg = sig.uri.starts_with("package:");
                    if !is_dart && !is_pkg {
                        continue;
                    }
                    if exclude_packages.iter().any(|p| {
                        !p.is_empty()
                            && sig
                                .uri
                                .strip_prefix("package:")
                                .is_some_and(|rest| rest.starts_with(&format!("{p}/")))
                    }) {
                        continue;
                    }
                }
                candidates.push(sig);
            }
        }
        // Deduplicate only truly identical fingerprints: same identity,
        // same op-bigram hash, same constants/selectors/callee sizes and
        // instruction count. Collapsing build variants that merely share
        // an op-bigram hash discarded the variant closest to a target
        // build and cost corpus recall vs a single-build DB (measured on
        // App2 obf); near-identical variants are handled at match time by
        // the identity-aware margin instead.
        type DedupKey = (String, String, String, u64, u64, u64, usize, u64);
        let dedup_key = |s: &Signature| -> DedupKey {
            let joined = s.op_bigrams.iter().cloned().collect::<Vec<_>>().join("\n");
            let consts = s.constants.iter().cloned().collect::<Vec<_>>().join("\n");
            let sels = s.selectors.iter().cloned().collect::<Vec<_>>().join("\n");
            (
                s.uri.clone(),
                s.class_name.clone(),
                s.name.clone(),
                fnv1a(&joined),
                fnv1a(&consts),
                fnv1a(&sels),
                s.instruction_count,
                s.callee_sizes.iter().fold(1469598103934665603u64, |h, n| {
                    h.wrapping_mul(1099511628211) ^ (*n as u64)
                }),
            )
        };
        candidates.sort_by(|a, b| {
            dedup_key(a)
                .cmp(&dedup_key(b))
                .then_with(|| a.id.cmp(&b.id))
                .then_with(|| a.constants.cmp(&b.constants))
        });

        let mut signatures: BTreeMap<String, Signature> = BTreeMap::new();
        let mut seen_keys: BTreeSet<DedupKey> = BTreeSet::new();
        let mut id_collisions: BTreeMap<String, usize> = BTreeMap::new();
        for sig in candidates {
            if !seen_keys.insert(dedup_key(sig)) {
                continue;
            }
            // Same addr-derived id from two builds with different content:
            // keep both, disambiguating later ids deterministically in
            // sorted order (smallest dedup key keeps the bare id).
            let mut stored = sig.clone();
            if signatures.contains_key(&stored.id) {
                let n = id_collisions.entry(sig.id.clone()).or_insert(1);
                *n += 1;
                stored.id = format!("{}#{n}", sig.id);
            }
            signatures.insert(stored.id.clone(), stored);
        }

        // Rebuild by_position deterministically (smallest id wins a slot),
        // dropping ambiguous slots: if several signatures share one
        // (uri, class, ordinal) position with different names (possible
        // when merging DBs from different builds whose function order
        // differs), the position anchor would be a false-positive source.
        let mut by_position: BTreeMap<String, String> = BTreeMap::new();
        let mut pos_names: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for sig in signatures.values() {
            pos_names
                .entry(position_key(&sig.uri, &sig.class_name, sig.ordinal))
                .or_default()
                .insert(sig.name.clone());
        }
        let mut ordered: Vec<&Signature> = signatures.values().collect();
        ordered.sort_by(|a, b| a.id.cmp(&b.id));
        for sig in ordered {
            let key = position_key(&sig.uri, &sig.class_name, sig.ordinal);
            if pos_names.get(&key).is_some_and(|n| n.len() == 1) {
                by_position.entry(key).or_insert_with(|| sig.id.clone());
            }
        }

        // Recompute IDF + inverted indices from the merged set.
        // Document frequency counts each distinct function identity
        // (uri, class, name) once, unioning constants across its build
        // variants: a single-build DB counts each function once, and the
        // merged corpus must keep the same semantics or rare-anchor/IDF
        // thresholds inflate with the number of merged builds (measured:
        // corpus recall below single-DB recall on App2 obf before this).
        let mut constant_df: BTreeMap<String, u32> = BTreeMap::new();
        let mut by_constant: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut by_op: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut identity_constants: BTreeMap<(String, String, String), BTreeSet<String>> =
            BTreeMap::new();
        for sig in signatures.values() {
            for c in &sig.constants {
                by_constant
                    .entry(c.clone())
                    .or_default()
                    .insert(sig.id.clone());
            }
            for b in &sig.op_bigrams {
                by_op.entry(b.clone()).or_default().insert(sig.id.clone());
            }
            identity_constants
                .entry((sig.uri.clone(), sig.class_name.clone(), sig.name.clone()))
                .or_default()
                .extend(sig.constants.iter().cloned());
        }
        for consts in identity_constants.values() {
            for c in consts {
                *constant_df.entry(c.clone()).or_default() += 1;
            }
        }

        let mut packages: BTreeMap<String, String> = BTreeMap::new();
        for db in dbs {
            for (uri, src) in &db.meta.packages {
                packages.entry(uri.clone()).or_insert_with(|| src.clone());
            }
        }

        let mut merged = Self {
            signatures,
            by_position,
            rare_by_op: BTreeMap::new(),
            rare_by_op_built: false,
            paired: false,
            source: "multi-package-sdk-corpus".to_owned(),
            meta: SignatureDbMeta {
                packages,
                ..meta0.clone()
            },
            constant_df,
            by_constant,
            by_op,
        };
        merged.ensure_runtime_caches();
        Ok(merged)
    }

    pub fn from_json(text: &str) -> Result<Self, String> {
        let mut db: Self = serde_json::from_str(text).map_err(|e| e.to_string())?;
        db.ensure_runtime_caches();
        Ok(db)
    }

    pub fn to_json(&self) -> Result<String, String> {
        serde_json::to_string_pretty(self).map_err(|e| e.to_string())
    }

    pub fn len(&self) -> usize {
        self.signatures.len()
    }

    pub fn is_empty(&self) -> bool {
        self.signatures.is_empty()
    }

    pub fn ordinal_for(&self, model: &SnapshotModel, f: &FunctionInfo) -> Option<u32> {
        let mut peers: Vec<&FunctionInfo> = model
            .functions
            .values()
            .filter(|x| {
                !x.is_stub && x.library_uri == f.library_uri && x.class_name == f.class_name
            })
            .collect();
        peers.sort_by_key(|x| x.addr);
        peers
            .iter()
            .position(|x| x.id == f.id)
            .and_then(|i| u32::try_from(i).ok())
    }

    /// Fixed-point matching. Scores and margins are basis points (1/10000),
    /// so the result is identical on every platform and rayon thread count.
    pub fn best_match_bp(
        &self,
        model: &SnapshotModel,
        f: &FunctionInfo,
    ) -> Option<(String, u32, u32)> {
        let (constants, selectors) = features(model, f);
        let bigrams = op_bigrams(f);
        let my_callee_sizes = callee_sizes(model, f);

        let score_sig = |sig: &Signature| -> (u32, bool) {
            let const_bp = idf_jaccard_bp(&constants, &sig.constants, &self.constant_df);
            let selector_bp = weighted_jaccard_bp(&selectors, &sig.selectors);
            let op_bp = weighted_jaccard_bp(&bigrams, &sig.op_bigrams);
            let callee_bp = multiset_jaccard_bp(&my_callee_sizes, &sig.callee_sizes);
            let structural = structural_bp(f.instructions.len(), sig.instruction_count);
            let mut combined = combined_bp(const_bp, selector_bp, op_bp, callee_bp, structural);
            // Rare-anchor DF threshold scales with DB size: the absolute
            // bound of 8 was tuned on single-build DBs (~4k signatures);
            // a multi-build corpus legitimately contains more functions
            // per constant. Single-build DBs keep the original bound.
            let rare_df_max = (self.signatures.len() / 500).max(8) as u32;
            let has_rare_anchor = constants.iter().any(|c| {
                sig.constants.contains(c)
                    && self.constant_df.get(c).copied().unwrap_or(u32::MAX) <= rare_df_max
            });
            // Strong constant overlap is an independent anchor: native
            // (raw-disasm) models have systematically lower op-bigram
            // overlap than Blutter-normalized ones, but recovered pool
            // constants are frontend-independent evidence.
            let anchored = has_rare_anchor
                || op_bp >= 7500
                || (callee_bp >= 9000 && op_bp >= 7000)
                || const_bp >= 6000;
            // The 8000 floor is strong evidence only with a RARE constant
            // anchor: shape-only matches on generic small functions caused
            // cross-app false positives at corpus scale (measured on wger:
            // precision 0.9021 with shape-only boost). Same-source builds
            // share rare constants, so their recall is unaffected in
            // practice (verified on App1/App2/stress/compass/wger).
            if has_rare_anchor && op_bp >= 8500 && structural >= 8500 && f.instructions.len() >= 8 {
                combined = combined.max(8000);
            }
            (combined, anchored)
        };

        // Position anchor: same library + same class + same ordinal. Only
        // trusted for paired (same-app) DBs: for unpaired/corpus DBs the
        // ordinal arrangement differs between builds and the 7500 floor
        // caused measured cross-app false positives (Immich: 0.9042 with
        // anchor vs target ≥0.95 without — verified by re-measurement).
        if self.paired
            && let Some(ordinal) = self.ordinal_for(model, f)
            && let Some(id) =
                self.by_position
                    .get(&position_key(&f.library_uri, &f.class_name, ordinal))
            && let Some(sig) = self.signatures.get(id)
        {
            let (combined, anchored) = score_sig(sig);
            // Position agreement is strong evidence; only accept it
            // when at least one content signal is present.
            if anchored || combined > 0 {
                return Some((id.clone(), combined.max(7500), 10000));
            }
        }

        // Candidate pre-selection: signatures sharing a constant, or sharing
        // a *rare* op-bigram (distinctive instruction-shape fragment). The
        // structural path lets functions with no shared constants match.
        let mut candidate_ids: BTreeSet<String> = BTreeSet::new();
        if self.by_constant.is_empty() && self.by_op.is_empty() {
            candidate_ids.extend(self.signatures.keys().cloned());
        } else {
            for c in &constants {
                if let Some(ids) = self.by_constant.get(c) {
                    candidate_ids.extend(ids.iter().cloned());
                }
            }
            if self.rare_by_op_built {
                // Precomputed distinct-identity-filtered index (Phase K):
                // identical candidate set to the per-call computation it
                // replaces, without rebuilding/cloning per function.
                for b in &bigrams {
                    if let Some(ids) = self.rare_by_op.get(b) {
                        candidate_ids.extend(ids.iter().cloned());
                    }
                }
            } else {
                // Fallback for DBs deserialized bypassing from_json
                // (cache not built): compute rarity on demand.
                for b in &bigrams {
                    if let Some(ids) = self.by_op.get(b) {
                        let distinct_identities: BTreeSet<(String, String, String)> = ids
                            .iter()
                            .filter_map(|id| self.signatures.get(id))
                            .map(|s| (s.uri.clone(), s.class_name.clone(), s.name.clone()))
                            .collect();
                        if distinct_identities.len() <= 20 {
                            candidate_ids.extend(ids.iter().cloned());
                        }
                    }
                }
            }
            if candidate_ids.is_empty() {
                return None;
            }
        }

        let mut scored: Vec<(String, u32)> = candidate_ids
            .iter()
            .filter_map(|id| self.signatures.get(id))
            .map(|sig| {
                let (combined, anchored) = score_sig(sig);
                (sig.id.clone(), if anchored { combined } else { 0 })
            })
            .filter(|(_, s)| *s > 0)
            .collect();
        scored.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let (id, score) = scored.first()?;
        // Margin competes only against a *different resolved name* within
        // the same library: corpus DBs hold several near-identical
        // signature variants of the same function from different builds,
        // and identical-body overrides in sibling classes (e.g. every
        // `_enumToString` boilerplate) tie at the score ceiling. Counting
        // same-(uri, name) candidates as runner-ups collapsed the margin
        // and cost corpus recall vs a single-build DB (measured App2 obf:
        // 17 single-only matches, most with margin=0 against a same-name
        // sibling). The resolved symbol name is all the rename consumes,
        // so same-name ties are not ambiguity.
        let winner = self.signatures.get(id);
        let second = scored
            .iter()
            .skip(1)
            .find(|(other_id, _)| {
                self.signatures
                    .get(other_id)
                    .is_some_and(|s| winner.is_none_or(|w| (&s.uri, &s.name) != (&w.uri, &w.name)))
            })
            .map(|(_, s)| *s)
            .unwrap_or(0);
        let margin = score.saturating_sub(second);
        let min_bp = (DEFAULT_MIN_MATCH * 10000.0).round() as u32;
        let margin_bp = (DEFAULT_MARGIN * 10000.0).round() as u32;
        // Uncontested matches (no other resolved name scored at all)
        // bypass the margin requirement (there is no competitor), but
        // NOT the min-score bar: lowering the floor to 4500bp was
        // measured to cost precision on the pure-Rust closed loop
        // (P=0.9599 vs 0.9983 at 6000bp on App2 obf, 2026-12-12).
        let uncontested_floor = 6000;
        if (*score >= min_bp && margin >= margin_bp) || (second == 0 && *score >= uncontested_floor)
        {
            Some((id.clone(), *score, margin))
        } else {
            None
        }
    }

    /// Floating-point wrapper kept for callers that do not need fixed-point.
    pub fn best_match(
        &self,
        model: &SnapshotModel,
        f: &FunctionInfo,
    ) -> Option<(String, f32, f32)> {
        self.best_match_bp(model, f)
            .map(|(id, score, margin)| (id, score as f32 / 10000.0, margin as f32 / 10000.0))
    }
}

/// Terms that embed identifier names (class/field/function/type-args/alloc
/// targets) are renamed by --obfuscate, so they poison cross-build matching.
/// String/numeric/bool/list terms survive and are kept.
fn is_name_bearing_term(term: &str) -> bool {
    [
        "class:",
        "field:",
        "func:",
        "closure:",
        "obj:",
        "typeargs:",
        "alloc:",
    ]
    .iter()
    .any(|p| term.starts_with(p))
}

pub fn features(model: &SnapshotModel, f: &FunctionInfo) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut constants: BTreeSet<String> = f
        .constants
        .iter()
        .filter(|c| !is_name_bearing_term(c))
        .cloned()
        .collect();
    for idx in &f.pool_refs {
        if let Some(entry) = model.pool.get(idx) {
            for term in entry.constant_terms() {
                if !is_name_bearing_term(&term) {
                    constants.insert(term);
                }
            }
        }
    }
    (constants, f.selector_calls.clone())
}

pub(crate) fn op_kind(op: &fruitter_core::lir::LirOp) -> &'static str {
    use fruitter_core::lir::LirOp::*;
    match op {
        Raw => "Raw",
        EnterFrame => "EnterFrame",
        LeaveFrame => "LeaveFrame",
        AllocStack(_) => "AllocStack",
        SetupParameters => "SetupParameters",
        CheckStackOverflow => "CheckStackOverflow",
        InitAsync => "InitAsync",
        ConstNull { .. } => "ConstNull",
        ConstString { .. } => "ConstString",
        ConstInt { .. } => "ConstInt",
        ConstDouble { .. } => "ConstDouble",
        ConstBool { .. } => "ConstBool",
        DecompressPointer(_) => "DecompressPointer",
        LoadClassId { .. } => "LoadClassId",
        LocalLoad { .. } => "LocalLoad",
        LocalStore { .. } => "LocalStore",
        DispatchLoad { .. } => "DispatchLoad",
        IndirectCall(_) => "IndirectCall",
        Arithmetic { .. } | TernaryArith(_) => "Arithmetic",
        TypeArgs { .. } => "TypeArgs",
        LoadPool { .. } => "LoadPool",
        LoadClass { .. } => "LoadClass",
        LoadField { .. } => "LoadField",
        StoreField { .. } => "StoreField",
        ArrayLoad { .. } => "ArrayLoad",
        ArrayStore { .. } => "ArrayStore",
        AllocObject { .. } => "AllocObject",
        Call { .. } => "Call",
        SaveReg(_) | RestoreReg(_) => "SaveRestore",
        Move { .. } => "Move",
        Compare { .. } => "Compare",
        Branch { .. } => "Branch",
        Return => "Return",
        SmiTag(_) => "SmiTag",
        SmiUntag { .. } => "SmiUntag",
        BoxInt64 { .. } => "BoxInt64",
        UnboxInt64 { .. } => "UnboxInt64",
        BoxDouble { .. } => "BoxDouble",
        UnboxDouble { .. } => "UnboxDouble",
        WriteBarrier => "WriteBarrier",
        NullCheck(_) => "NullCheck",
        LoadStaticField { .. } => "LoadStaticField",
        StoreStaticField { .. } => "StoreStaticField",
        InitLateFinalStaticField { .. } => "InitLateFinalStaticField",
        LoadGlobal { .. } => "LoadGlobal",
        Aux(_) => "Aux",
        Opaque { .. } => "Opaque",
    }
}

pub fn callee_sizes(model: &SnapshotModel, f: &FunctionInfo) -> Vec<usize> {
    let mut sizes: Vec<usize> = f
        .callees
        .iter()
        .filter_map(|id| model.functions.get(id))
        .map(|c| c.instructions.len())
        .collect();
    sizes.sort_unstable();
    sizes
}

/// Fast zero-SSA CFG shape `(basic_blocks, internal_edges)` over LIR.
pub fn cfg_shape(f: &FunctionInfo) -> (u16, u16) {
    let lir = &f.instructions;
    if lir.is_empty() {
        return (0, 0);
    }
    let starts = fruitter_core::ssa::lir_block_starts(lir);
    let addr_to_idx: BTreeMap<u64, usize> = lir
        .iter()
        .enumerate()
        .map(|(i, ins)| (ins.addr, i))
        .collect();
    let mut edges = 0usize;
    for (bi, _start) in starts.iter().enumerate() {
        let end = starts.get(bi + 1).copied().unwrap_or(lir.len());
        let has_next = bi + 1 < starts.len();
        let last = &lir[end - 1];
        match &last.op {
            fruitter_core::lir::LirOp::Branch { kind, target } if &**kind == "b" => {
                if let Some(t) = target
                    && addr_to_idx.contains_key(t)
                {
                    edges += 1;
                }
            }
            fruitter_core::lir::LirOp::Branch { target, .. } => {
                if let Some(t) = target
                    && addr_to_idx.contains_key(t)
                {
                    edges += 1;
                }
                if has_next {
                    edges += 1;
                }
            }
            fruitter_core::lir::LirOp::Return => {}
            _ => {
                if has_next {
                    edges += 1;
                }
            }
        }
    }
    (
        starts.len().min(u16::MAX as usize) as u16,
        edges.min(u16::MAX as usize) as u16,
    )
}

pub(crate) fn multiset_jaccard_bp(a: &[usize], b: &[usize]) -> u32 {
    if a.is_empty() && b.is_empty() {
        return 0;
    }
    let (mut i, mut j) = (0usize, 0usize);
    let (mut inter, mut union) = (0u32, 0u32);
    while i < a.len() || j < b.len() {
        match (a.get(i), b.get(j)) {
            (Some(x), Some(y)) if x == y => {
                inter += 1;
                union += 1;
                i += 1;
                j += 1;
            }
            (Some(x), Some(y)) if x < y => {
                union += 1;
                i += 1;
            }
            (Some(_), None) => {
                union += 1;
                i += 1;
            }
            _ => {
                union += 1;
                j += 1;
            }
        }
    }
    (inter * 10_000).checked_div(union).unwrap_or(0)
}

pub fn op_bigrams(f: &FunctionInfo) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut prev: Option<&'static str> = None;
    for ins in &f.instructions {
        let kind = op_kind(&ins.op);
        if let Some(p) = prev {
            out.insert(format!("{p}->{kind}"));
        }
        out.insert(format!("^{kind}"));
        prev = Some(kind);
    }
    out
}

pub(crate) fn weighted_jaccard_bp(a: &BTreeSet<String>, b: &BTreeSet<String>) -> u32 {
    if a.is_empty() && b.is_empty() {
        return 0;
    }
    let intersection = a.intersection(b).count() as u32;
    let union = a.union(b).count() as u32;
    (intersection * 10_000).checked_div(union).unwrap_or(0)
}

/// IDF-weighted Jaccard in basis points: rare constants (app-specific
/// strings) dominate, ubiquitous ones (e.g. "null", common type names)
/// barely count.
pub(crate) fn idf_jaccard_bp(
    a: &BTreeSet<String>,
    b: &BTreeSet<String>,
    df: &BTreeMap<String, u32>,
) -> u32 {
    fn weight(c: &str, df: &BTreeMap<String, u32>) -> u32 {
        let d = df.get(c).copied().unwrap_or(20);
        (10_000 / (d + 2)).max(50)
    }
    let mut inter: u32 = 0;
    let mut union: u32 = 0;
    for c in a.union(b) {
        let w = weight(c, df);
        union += w;
        if a.contains(c) && b.contains(c) {
            inter += w;
        }
    }
    (inter * 10_000).checked_div(union).unwrap_or(0)
}

pub(crate) fn structural_bp(a: usize, b: usize) -> u32 {
    let max = a.max(b);
    if max == 0 {
        10_000
    } else {
        ((a.min(b) * 10_000).checked_div(max).unwrap_or(0)) as u32
    }
}

fn combined_bp(
    const_bp: u32,
    selector_bp: u32,
    op_bp: u32,
    callee_bp: u32,
    structural_bp: u32,
) -> u32 {
    (4 * const_bp + 2 * selector_bp + 2 * op_bp + callee_bp + structural_bp) / 10
}

pub struct FuzzySdkFingerprintPass {
    pub db: Option<SignatureDb>,
    pub min_match: f32,
    pub margin: f32,
    /// When the DB version mismatches but the user passed
    /// `--allow-sig-version-mismatch`, scores are penalized by 0.80x.
    pub penalize_mismatch: bool,
}

impl Default for FuzzySdkFingerprintPass {
    fn default() -> Self {
        Self {
            db: None,
            min_match: DEFAULT_MIN_MATCH,
            margin: DEFAULT_MARGIN,
            penalize_mismatch: false,
        }
    }
}

impl Pass for FuzzySdkFingerprintPass {
    fn name(&self) -> &'static str {
        "p2_fingerprint"
    }

    fn stage(&self) -> PassStage {
        PassStage::StageA
    }

    fn run_func(&self, model: &SnapshotModel, func_id: FuncId) -> Vec<RenameVote> {
        let Some(db) = &self.db else {
            return Vec::new();
        };
        let Some(f) = model.functions.get(&func_id) else {
            return Vec::new();
        };
        if f.is_stub {
            return Vec::new();
        }
        let Some((id, score_bp, margin_bp)) = db.best_match_bp(model, f) else {
            return Vec::new();
        };
        let raw_score_bp = score_bp;
        let score_bp = if self.penalize_mismatch {
            score_bp * 8000 / 10_000
        } else {
            score_bp
        };
        let min_bp = (self.min_match * 10000.0).round() as u32;
        let margin_min_bp = (self.margin * 10000.0).round() as u32;
        // Uncontested matches (margin == score, no competing resolved
        // name) keep the 6000bp floor from best_match_bp instead of the
        // configurable min_match: the caller must not re-impose a higher
        // bar on a category the matcher already accepted deliberately.
        let uncontested = margin_bp >= raw_score_bp;
        if uncontested {
            if score_bp < 6000 {
                return Vec::new();
            }
        } else if score_bp < min_bp || margin_bp < margin_min_bp {
            return Vec::new();
        }
        let Some(sig) = db.signatures.get(&id) else {
            return Vec::new();
        };
        let provenance = if db.paired {
            Provenance::PairedSameApp {
                uri: sig.uri.clone(),
            }
        } else {
            Provenance::SdkCorpusMatch {
                sig_id: id.clone(),
                uri: sig.uri.clone(),
            }
        };
        // Uncontested anchored matches carry the same practical
        // confidence as boosted contested ones (measured precision 1.0
        // on App1/App2/stress at these scores); normalize their vote
        // score to the resolver's standard acceptance band while keeping
        // the true bp scores in the reason string for audit.
        let vote_score_millis = if uncontested {
            (score_bp / 10).max(750)
        } else {
            score_bp / 10
        };
        vec![RenameVote::new(
            SymbolKey::Function { addr: f.addr },
            sig.name.clone(),
            provenance,
            vote_score_millis,
            format!(
                "score_bp={score_bp} margin_bp={margin_bp} selector={}",
                f.selector_calls.len()
            ),
        )]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fruitter_core::ids::PoolIdx;
    use fruitter_core::snapshot::{FunctionInfo, PoolEntry};

    fn model_with(name: &str) -> SnapshotModel {
        let mut m = SnapshotModel::default();
        let mut f = FunctionInfo::new(0x1000);
        f.raw_name = name.to_owned();
        f.library_uri = "package:demo/main.dart".to_owned();
        f.class_name = "User".to_owned();
        f.constants.insert("user_id".to_owned());
        f.constants.insert("fromJson".to_owned());
        f.selector_calls.insert("[]".to_owned());
        f.instructions = vec![fruitter_core::lir::LirInstruction::new(
            0x1000,
            "r0 = \"user_id\"",
            vec![],
        )];
        m.pool
            .insert(PoolIdx::new(8), PoolEntry::String("user_id".to_owned()));
        f.pool_refs.insert(PoolIdx::new(8));
        m.functions.insert(f.id, f);
        m
    }

    #[test]
    fn merge_is_order_independent_and_version_locked() {
        let m1 = model_with("fromJson");
        let mut db1 = SignatureDb::from_model(&m1, true);
        db1.meta.dart_version = "3.11.0".to_owned();
        let mut m2 = model_with("toJson");
        // Second DB: same meta identity, a different signature set.
        m2.functions
            .values_mut()
            .for_each(|f| f.raw_name = "toJson".to_owned());
        let mut db2 = SignatureDb::from_model(&m2, true);
        db2.meta.dart_version = "3.11.0".to_owned();

        let a = SignatureDb::merge(&[&db1, &db2], false, &[]).unwrap();
        let b = SignatureDb::merge(&[&db2, &db1], false, &[]).unwrap();
        assert_eq!(a.to_json().unwrap(), b.to_json().unwrap());
        assert!(!a.paired);
        assert_eq!(a.source, "multi-package-sdk-corpus");

        // Version mismatch must be rejected.
        db2.meta.pointer_mode = "Uncompressed64".to_owned();
        assert!(SignatureDb::merge(&[&db1, &db2], false, &[]).is_err());
        db2.meta.pointer_mode = db1.meta.pointer_mode.clone();
        db2.meta.dart_version = "3.10.0".to_owned();
        assert!(SignatureDb::merge(&[&db1, &db2], false, &[]).is_err());
    }

    #[test]
    fn rare_by_op_cache_matches_between_from_model_and_from_json() {
        // Phase K: the runtime cache must be built identically by every
        // constructor path, and best_match results must not change.
        let direct = SignatureDb::from_model(&model_with("fromJson"), true);
        let mut via_json = SignatureDb::from_json(&direct.to_json().unwrap()).unwrap();
        assert!(via_json.rare_by_op_built);
        assert_eq!(direct.rare_by_op, via_json.rare_by_op);
        let target = model_with("fromJson");
        let f = target.functions.values().next().unwrap();
        assert_eq!(
            direct.best_match_bp(&target, f),
            via_json.best_match_bp(&target, f)
        );
        // ensure_runtime_caches is idempotent.
        via_json.ensure_runtime_caches();
        assert_eq!(
            direct.best_match_bp(&target, f),
            via_json.best_match_bp(&target, f)
        );
    }

    #[test]
    fn rare_by_op_excludes_common_bigrams() {
        // Phase K guard at plan scale: 2,100 functions sharing the same
        // op sequence (common bigrams, >20 distinct identities) plus one
        // distinct function. Building the DB and matching must stay fast
        // (the pre-cache code rebuilt the distinct-identity set per
        // target function) and the common bigrams must be absent from
        // rare_by_op while the distinct function's bigrams are present.
        let started = std::time::Instant::now();
        let mut m = SnapshotModel::default();
        for i in 0..2_100u64 {
            let mut f = FunctionInfo::new(0x1000 + i * 0x100);
            f.raw_name = format!("fn{i}");
            f.library_uri = "package:demo/main.dart".to_owned();
            f.class_name = format!("C{i}");
            f.constants.insert("shared_const".to_owned());
            f.instructions = vec![
                fruitter_core::lir::LirInstruction::new(0x1000, "r0 = \"shared_const\"", vec![]),
                fruitter_core::lir::LirInstruction::new(0x1004, "r1 = r0", vec![]),
                fruitter_core::lir::LirInstruction::new(0x1008, "ret", vec![]),
            ];
            m.functions.insert(f.id, f);
        }
        let mut rare = FunctionInfo::new(0x9000);
        rare.raw_name = "rareFn".to_owned();
        rare.library_uri = "package:demo/main.dart".to_owned();
        rare.class_name = "Rare".to_owned();
        rare.constants.insert("unique_const".to_owned());
        rare.instructions = vec![
            fruitter_core::lir::LirInstruction::new(0x9000, "r0 = \"unique_const\"", vec![]),
            fruitter_core::lir::LirInstruction::new(0x9004, "r0 = r0 + r0", vec![]),
            fruitter_core::lir::LirInstruction::new(0x9008, "ret", vec![]),
        ];
        m.functions.insert(rare.id, rare);
        let db = SignatureDb::from_model(&m, false);
        assert!(db.rare_by_op_built);
        // Every bigram in rare_by_op is shared by at most 20 identities
        // (here: the common sequence bigrams must be excluded).
        assert!(
            db.rare_by_op.values().all(|ids| ids.len() <= 26),
            "rare_by_op must stay small"
        );
        let common_present = db
            .rare_by_op
            .keys()
            .any(|b| db.by_op.get(b).is_some_and(|ids| ids.len() > 20));
        assert!(!common_present, "common bigram leaked into rare_by_op");
        // Equivalence with a JSON round-trip (cache rebuilt identically).
        let db2 = SignatureDb::from_json(&db.to_json().unwrap()).unwrap();
        assert_eq!(db.rare_by_op, db2.rare_by_op);
        // Guard: matching the distinct-sequence function against the
        // 2,100-signature DB must not scan common-bigram buckets per
        // target (the Phase K O(N*M*K) blowup). Generous bound: cached
        // matching is milliseconds; uncached was minutes. (A purely
        // common-sequence target has no rare-bigram candidates and
        // correctly returns None — that is the cache working as
        // designed, so it is the rare function that must match.)
        let target = m
            .functions
            .values()
            .find(|f| f.raw_name == "rareFn")
            .expect("rare function present")
            .clone();
        let matched = db.best_match_bp(&m, &target);
        assert!(matched.is_some(), "rare-sequence target must match");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(20),
            "2,100-signature guard test too slow: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn incompatibility_detects_dart_and_pointer_mismatch() {
        let mut model = model_with("fromJson");
        model.dart_version = Some("3.11.0".to_owned());
        let mut db = SignatureDb::from_model(&model, false);
        assert!(db.incompatibility(&model).is_none());
        db.meta.dart_version = "3.10.0".to_owned();
        assert!(db.incompatibility(&model).is_some());
        db.meta.dart_version = "3.11.0".to_owned();
        db.meta.pointer_mode = "Uncompressed64".to_owned();
        assert!(db.incompatibility(&model).is_some());
    }

    #[test]
    fn signature_db_matches_position_and_content() {
        let plain = model_with("fromJson");
        let db = SignatureDb::from_model(&plain, true);
        assert_eq!(db.len(), 1);
        let mut obf = model_with("a");
        let mut f = obf.functions.remove(&FuncId::new(0x1000)).unwrap();
        f.addr = 0x2000;
        f.id = FuncId::new(0x2000);
        obf.functions.insert(FuncId::new(0x2000), f);
        obf.call_graph.insert(FuncId::new(0x2000), BTreeSet::new());
        let pass = FuzzySdkFingerprintPass {
            db: Some(db),
            ..Default::default()
        };
        let votes = pass.run_func(&obf, FuncId::new(0x2000));
        assert_eq!(votes.len(), 1);
        assert_eq!(votes[0].candidate, "fromJson");
    }
}
