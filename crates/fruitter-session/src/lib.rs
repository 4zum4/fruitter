//! Fruitter interactive session engine (Plan v12 Phase 1): everything the
//! desktop GUI needs except pixels — binary loading (async, cancellable),
//! search/xref indexes, an LRU compiled-function cache with ASM↔HIR sync
//! maps, undoable renames/comments, Auto-Deobf via the lightweight
//! streaming analysis, CFG layout, and `.frproj.json` persistence.
//!
//! Long-lived-process hygiene (Rule 23): worker pools are bounded to
//! `(cpus - 2).clamp(1, 8)` threads with 64 MiB stacks (deep lifts never
//! run on a 1 MiB UI stack); swapping binaries drops the old model on a
//! pool thread and then prunes the LIR text interner.

pub mod cache;
pub mod commands;
pub mod database;
pub mod graph_layout;
pub mod index;
pub mod project;
pub mod xrefs;

use cache::{AsmLine, CompiledFunctionView, FunctionViewCache, SyncMap};
use commands::{
    Command, CommandStack, DeobfSnapshot, NavHistory, ValidateError, apply_to_overlay,
    validate_dart_identifier, validate_local_name,
};
pub use commands::{NavEntry, ViewMode};
use fruitter_core::ids::{ClassId, FuncId, ValueId};
use fruitter_core::provenance::{AnnotatedName, NameOverlay};
use fruitter_core::snapshot::SnapshotModel;
use fruitter_core::types::DartType;
use fruitter_deobf::p2_fingerprint::SignatureDb;
use fruitter_deobf::{AnchorFinding, LightweightDeobfResult};
use fruitter_frontend::native_elf::ElfCodeReader;
use fruitter_lifter::ArchLifter as _;
use index::SearchIndex;
use project::{Bookmark, ProjectFile};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::time::Instant;
use xrefs::XrefIndex;

pub use cache::{MAX_CACHED_VIEWS, SyncMap as SessionSyncMap};
pub use graph_layout::{
    DUMMY_W, EdgeKind, GraphEdge, GraphLayout, GraphNode, LayoutError, MAX_GRAPH_BLOCKS,
    MAX_NODE_LINES,
};
pub use index::{HitKind, SearchFilter, SearchHit};
pub use xrefs::CallXref;

#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error("no binary loaded")]
    NoModel,
    #[error("function {0:#x} not found")]
    FuncNotFound(u64),
    #[error("function {0:#x} failed to compile: {1}")]
    Compile(u64, String),
    #[error("name validation failed: {0}")]
    Validate(#[from] ValidateError),
    #[error("load failed: {0}")]
    Load(String),
    #[error("project error: {0}")]
    Project(#[from] project::ProjectError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Bounded worker pool per Rule 23.
pub fn worker_pool() -> rayon::ThreadPool {
    let cpus = std::thread::available_parallelism()
        .map(|v| v.get())
        .unwrap_or(4);
    let n = cpus.saturating_sub(2).clamp(1, 8);
    rayon::ThreadPoolBuilder::new()
        .num_threads(n)
        .stack_size(64 * 1024 * 1024)
        .build()
        .expect("worker pool build must succeed")
}

/// What to open.
#[derive(Debug, Clone)]
pub enum LoadRequest {
    Elf(PathBuf),
    Blutter(PathBuf),
    /// Plan v14 #4: IDA-style `.frdb` database — reopened with zero
    /// re-parse / zero Capstone (model + indexes + deobf tables ride
    /// inside the file).
    Database(PathBuf),
}

impl LoadRequest {
    pub fn path(&self) -> &Path {
        match self {
            LoadRequest::Elf(p) | LoadRequest::Blutter(p) | LoadRequest::Database(p) => p,
        }
    }
    pub fn kind(&self) -> &'static str {
        match self {
            LoadRequest::Elf(_) => "elf",
            LoadRequest::Blutter(_) => "blutter",
            LoadRequest::Database(_) => "database",
        }
    }
}

/// Session tables carried by a `.frdb` preload (plan v14 #4): applied
/// verbatim by `set_loaded` instead of rebuilding indexes / re-running
/// Auto-Deobf.
pub struct PreloadedSession {
    pub xref_index: XrefIndex,
    pub search_index: SearchIndex,
    pub resolved_funcs: BTreeMap<FuncId, AnnotatedName>,
    pub resolved_fields: BTreeMap<String, AnnotatedName>,
    pub return_types: BTreeMap<FuncId, DartType>,
    pub field_types: BTreeMap<String, DartType>,
    pub type_hints: BTreeMap<String, String>,
    pub anchors: Vec<AnchorFinding>,
    pub deobf_stats: DeobfStats,
    pub overlay: NameOverlay,
    pub bookmarks: Vec<Bookmark>,
    pub last_location: Option<project::LastLocation>,
    pub database_path: PathBuf,
}

/// A fully parsed binary ready to swap into a session.
pub struct LoadedBinary {
    pub model: Arc<SnapshotModel>,
    pub elf_reader: Option<ElfCodeReader>,
    pub kind: String,
    pub path: PathBuf,
    pub sha256: String,
    /// `Some` only for `.frdb` loads (plan v14 #4).
    pub preloaded: Option<PreloadedSession>,
}

/// Blocking load used by both the async loader and tests. `max_threads`
/// caps frontend decode parallelism (GUI passes its pool size).
pub fn load_binary(
    req: &LoadRequest,
    max_threads: Option<usize>,
    progress: &(dyn Fn(usize, usize) + Sync + Send),
) -> Result<LoadedBinary, String> {
    let path = req.path().to_path_buf();
    // Plan v14 #4: `.frdb` loads skip ELF parse + Capstone entirely;
    // the original ELF (when still present) is only re-opened for the
    // Hex Bytes reader, so the database also works standalone.
    if let LoadRequest::Database(p) = req {
        progress(1, 4);
        let db =
            database::load_database(p).map_err(|e| format!("database {}: {e}", p.display()))?;
        progress(2, 4);
        let elf_reader = {
            let bp = PathBuf::from(&db.binary_path);
            if !db.binary_path.is_empty() && bp.is_file() {
                ElfCodeReader::open(&bp).ok()
            } else {
                None
            }
        };
        let kind = if db.binary_kind.is_empty() {
            "elf".to_owned()
        } else {
            db.binary_kind.clone()
        };
        let binary_path = PathBuf::from(&db.binary_path);
        let sha256 = db.binary_sha256.clone();
        let preloaded = PreloadedSession {
            xref_index: db.xref_index,
            search_index: db.search_index,
            resolved_funcs: db.resolved_funcs,
            resolved_fields: db.resolved_fields,
            return_types: db.return_types,
            field_types: db.field_types,
            type_hints: db.type_hints,
            anchors: db.anchors,
            deobf_stats: db.deobf_stats,
            overlay: db.overlay,
            bookmarks: db.bookmarks,
            last_location: db.last_location,
            database_path: p.clone(),
        };
        progress(3, 4);
        progress(4, 4);
        return Ok(LoadedBinary {
            model: Arc::new(db.model),
            elf_reader,
            kind,
            path: binary_path,
            sha256,
            preloaded: Some(preloaded),
        });
    }
    let (model, elf_reader) = match req {
        LoadRequest::Elf(p) => {
            let bytes = std::fs::read(p).map_err(|e| format!("read {}: {e}", p.display()))?;
            progress(1, 4);
            let image = fruitter_frontend::native_elf::parse_elf_image(&bytes)
                .map_err(|e| format!("ELF parse {}: {e}", p.display()))?;
            progress(2, 4);
            let model = fruitter_frontend::native_elf::assemble_snapshot_model_with_threads(
                &bytes,
                &image,
                max_threads,
            )
            .map_err(|e| format!("snapshot assembly {}: {e}", p.display()))?;
            let reader = ElfCodeReader::open(p).ok();
            (model, reader)
        }
        LoadRequest::Blutter(p) => {
            let model = fruitter_frontend::blutter_dir(p)
                .map_err(|e| format!("blutter parse {}: {e}", p.display()))?;
            (model, None)
        }
        // Handled by the early return above.
        LoadRequest::Database(_) => unreachable!("database handled above"),
    };
    progress(3, 4);
    let sha256 = project::binary_sha256(&path).unwrap_or_default();
    progress(4, 4);
    Ok(LoadedBinary {
        model: Arc::new(model),
        elf_reader,
        kind: req.kind().to_owned(),
        path,
        sha256,
        preloaded: None,
    })
}

#[derive(Debug, Clone)]
pub enum LoadEvent {
    Progress { done: usize, total: usize },
    Loaded,
    Failed(String),
    Cancelled,
}

/// Wakeup callback fired by background workers right after each event
/// is sent, so the GUI can `request_repaint()` (v12.2 #3, Rule 23
/// event-driven loop: no mouse-move needed to see progress).
pub type WakeupFn = Arc<dyn Fn() + Send + Sync>;

fn wake(on_event: &Option<WakeupFn>) {
    if let Some(cb) = on_event {
        cb();
    }
}

/// Background binary loader: stage events over a channel; the old model
/// (if any) is dropped by the receiving session on its pool (Rule 23).
pub struct AsyncLoader {
    pub cancel: Arc<AtomicBool>,
}

impl Default for AsyncLoader {
    fn default() -> Self {
        Self::new()
    }
}

impl AsyncLoader {
    pub fn new() -> Self {
        Self {
            cancel: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn start(&self, req: LoadRequest) -> mpsc::Receiver<LoadEvent> {
        let (tx, rx) = mpsc::channel();
        let cancel = self.cancel.clone();
        let _ = std::thread::Builder::new()
            .name("fruitter-loader".to_owned())
            .stack_size(64 * 1024 * 1024)
            .spawn(move || {
                let progress = {
                    let tx = tx.clone();
                    move |done: usize, total: usize| {
                        let _ = tx.send(LoadEvent::Progress { done, total });
                    }
                };
                if cancel.load(Ordering::Relaxed) {
                    let _ = tx.send(LoadEvent::Cancelled);
                    return;
                }
                match load_binary(&req, None, &progress) {
                    Ok(loaded) => {
                        if cancel.load(Ordering::Relaxed) {
                            let _ = tx.send(LoadEvent::Cancelled);
                            return;
                        }
                        let _ = tx.send(LoadEvent::Loaded);
                        // `loaded` ownership: moved to the session by the
                        // caller via `take_loaded` pattern below — see
                        // `start_with_payload`.
                        drop(loaded);
                    }
                    Err(e) => {
                        let _ = tx.send(LoadEvent::Failed(e));
                    }
                }
            });
        rx
    }

    /// Loader variant that hands the parsed binary through a second
    /// channel so the session can swap it in without re-parsing.
    pub fn start_with_payload(
        &self,
        req: LoadRequest,
    ) -> (mpsc::Receiver<LoadEvent>, mpsc::Receiver<LoadedBinary>) {
        self.start_with_payload_and_wakeup(req, None, None)
    }

    /// Full loader: bounded decode parallelism (`max_threads`), a
    /// 64 MiB-stack worker thread (Rule 23 — deep snapshot assembly
    /// must never run on the OS-default 1 MiB stack), and an
    /// `on_event` wakeup fired after every channel send (v12.2 #3).
    pub fn start_with_payload_and_wakeup(
        &self,
        req: LoadRequest,
        max_threads: Option<usize>,
        on_event: Option<WakeupFn>,
    ) -> (mpsc::Receiver<LoadEvent>, mpsc::Receiver<LoadedBinary>) {
        let (tx, rx) = mpsc::channel();
        let (ptx, prx) = mpsc::channel();
        let cancel = self.cancel.clone();
        let fail_tx = tx.clone();
        let fail_wake = on_event.clone();
        let spawned = std::thread::Builder::new()
            .name("fruitter-loader".to_owned())
            .stack_size(64 * 1024 * 1024)
            .spawn(move || {
                let progress = {
                    let tx = tx.clone();
                    let on_event = on_event.clone();
                    move |done: usize, total: usize| {
                        let _ = tx.send(LoadEvent::Progress { done, total });
                        wake(&on_event);
                    }
                };
                if cancel.load(Ordering::Relaxed) {
                    let _ = tx.send(LoadEvent::Cancelled);
                    wake(&on_event);
                    return;
                }
                match load_binary(&req, max_threads, &progress) {
                    Ok(loaded) => {
                        if cancel.load(Ordering::Relaxed) {
                            let _ = tx.send(LoadEvent::Cancelled);
                            wake(&on_event);
                            return;
                        }
                        // Payload first, then Loaded: receivers that
                        // drain events until Loaded can immediately
                        // take the payload (no try_recv race).
                        let _ = ptx.send(loaded);
                        wake(&on_event);
                        let _ = tx.send(LoadEvent::Loaded);
                        wake(&on_event);
                    }
                    Err(e) => {
                        let _ = tx.send(LoadEvent::Failed(e));
                        wake(&on_event);
                    }
                }
            });
        if let Err(e) = spawned {
            let _ = fail_tx.send(LoadEvent::Failed(format!("loader thread spawn: {e}")));
            wake(&fail_wake);
        }
        (rx, prx)
    }
}

#[derive(Debug, Clone)]
pub struct DeobfOptions {
    pub sig_db_path: Option<PathBuf>,
    /// Flutter `--save-obfuscation-map` JSON (`--symbols`, v12.2 #6).
    pub symbols_path: Option<PathBuf>,
    /// Jadart/Blutter dump directory (`--jadart`, v12.2 #6).
    pub jadart_dir: Option<PathBuf>,
    pub min_confidence: f32,
    pub min_json_keys: usize,
    pub allow_sig_version_mismatch: bool,
}

impl Default for DeobfOptions {
    fn default() -> Self {
        Self {
            sig_db_path: None,
            symbols_path: None,
            jadart_dir: None,
            min_confidence: fruitter_core::provenance::DEFAULT_MIN_CONFIDENCE,
            min_json_keys: 3,
            allow_sig_version_mismatch: false,
        }
    }
}

/// Merge `--symbols` / `--jadart` hints into a lightweight result
/// (v12.2 #6). Everything lands in the deobf tables *below*
/// `NameOverlay`, so a `UserRenamed` name is never overwritten — the
/// overlay keeps winning in `func_display_name`/`EmitContext`.
/// Mirrors the CLI `--symbols` merge in `fruitter-cli` (`cmd_analyze`).
fn merge_aux_deobf_inputs(
    result: &mut LightweightDeobfResult,
    model: &SnapshotModel,
    opts: &DeobfOptions,
) -> Result<(), SessionError> {
    if let Some(p) = &opts.symbols_path {
        let map = fruitter_frontend::flutter_obf_map::ObfuscationMap::from_file(p)
            .map_err(|e| SessionError::Load(format!("symbols map {p:?}: {e}")))?;
        let mut merged = 0usize;
        for a in result.functions.values_mut() {
            if let Some(original) = map.by_obfuscated.get(&a.raw_name) {
                a.resolved_name = original.clone();
                a.provenance = fruitter_core::provenance::Provenance::MergedFrontend {
                    source: "flutter-obfuscation-map".to_owned(),
                };
                a.score_millis = 1000;
                a.is_obfuscated = *original != a.raw_name;
                merged += 1;
            }
        }
        result
            .warnings
            .push(format!("symbols map merged {merged} names (--symbols)"));
    }
    if let Some(dir) = &opts.jadart_dir {
        let secondary = fruitter_frontend::detect(dir)
            .and_then(|fe| fe.parse(dir))
            .map_err(|e| SessionError::Load(format!("jadart dir {dir:?}: {e}")))?;
        let (merged_model, _warnings) =
            fruitter_frontend::merger::HybridReconciler::reconcile(model, &secondary);
        // Reconciler records accepted secondary names as
        // `merged-name:<weight>:<name>` constants; lift them into the
        // deobf tables (still below the user overlay).
        let mut applied = 0usize;
        for (key, a) in result.functions.iter_mut() {
            let Ok(addr) = u64::from_str_radix(key, 16) else {
                continue;
            };
            let Some(f) = merged_model
                .functions
                .get(&fruitter_core::ids::FuncId::new(addr))
            else {
                continue;
            };
            for c in &f.constants {
                if let Some(rest) = c.strip_prefix("merged-name:") {
                    let name = rest
                        .rsplit_once(':')
                        .map(|(_, n)| n)
                        .unwrap_or(rest)
                        .to_owned();
                    if a.resolved_name == a.raw_name && !name.is_empty() {
                        a.resolved_name = name;
                        a.provenance = fruitter_core::provenance::Provenance::MergedFrontend {
                            source: "jadart".to_owned(),
                        };
                        a.is_obfuscated = true;
                        applied += 1;
                    }
                    break;
                }
            }
        }
        result
            .warnings
            .push(format!("jadart reconciled {applied} names (--jadart)"));
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub enum DeobfEvent {
    Progress { done: usize, total: usize },
    Done(Box<LightweightDeobfResult>),
    Failed(String),
    Cancelled,
}

#[derive(Debug, Clone)]
pub enum SaveEvent {
    Progress { done: usize, total: usize },
    Saved { path: PathBuf, revision: u64 },
    Failed(String),
}

#[derive(Debug, Clone)]
pub enum ExportHirEvent {
    Progress { done: usize, total: usize },
    Done { written: usize, failed: usize },
    Failed(String),
    Cancelled,
}

/// Statistics of the last Auto-Deobf run (Diagnostics panel).
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct DeobfStats {
    pub opaque_ratio: f64,
    pub total_instructions: usize,
    pub lifted_functions: usize,
    pub pass_votes: usize,
    pub cancelled: bool,
}

pub struct SessionState {
    model: Option<Arc<SnapshotModel>>,
    elf_reader: Option<ElfCodeReader>,
    binary_kind: String,
    binary_path: PathBuf,
    binary_sha256: String,
    overlay: NameOverlay,
    resolved_funcs: BTreeMap<FuncId, AnnotatedName>,
    resolved_fields: BTreeMap<String, AnnotatedName>,
    return_types: BTreeMap<FuncId, DartType>,
    field_types: BTreeMap<String, DartType>,
    type_hints: BTreeMap<String, String>,
    anchors: Vec<AnchorFinding>,
    deobf_stats: DeobfStats,
    deobf_revision: u64,
    search_index: Arc<SearchIndex>,
    xref_index: Arc<XrefIndex>,
    cache: FunctionViewCache,
    commands: CommandStack,
    nav: NavHistory,
    bookmarks: Vec<Bookmark>,
    bookmarks_dirty: bool,
    pool: Arc<rayon::ThreadPool>,
    saved_revision: u64,
    project_path: Option<PathBuf>,
    /// Attached `.frdb` path (plan v14 #4): `Ctrl+S` saves here when set.
    database_path: Option<PathBuf>,
}

impl Default for SessionState {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionState {
    pub fn new() -> Self {
        Self {
            model: None,
            elf_reader: None,
            binary_kind: String::new(),
            binary_path: PathBuf::new(),
            binary_sha256: String::new(),
            overlay: NameOverlay::new(),
            resolved_funcs: BTreeMap::new(),
            resolved_fields: BTreeMap::new(),
            return_types: BTreeMap::new(),
            field_types: BTreeMap::new(),
            type_hints: BTreeMap::new(),
            anchors: Vec::new(),
            deobf_stats: DeobfStats::default(),
            deobf_revision: 0,
            search_index: Arc::new(SearchIndex::build(&SnapshotModel::default())),
            xref_index: Arc::new(XrefIndex::default()),
            cache: FunctionViewCache::new(),
            commands: CommandStack::new(),
            nav: NavHistory::new(),
            bookmarks: Vec::new(),
            bookmarks_dirty: false,
            pool: Arc::new(worker_pool()),
            saved_revision: 0,
            project_path: None,
            database_path: None,
        }
    }

    pub fn pool(&self) -> &rayon::ThreadPool {
        &self.pool
    }
    pub fn model(&self) -> Option<&SnapshotModel> {
        self.model.as_deref()
    }
    pub fn has_model(&self) -> bool {
        self.model.is_some()
    }
    pub fn overlay(&self) -> &NameOverlay {
        &self.overlay
    }
    pub fn overlay_mut(&mut self) -> &mut NameOverlay {
        &mut self.overlay
    }
    pub fn is_dirty(&self) -> bool {
        self.overlay.revision != self.saved_revision || self.bookmarks_dirty
    }
    pub fn deobf_revision(&self) -> u64 {
        self.deobf_revision
    }
    pub fn saved_revision(&self) -> u64 {
        self.saved_revision
    }
    pub fn binary_kind(&self) -> &str {
        &self.binary_kind
    }
    pub fn binary_path(&self) -> &Path {
        &self.binary_path
    }
    pub fn binary_sha256(&self) -> &str {
        &self.binary_sha256
    }
    pub fn project_path(&self) -> Option<&Path> {
        self.project_path.as_deref()
    }
    pub fn database_path(&self) -> Option<&Path> {
        self.database_path.as_deref()
    }
    /// Plan v14 #3: resize the compiled-view LRU (GUI passes 64; the
    /// 256 default stays for headless test gates).
    pub fn set_cache_cap(&mut self, cap: usize) {
        self.cache.set_capacity(cap);
    }
    pub fn cache_capacity(&self) -> usize {
        self.cache.capacity()
    }
    pub fn search_index(&self) -> &SearchIndex {
        &self.search_index
    }
    pub fn xrefs(&self) -> &XrefIndex {
        &self.xref_index
    }
    pub fn cache(&self) -> &FunctionViewCache {
        &self.cache
    }
    pub fn cache_len(&self) -> usize {
        self.cache.len()
    }
    pub fn commands(&self) -> &CommandStack {
        &self.commands
    }
    pub fn nav(&self) -> &NavHistory {
        &self.nav
    }
    pub fn bookmarks(&self) -> &[Bookmark] {
        &self.bookmarks
    }
    pub fn anchors(&self) -> &[AnchorFinding] {
        &self.anchors
    }
    pub fn deobf_stats(&self) -> &DeobfStats {
        &self.deobf_stats
    }
    pub fn return_types(&self) -> &BTreeMap<FuncId, DartType> {
        &self.return_types
    }
    pub fn resolved_funcs(&self) -> &BTreeMap<FuncId, AnnotatedName> {
        &self.resolved_funcs
    }
    pub fn resolved_fields(&self) -> &BTreeMap<String, AnnotatedName> {
        &self.resolved_fields
    }

    /// Swap in a freshly loaded binary (Rule 23: old model dropped on a
    /// pool thread, then the LIR interner is pruned there too).
    pub fn set_loaded(&mut self, loaded: LoadedBinary) {
        let old = self.model.take();
        let old_search =
            std::mem::replace(&mut self.search_index, Arc::new(SearchIndex::default()));
        let old_xrefs = std::mem::replace(&mut self.xref_index, Arc::new(XrefIndex::default()));
        self.cache.clear();
        self.commands.clear();
        self.nav = NavHistory::new();
        self.bookmarks.clear();
        self.bookmarks_dirty = false;
        self.database_path = None;
        self.elf_reader = loaded.elf_reader.clone();
        self.binary_kind = loaded.kind;
        self.binary_path = loaded.path;
        self.binary_sha256 = loaded.sha256;
        self.model = Some(loaded.model.clone());
        let preloaded = loaded.preloaded;
        if let Some(pre) = preloaded {
            // Plan v14 #4: `.frdb` — indexes/tables/overlay ride inside
            // the file; zero rebuild, zero re-deobf.
            self.search_index = Arc::new(pre.search_index);
            self.xref_index = Arc::new(pre.xref_index);
            self.resolved_funcs = pre.resolved_funcs;
            self.resolved_fields = pre.resolved_fields;
            self.return_types = pre.return_types;
            self.field_types = pre.field_types;
            self.type_hints = pre.type_hints;
            self.anchors = pre.anchors;
            self.deobf_stats = pre.deobf_stats;
            self.overlay = pre.overlay;
            self.bookmarks = pre.bookmarks;
            self.saved_revision = self.overlay.revision;
            self.database_path = Some(pre.database_path);
            self.project_path = None;
            if let Some(loc) = pre.last_location {
                self.nav.push(NavEntry {
                    func: FuncId::new(loc.func_id),
                    addr: loc.addr,
                    view: match loc.view_mode.as_str() {
                        "Graph + HIR" => ViewMode::GraphHir,
                        "Full Graph" => ViewMode::FullGraph,
                        _ => ViewMode::AsmHir,
                    },
                });
            }
        } else {
            // Rule 22: pre-seed return types from signatures immediately.
            if let Some(model) = &self.model {
                self.return_types =
                    fruitter_deobf::p3_type_inference::signature_return_types(model);
                // Plan v14 #3: SPARSE resolved table — no per-function
                // `original()` clone for all ~155k functions at open.
                // Missing entries mean "original snapshot name" (see
                // `func_display_name`/`func_provenance`/search).
                self.resolved_funcs.clear();
                self.search_index = Arc::new(SearchIndex::build(model));
                self.xref_index = Arc::new(XrefIndex::build(model));
            }
            self.resolved_fields.clear();
            self.field_types.clear();
            self.type_hints.clear();
            self.anchors.clear();
            self.deobf_stats = DeobfStats::default();
        }
        self.deobf_revision += 1;
        if old.is_some() || !old_search.is_empty() || old_xrefs.direct_edge_count() > 0 {
            let pool = self.pool.clone();
            pool.spawn(move || {
                drop(old_search);
                drop(old_xrefs);
                drop(old);
                fruitter_core::lir::prune_interned_text();
            });
        }
    }

    /// Synchronous open (tests / headless use).
    pub fn open_blocking(&mut self, req: LoadRequest) -> Result<(), SessionError> {
        let loaded = load_binary(&req, None, &|_, _| {}).map_err(SessionError::Load)?;
        self.set_loaded(loaded);
        Ok(())
    }

    pub fn func_info(&self, id: FuncId) -> Option<&fruitter_core::snapshot::FunctionInfo> {
        self.model.as_ref().and_then(|m| m.functions.get(&id))
    }

    /// Effective display name: overlay > deobf-resolved > raw.
    pub fn func_display_name(&self, id: FuncId) -> String {
        if let Some(n) = self.overlay.func_name(id) {
            return n.to_owned();
        }
        if let Some(a) = self.resolved_funcs.get(&id)
            && a.resolved_name != a.raw_name
        {
            return a.resolved_name.clone();
        }
        self.func_info(id)
            .map(|f| f.raw_name.clone())
            .unwrap_or_default()
    }

    pub fn func_provenance(&self, id: FuncId) -> String {
        if self.overlay.funcs.contains_key(&id) {
            return "UserRenamed".to_owned();
        }
        match self.resolved_funcs.get(&id) {
            Some(a) => format!("{:?}", a.provenance),
            None => "OriginalSnapshot".to_owned(),
        }
    }

    pub fn class_display_name(&self, id: ClassId, fallback: &str) -> String {
        self.overlay
            .class_name(id)
            .map(str::to_owned)
            .unwrap_or_else(|| fallback.to_owned())
    }

    pub fn search(&self, query: &str, filter: SearchFilter, limit: usize) -> Vec<SearchHit> {
        self.search_index
            .search(query, filter, &self.overlay, &self.resolved_funcs, limit)
    }

    /// Case-aware search for the Ghidra-style results table (v12.3 #7);
    /// the GUI passes up to 2000 hits.
    pub fn search_options(
        &self,
        query: &str,
        filter: SearchFilter,
        limit: usize,
        case_sensitive: bool,
    ) -> Vec<SearchHit> {
        self.search_index.search_options(
            query,
            filter,
            &self.overlay,
            &self.resolved_funcs,
            limit,
            case_sensitive,
        )
    }

    pub fn navigate(&mut self, entry: NavEntry) {
        self.nav.push(entry);
    }
    pub fn nav_back(&mut self) -> Option<NavEntry> {
        self.nav.back()
    }
    pub fn nav_forward(&mut self) -> Option<NavEntry> {
        self.nav.forward()
    }
    pub fn nav_current(&self) -> Option<NavEntry> {
        self.nav.current()
    }

    pub fn toggle_bookmark(&mut self, func: FuncId, addr: Option<u64>, label: String) -> bool {
        self.bookmarks_dirty = true;
        if let Some(pos) = self
            .bookmarks
            .iter()
            .position(|b| b.func_id == func.get() && b.addr == addr)
        {
            self.bookmarks.remove(pos);
            false
        } else {
            self.bookmarks.push(Bookmark {
                func_id: func.get(),
                addr,
                label,
            });
            true
        }
    }

    /// Compile (or fetch fresh) the view for one function. Lift runs on
    /// the bounded pool (64 MiB stacks) inside `catch_unwind`, so one
    /// pathological function cannot crash the GUI (Playbook #1/#2).
    pub fn view(&mut self, id: FuncId) -> Result<Arc<CompiledFunctionView>, SessionError> {
        if let Some(v) = self.cache.peek(id) {
            if v.overlay_revision == self.overlay.revision {
                return Ok(self.cache.get(id).unwrap_or(v));
            }
            // Stale overlay revision: re-emit from cached MIR (< 2 ms).
            // (Analysis-table swaps refresh eagerly via `refresh_all_views`.)
            return self.reemit(id);
        }
        self.compile_uncached(id)
    }

    fn compile_uncached(&mut self, id: FuncId) -> Result<Arc<CompiledFunctionView>, SessionError> {
        let model = self.model.clone().ok_or(SessionError::NoModel)?;
        let f = model
            .functions
            .get(&id)
            .ok_or(SessionError::FuncNotFound(id.get()))?;
        // Borrow (never clone) the corpus-wide tables: cloning 155k-entry
        // maps per compile measured ~70ms (perf155) and blew the <30ms
        // Phase 6 budget. `pool.install` runs the closure synchronously,
        // so shared references are sound here.
        let overlay_rev = self.overlay.revision;
        let hints = &self.type_hints;
        let return_types = &self.return_types;
        let elf_reader = self.elf_reader.as_ref();
        let pool = self.pool.clone();
        let resolved_fields = &self.resolved_fields;
        let resolved_map = &self.resolved_funcs;
        let overlay = &self.overlay;
        let func_id = id;
        let func_addr = f.addr;
        let func_size = f.size;
        let t0 = Instant::now();
        let compiled = pool.install(|| {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let lifter = fruitter_lifter::arm64();
                let lifted = lifter.lift(&model, f);
                let mut mir = lifted.mir;
                fruitter_deobf::p1_abi_normalize::normalize(&mut mir);
                let mut conflicts = Vec::new();
                fruitter_deobf::p3_type_inference::infer_single_function_with_returns(
                    &mut mir,
                    &model,
                    hints,
                    return_types,
                    &mut conflicts,
                );
                let lift_ms = t0.elapsed().as_secs_f64() * 1000.0;
                let t1 = Instant::now();
                let ctx = fruitter_emit::EmitContext {
                    overlay: Some(overlay),
                    resolved_funcs: Some(resolved_map),
                    return_types: Some(return_types),
                };
                let (hir_doc, hir_stats, _) =
                    fruitter_emit::structurer::emit_hir_function_annotated(
                        &mir,
                        Some(&model),
                        Some(resolved_fields),
                        Some(f),
                        resolved_map.get(&func_id),
                        &ctx,
                    );
                let linear_text = fruitter_emit::linear_dart::emit_mir_function_ctx(
                    &mir,
                    Some(f),
                    Some(&model),
                    Some(resolved_fields),
                    resolved_map.get(&func_id),
                    Some(&ctx),
                );
                // Plan v14 #3: `linear_doc`/`linear_sync_map` are built
                // LAZILY (OnceLock, via `ensure_linear`) only when the
                // user opens Linear Dart — Structured HIR opens skip it.
                let hir_ms = t1.elapsed().as_secs_f64() * 1000.0;
                let asm_lines = build_asm_lines(&model, f, &mir, elf_reader);
                let sync_map = SyncMap::build(&mir, &hir_doc, &asm_lines);
                let cfg = mir.cfg();
                (
                    mir,
                    cfg,
                    asm_lines,
                    hir_doc,
                    hir_stats,
                    linear_text,
                    sync_map,
                    lift_ms,
                    hir_ms,
                )
            }))
        });
        let (mir, cfg, asm_lines, hir_doc, hir_stats, linear_text, sync_map, lift_ms, hir_ms) =
            compiled
                .map_err(|_| SessionError::Compile(id.get(), "panic during lift/emit".into()))?;
        let _ = (func_addr, func_size);
        let view = CompiledFunctionView {
            func_id,
            mir,
            cfg,
            asm_lines,
            hir_doc,
            hir_stats,
            linear_text,
            linear_cell: std::sync::OnceLock::new(),
            sync_map,
            overlay_revision: overlay_rev,
            lift_ms,
            hir_ms,
        };
        self.cache.put(view);
        Ok(self.cache.peek(id).expect("just put"))
    }

    /// Re-emit HIR/linear from a cached MIR at the current overlay
    /// revision — no re-lift (Rule 22 fast path).
    pub fn reemit(&mut self, id: FuncId) -> Result<Arc<CompiledFunctionView>, SessionError> {
        let cached = self
            .cache
            .peek(id)
            .ok_or(SessionError::FuncNotFound(id.get()))?;
        let model = self.model.clone().ok_or(SessionError::NoModel)?;
        let f = model
            .functions
            .get(&id)
            .ok_or(SessionError::FuncNotFound(id.get()))?;
        let mir = cached.mir.clone();
        // Borrow tables (see compile_uncached): re-emit must stay <5ms.
        let resolved_fields = &self.resolved_fields;
        let resolved_map = &self.resolved_funcs;
        let return_types = &self.return_types;
        let overlay = &self.overlay;
        let pool = self.pool.clone();
        let t1 = Instant::now();
        let (hir_doc, hir_stats, linear_text) = pool.install(|| {
            let ctx = fruitter_emit::EmitContext {
                overlay: Some(overlay),
                resolved_funcs: Some(resolved_map),
                return_types: Some(return_types),
            };
            let (doc, stats, _) = fruitter_emit::structurer::emit_hir_function_annotated(
                &mir,
                Some(&model),
                Some(resolved_fields),
                Some(f),
                resolved_map.get(&id),
                &ctx,
            );
            let linear = fruitter_emit::linear_dart::emit_mir_function_ctx(
                &mir,
                Some(f),
                Some(&model),
                Some(resolved_fields),
                resolved_map.get(&id),
                Some(&ctx),
            );
            (doc, stats, linear)
        });
        let hir_ms = t1.elapsed().as_secs_f64() * 1000.0;
        // Plan v14 #3: fresh view starts with an EMPTY OnceLock — the
        // Linear Dart document rebuilds lazily at the new overlay
        // revision on next `ensure_linear` (rename provenance stays
        // in sync without paying for views nobody opens in Linear).
        let sync_map = SyncMap::build(&mir, &hir_doc, &cached.asm_lines);
        let view = CompiledFunctionView {
            func_id: id,
            mir,
            cfg: cached.cfg.clone(),
            asm_lines: cached.asm_lines.clone(),
            hir_doc,
            hir_stats,
            linear_text,
            linear_cell: std::sync::OnceLock::new(),
            sync_map,
            overlay_revision: self.overlay.revision,
            lift_ms: cached.lift_ms,
            hir_ms,
        };
        self.cache.put(view);
        Ok(self.cache.peek(id).expect("just put"))
    }

    /// Plan v14 #3: materialize (once) the Linear Dart document +
    /// sync map for `view` using the session's CURRENT tables, and
    /// return them. Later calls are free (OnceLock).
    pub fn ensure_linear<'a>(
        &self,
        view: &'a CompiledFunctionView,
    ) -> &'a (fruitter_emit::HirDocument, SyncMap) {
        let model = self.model.clone();
        view.materialize_linear(|| {
            let ctx = fruitter_emit::EmitContext {
                overlay: Some(&self.overlay),
                resolved_funcs: Some(&self.resolved_funcs),
                return_types: Some(&self.return_types),
            };
            let doc = fruitter_emit::doc::build_document(
                &view.linear_text,
                &view.mir,
                model.as_deref(),
                Some(&self.resolved_fields),
                &ctx,
            );
            let map = SyncMap::build(&view.mir, &doc, &view.asm_lines);
            (doc, map)
        })
    }

    /// Plan v14 #2: instant process exit. Releases the ELF file handle
    /// (Windows file lock) immediately and `mem::forget`s the huge
    /// read-only heap tables instead of recursively dropping millions
    /// of small allocations on the UI thread (3-10 s "Not Responding").
    /// ONLY for process exit (`FruitterApp::on_exit`) — never for
    /// binary swaps, which still drop the old model on the pool
    /// thread in `set_loaded` (Rule 23).
    pub fn prepare_fast_exit(&mut self) {
        self.elf_reader = None;
        if let Some(m) = self.model.take() {
            std::mem::forget(m);
        }
        std::mem::forget(std::mem::replace(
            &mut self.search_index,
            Arc::new(SearchIndex::default()),
        ));
        std::mem::forget(std::mem::replace(
            &mut self.xref_index,
            Arc::new(XrefIndex::default()),
        ));
        std::mem::forget(std::mem::take(&mut self.resolved_funcs));
        std::mem::forget(std::mem::take(&mut self.resolved_fields));
        std::mem::forget(std::mem::take(&mut self.return_types));
        std::mem::forget(std::mem::take(&mut self.field_types));
        std::mem::forget(std::mem::take(&mut self.type_hints));
        std::mem::forget(std::mem::take(&mut self.cache));
    }

    /// Refresh every cached view that could reference `target` (its own
    /// view plus direct callers already in cache).
    fn refresh_affected(&mut self, target: FuncId) {
        let ids: Vec<FuncId> = self.cache_ids();
        for id in ids {
            let affected = id == target
                || self
                    .cache
                    .peek(id)
                    .is_some_and(|v| {
                        v.mir.instructions.iter().any(|ins| {
                            matches!(&ins.op,
                                fruitter_core::mir::MirOp::CallStatic { target: Some(t), .. } if *t == target)
                        })
                    });
            if affected {
                let _ = self.reemit(id);
            }
        }
    }

    fn refresh_all_views(&mut self) {
        for id in self.cache_ids() {
            let _ = self.reemit(id);
        }
    }

    fn cache_ids(&self) -> Vec<FuncId> {
        self.cache.ids()
    }

    // -- Renames (Rule 24) -------------------------------------------------

    pub fn rename_func(&mut self, id: FuncId, name: &str) -> Result<(), SessionError> {
        let name = name.trim();
        if !name.is_empty() {
            validate_dart_identifier(name, &BTreeSet::new())?;
        }
        let old = self.overlay.func_name(id).unwrap_or("").to_owned();
        if old == name {
            return Ok(());
        }
        self.overlay.set_func(id, name);
        self.commands.push(Command::RenameFunc {
            id,
            old,
            new: name.to_owned(),
        });
        self.refresh_affected(id);
        Ok(())
    }

    pub fn rename_class(&mut self, id: ClassId, name: &str) -> Result<(), SessionError> {
        let name = name.trim();
        if !name.is_empty() {
            validate_dart_identifier(name, &BTreeSet::new())?;
        }
        let old = self.overlay.class_name(id).unwrap_or("").to_owned();
        if old == name {
            return Ok(());
        }
        self.overlay.set_class(id, name);
        self.commands.push(Command::RenameClass {
            id,
            old,
            new: name.to_owned(),
        });
        self.refresh_all_views();
        Ok(())
    }

    pub fn rename_field(
        &mut self,
        class: ClassId,
        raw_offset: u32,
        name: &str,
    ) -> Result<(), SessionError> {
        let name = name.trim();
        if !name.is_empty() {
            validate_dart_identifier(name, &BTreeSet::new())?;
        }
        let old = self
            .overlay
            .field_name(class, raw_offset)
            .unwrap_or("")
            .to_owned();
        if old == name {
            return Ok(());
        }
        self.overlay.set_field(class, raw_offset, name);
        self.commands.push(Command::RenameField {
            class,
            raw_offset,
            old,
            new: name.to_owned(),
        });
        self.refresh_all_views();
        Ok(())
    }

    pub fn rename_local(
        &mut self,
        func: FuncId,
        value: ValueId,
        name: &str,
    ) -> Result<(), SessionError> {
        let name = name.trim();
        if !name.is_empty() {
            validate_local_name(&self.overlay, func, value, name)?;
        }
        let old = self
            .overlay
            .local_name(func, value)
            .unwrap_or("")
            .to_owned();
        if old == name {
            return Ok(());
        }
        self.overlay.set_local(func, value, name);
        self.commands.push(Command::RenameLocal {
            func,
            value,
            old,
            new: name.to_owned(),
        });
        if self.cache.contains(func) {
            let _ = self.reemit(func);
        }
        Ok(())
    }

    pub fn set_comment(&mut self, func: FuncId, addr: u64, text: &str) -> Result<(), SessionError> {
        let text = text.trim();
        let old = self.overlay.comment(func, addr).unwrap_or("").to_owned();
        if old == text {
            return Ok(());
        }
        self.overlay.set_comment(func, addr, text);
        self.commands.push(Command::SetComment {
            func,
            addr,
            old,
            new: text.to_owned(),
        });
        if self.cache.contains(func) {
            let _ = self.reemit(func);
        }
        Ok(())
    }

    pub fn undo(&mut self) -> bool {
        let Some(cmd) = self.commands.pop_undo() else {
            return false;
        };
        match &cmd {
            Command::ApplyDeobf { before, after } => {
                let after_clone = after.clone();
                self.apply_deobf_snapshot(before.clone());
                self.commands.push_redo(Command::ApplyDeobf {
                    before: before.clone(),
                    after: after_clone,
                });
            }
            _ => {
                apply_to_overlay(&mut self.overlay, &cmd, false);
                self.commands.push_redo(cmd.clone());
                self.refresh_all_views();
            }
        }
        true
    }

    pub fn redo(&mut self) -> bool {
        let Some(cmd) = self.commands.pop_redo() else {
            return false;
        };
        match &cmd {
            Command::ApplyDeobf { before, after } => {
                self.apply_deobf_snapshot(after.clone());
                self.commands.push_undo(Command::ApplyDeobf {
                    before: before.clone(),
                    after: after.clone(),
                });
            }
            _ => {
                apply_to_overlay(&mut self.overlay, &cmd, true);
                self.commands.push_undo(cmd.clone());
                self.refresh_all_views();
            }
        }
        true
    }

    fn deobf_snapshot(&self) -> DeobfSnapshot {
        DeobfSnapshot {
            resolved_funcs: self.resolved_funcs.clone(),
            resolved_fields: self.resolved_fields.clone(),
            return_types: self.return_types.clone(),
            field_types: self.field_types.clone(),
        }
    }

    fn apply_deobf_snapshot(&mut self, snap: DeobfSnapshot) {
        self.resolved_funcs = snap.resolved_funcs;
        self.resolved_fields = snap.resolved_fields;
        self.return_types = snap.return_types;
        self.field_types = snap.field_types;
        self.deobf_revision += 1;
        self.recompute_type_hints();
        self.refresh_all_views();
    }

    fn recompute_type_hints(&mut self) {
        self.type_hints.clear();
        for (id, a) in &self.resolved_funcs {
            if matches!(a.resolved_name.as_str(), "fromJson" | "toJson") {
                self.type_hints
                    .entry(format!("{:x}", id.get()))
                    .or_insert_with(|| "Map<String, dynamic>".to_owned());
            }
        }
    }

    /// Merge a finished lightweight analysis under the overlay (overlay
    /// always wins; this never touches `NameOverlay`).
    pub fn apply_deobf_result(&mut self, result: LightweightDeobfResult) {
        let before = self.deobf_snapshot();
        let mut resolved = BTreeMap::new();
        for (key, a) in &result.functions {
            // Plan v14 #3: SPARSE — plain originals (resolved == raw,
            // original provenance) carry no information; missing
            // entries fall back to the snapshot raw name everywhere.
            if a.resolved_name == a.raw_name
                && a.provenance == fruitter_core::provenance::Provenance::OriginalSnapshot
            {
                continue;
            }
            if let Ok(addr) = u64::from_str_radix(key, 16) {
                resolved.insert(FuncId::new(addr), a.clone());
            }
        }
        let after = DeobfSnapshot {
            resolved_funcs: resolved,
            resolved_fields: result.fields.clone(),
            return_types: result.return_types.clone(),
            field_types: result.field_types.clone(),
        };
        self.deobf_stats = DeobfStats {
            opaque_ratio: result.opaque_ratio,
            total_instructions: result.total_instructions,
            lifted_functions: result.lifted_functions,
            pass_votes: result.pass_votes,
            cancelled: result.cancelled,
        };
        self.anchors = result.anchors.clone();
        self.apply_deobf_snapshot(after.clone());
        self.commands.push(Command::ApplyDeobf { before, after });
    }

    fn load_sig_db(&self, opts: &DeobfOptions) -> Result<Option<SignatureDb>, SessionError> {
        match &opts.sig_db_path {
            None => Ok(None),
            Some(p) => {
                let text = std::fs::read_to_string(p).map_err(SessionError::Io)?;
                let db = SignatureDb::from_json(&text)
                    .map_err(|e| SessionError::Load(format!("sig db {p:?}: {e}")))?;
                Ok(Some(db))
            }
        }
    }

    /// Blocking Auto-Deobf on the caller's thread (tests/headless).
    pub fn run_deobf_blocking(
        &self,
        opts: &DeobfOptions,
        cancel: &AtomicBool,
        progress: &(dyn Fn(usize, usize) + Sync + Send),
    ) -> Result<LightweightDeobfResult, SessionError> {
        let model = self.model.clone().ok_or(SessionError::NoModel)?;
        let db = self.load_sig_db(opts)?;
        let mut result = fruitter_deobf::analyze_lightweight(
            &model,
            db.as_ref(),
            opts.min_confidence,
            opts.min_json_keys,
            opts.allow_sig_version_mismatch,
            Some(&self.pool),
            cancel,
            progress,
        );
        merge_aux_deobf_inputs(&mut result, &model, opts)?;
        Ok(result)
    }

    /// Background Auto-Deobf with progress events + cooperative cancel.
    pub fn spawn_deobf_async(
        &self,
        opts: DeobfOptions,
    ) -> (mpsc::Receiver<DeobfEvent>, Arc<AtomicBool>) {
        self.spawn_deobf_async_with_wakeup(opts, None)
    }

    /// Auto-Deobf with a wakeup fired after every event send so the GUI
    /// repaints progress without mouse motion (v12.2 #3).
    pub fn spawn_deobf_async_with_wakeup(
        &self,
        opts: DeobfOptions,
        on_event: Option<WakeupFn>,
    ) -> (mpsc::Receiver<DeobfEvent>, Arc<AtomicBool>) {
        let (tx, rx) = mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let model = match self.model.clone() {
            Some(m) => m,
            None => {
                let _ = tx.send(DeobfEvent::Failed("no binary loaded".into()));
                wake(&on_event);
                return (rx, cancel);
            }
        };
        let pool = self.pool.clone();
        let cancel2 = cancel.clone();
        let _ = std::thread::Builder::new()
            .name("fruitter-deobf".to_owned())
            .stack_size(64 * 1024 * 1024)
            .spawn(move || {
                let db = match &opts.sig_db_path {
                    None => None,
                    Some(p) => match std::fs::read_to_string(p)
                        .ok()
                        .and_then(|t| SignatureDb::from_json(&t).ok())
                    {
                        Some(db) => Some(db),
                        None => {
                            let _ =
                                tx.send(DeobfEvent::Failed(format!("cannot load sig db {p:?}")));
                            wake(&on_event);
                            return;
                        }
                    },
                };
                let tx2 = tx.clone();
                let on_progress = on_event.clone();
                let progress = move |done: usize, total: usize| {
                    let _ = tx2.send(DeobfEvent::Progress { done, total });
                    wake(&on_progress);
                };
                let mut result = fruitter_deobf::analyze_lightweight(
                    &model,
                    db.as_ref(),
                    opts.min_confidence,
                    opts.min_json_keys,
                    opts.allow_sig_version_mismatch,
                    Some(&pool),
                    &cancel2,
                    &progress,
                );
                if let Err(e) = merge_aux_deobf_inputs(&mut result, &model, &opts) {
                    let _ = tx.send(DeobfEvent::Failed(e.to_string()));
                    wake(&on_event);
                    return;
                }
                if cancel2.load(Ordering::Relaxed) {
                    let _ = tx.send(DeobfEvent::Cancelled);
                } else {
                    let _ = tx.send(DeobfEvent::Done(Box::new(result)));
                }
                wake(&on_event);
            });
        (rx, cancel)
    }

    /// CFG layout for the current view of `id` (Phase 4).
    pub fn graph_layout(&mut self, id: FuncId, force: bool) -> Result<GraphLayout, SessionError> {
        let view = self.view(id)?;
        let f = self.func_info(id).cloned();
        let mut texts: BTreeMap<fruitter_core::ids::BlockId, Vec<String>> = BTreeMap::new();
        for line in &view.asm_lines {
            if let Some(b) = line.block {
                texts.entry(b).or_default().push(line.text.clone());
            }
        }
        graph_layout::compute(&view.mir, f.as_ref(), &texts, force)
            .map_err(|e| SessionError::Load(e.to_string()))
    }

    // -- Project ---------------------------------------------------------

    pub fn build_project(&self) -> ProjectFile {
        ProjectFile {
            schema_version: project::PROJECT_SCHEMA,
            binary_sha256: self.binary_sha256.clone(),
            binary_kind: self.binary_kind.clone(),
            binary_path: self.binary_path.display().to_string(),
            overlay: self.overlay.clone(),
            bookmarks: self.bookmarks.clone(),
            last_location: self.nav.current().map(|e| project::LastLocation {
                func_id: e.func.get(),
                addr: e.addr,
                view_mode: e.view.label().to_owned(),
            }),
        }
    }

    /// Plan v14 #4: snapshot the whole session (model + indexes +
    /// deobf tables + overlay) as a `.frdb` database payload view.
    pub fn database_ref(&self) -> Result<crate::database::FruitterDatabaseRef<'_>, SessionError> {
        let model = self.model.as_ref().ok_or(SessionError::NoModel)?;
        Ok(crate::database::FruitterDatabaseRef {
            schema_version: crate::database::SCHEMA_VERSION,
            binary_sha256: &self.binary_sha256,
            binary_kind: &self.binary_kind,
            binary_path: self.binary_path.to_string_lossy().into_owned(),
            model,
            xref_index: &self.xref_index,
            search_index: &self.search_index,
            resolved_funcs: &self.resolved_funcs,
            resolved_fields: &self.resolved_fields,
            return_types: &self.return_types,
            field_types: &self.field_types,
            type_hints: &self.type_hints,
            anchors: &self.anchors,
            deobf_stats: &self.deobf_stats,
            overlay: &self.overlay,
            bookmarks: &self.bookmarks,
            last_location: self.nav.current().map(|e| project::LastLocation {
                func_id: e.func.get(),
                addr: e.addr,
                view_mode: e.view.label().to_owned(),
            }),
        })
    }

    /// Plan v14 #4: atomic `.frdb` save; marks the session clean and
    /// attaches the database path (Ctrl+S then saves here).
    pub fn save_database(&mut self, path: &Path) -> Result<(), SessionError> {
        let db = self.database_ref()?;
        crate::database::save_database_ref(path, &db)
            .map_err(|e| SessionError::Load(format!("save database: {e}")))?;
        self.saved_revision = self.overlay.revision;
        self.bookmarks_dirty = false;
        self.database_path = Some(path.to_path_buf());
        Ok(())
    }

    /// Record completion of an async `.frdb` save on the UI thread.
    pub fn mark_database_saved(&mut self, path: PathBuf, revision: u64) {
        self.database_path = Some(path);
        self.saved_revision = revision;
        self.bookmarks_dirty = false;
    }

    /// Background atomic `.frdb` save (64 MiB worker stack, O(1) `Arc` clones
    /// for model and indexes) with wakeup notifications on progress/completion.
    pub fn spawn_save_database_async_with_wakeup(
        &self,
        path: PathBuf,
        on_event: Option<WakeupFn>,
    ) -> mpsc::Receiver<SaveEvent> {
        let (tx, rx) = mpsc::channel();
        let Some(model) = self.model.clone() else {
            let _ = tx.send(SaveEvent::Failed("no binary loaded".into()));
            wake(&on_event);
            return rx;
        };
        let search_index = self.search_index.clone();
        let xref_index = self.xref_index.clone();
        let binary_sha256 = self.binary_sha256.clone();
        let binary_kind = self.binary_kind.clone();
        let binary_path = self.binary_path.to_string_lossy().into_owned();
        let resolved_funcs = self.resolved_funcs.clone();
        let resolved_fields = self.resolved_fields.clone();
        let return_types = self.return_types.clone();
        let field_types = self.field_types.clone();
        let type_hints = self.type_hints.clone();
        let anchors = self.anchors.clone();
        let deobf_stats = self.deobf_stats.clone();
        let overlay = self.overlay.clone();
        let bookmarks = self.bookmarks.clone();
        let last_location = self.nav.current().map(|e| project::LastLocation {
            func_id: e.func.get(),
            addr: e.addr,
            view_mode: e.view.label().to_owned(),
        });
        let revision = self.overlay.revision;
        let fail_tx = tx.clone();
        let fail_wake = on_event.clone();
        let spawned = std::thread::Builder::new()
            .name("fruitter-dbsave".to_owned())
            .stack_size(64 * 1024 * 1024)
            .spawn(move || {
                let db_ref = crate::database::FruitterDatabaseRef {
                    schema_version: crate::database::SCHEMA_VERSION,
                    binary_sha256: &binary_sha256,
                    binary_kind: &binary_kind,
                    binary_path,
                    model: &model,
                    xref_index: &xref_index,
                    search_index: &search_index,
                    resolved_funcs: &resolved_funcs,
                    resolved_fields: &resolved_fields,
                    return_types: &return_types,
                    field_types: &field_types,
                    type_hints: &type_hints,
                    anchors: &anchors,
                    deobf_stats: &deobf_stats,
                    overlay: &overlay,
                    bookmarks: &bookmarks,
                    last_location,
                };
                let progress = {
                    let tx = tx.clone();
                    let on_event = on_event.clone();
                    move |done: usize, total: usize| {
                        let _ = tx.send(SaveEvent::Progress { done, total });
                        wake(&on_event);
                    }
                };
                match crate::database::save_database_ref_with_progress(&path, &db_ref, &progress) {
                    Ok(()) => {
                        let _ = tx.send(SaveEvent::Saved { path, revision });
                    }
                    Err(e) => {
                        let _ = tx.send(SaveEvent::Failed(format!("save database: {e}")));
                    }
                }
                wake(&on_event);
            });
        if let Err(e) = spawned {
            let _ = fail_tx.send(SaveEvent::Failed(format!("db save thread spawn: {e}")));
            wake(&fail_wake);
        }
        rx
    }

    /// Open a `.frdb` synchronously (tests / headless).
    pub fn open_database_blocking(&mut self, path: &Path) -> Result<(), SessionError> {
        self.open_blocking(LoadRequest::Database(path.to_path_buf()))
    }

    pub fn save_project(&mut self, path: &Path) -> Result<(), SessionError> {
        let p = self.build_project();
        project::save_project(path, &p)?;
        self.saved_revision = self.overlay.revision;
        self.bookmarks_dirty = false;
        self.project_path = Some(path.to_path_buf());
        Ok(())
    }

    /// Load + apply a project file. SHA mismatch is an error the caller
    /// surfaces as a prompt (Playbook #9) before `apply_project_force`.
    pub fn load_project(&mut self, path: &Path) -> Result<ProjectFile, SessionError> {
        let p = project::load_project(path)?;
        self.check_project_sha(&p)?;
        self.apply_project_force(p.clone());
        self.project_path = Some(path.to_path_buf());
        Ok(p)
    }

    pub fn check_project_sha(&self, p: &ProjectFile) -> Result<(), SessionError> {
        if !p.binary_sha256.is_empty()
            && !self.binary_sha256.is_empty()
            && p.binary_sha256 != self.binary_sha256
        {
            return Err(SessionError::Project(project::ProjectError::ShaMismatch {
                project: p.binary_sha256.clone(),
                opened: self.binary_sha256.clone(),
            }));
        }
        Ok(())
    }

    pub fn apply_project_force(&mut self, p: ProjectFile) {
        self.overlay = p.overlay;
        self.bookmarks = p.bookmarks;
        self.commands.clear();
        if let Some(loc) = p.last_location {
            self.nav.push(NavEntry {
                func: FuncId::new(loc.func_id),
                addr: loc.addr,
                view: match loc.view_mode.as_str() {
                    "Graph + HIR" => ViewMode::GraphHir,
                    "Full Graph" => ViewMode::FullGraph,
                    _ => ViewMode::AsmHir,
                },
            });
        }
        self.saved_revision = self.overlay.revision;
        self.bookmarks_dirty = false;
        self.refresh_all_views();
    }

    // -- Exports ---------------------------------------------------------

    pub fn export_symbol_map(&self, path: &Path) -> Result<PathBuf, SessionError> {
        let model = self.model.as_deref().ok_or(SessionError::NoModel)?;
        Ok(project::export_symbol_map(
            path,
            model,
            &self.resolved_funcs,
            &self.resolved_fields,
            &self.overlay,
        )?)
    }

    pub fn export_ida_script(&self, path: &Path) -> Result<PathBuf, SessionError> {
        let model = self.model.as_deref().ok_or(SessionError::NoModel)?;
        Ok(project::export_ida_script(
            path,
            model,
            &self.resolved_funcs,
            &self.overlay,
        )?)
    }

    /// Export every function's HIR with the overlay applied into
    /// `dir/{addr:08x}_{name}.hir.dart`. Streams straight to disk per
    /// function instead of buffering all HIR strings in memory.
    /// Returns `(written, failed)`.
    pub fn export_hir_dir(&self, dir: &Path) -> Result<(usize, usize), SessionError> {
        let model = self.model.clone().ok_or(SessionError::NoModel)?;
        let cancel = AtomicBool::new(false);
        export_hir_dir_streaming(
            &model,
            &self.overlay,
            &self.resolved_funcs,
            &self.resolved_fields,
            &self.return_types,
            &self.pool,
            dir,
            &cancel,
            &|_, _| {},
        )
        .map_err(SessionError::Io)
    }

    /// Background streaming HIR export with cooperative cancel and
    /// throttled progress events (every 128 functions + final).
    pub fn spawn_export_hir_async_with_wakeup(
        &self,
        dir: PathBuf,
        on_event: Option<WakeupFn>,
    ) -> (mpsc::Receiver<ExportHirEvent>, Arc<AtomicBool>) {
        let (tx, rx) = mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let Some(model) = self.model.clone() else {
            let _ = tx.send(ExportHirEvent::Failed("no binary loaded".into()));
            wake(&on_event);
            return (rx, cancel);
        };
        let overlay = self.overlay.clone();
        let resolved_funcs = self.resolved_funcs.clone();
        let resolved_fields = self.resolved_fields.clone();
        let return_types = self.return_types.clone();
        let pool = self.pool.clone();
        let cancel2 = cancel.clone();
        let fail_tx = tx.clone();
        let fail_wake = on_event.clone();
        let spawned = std::thread::Builder::new()
            .name("fruitter-hirexport".to_owned())
            .stack_size(64 * 1024 * 1024)
            .spawn(move || {
                let progress = {
                    let tx = tx.clone();
                    let on_event = on_event.clone();
                    move |done: usize, total: usize| {
                        let _ = tx.send(ExportHirEvent::Progress { done, total });
                        wake(&on_event);
                    }
                };
                match export_hir_dir_streaming(
                    &model,
                    &overlay,
                    &resolved_funcs,
                    &resolved_fields,
                    &return_types,
                    &pool,
                    &dir,
                    &cancel2,
                    &progress,
                ) {
                    Ok((written, failed)) => {
                        if cancel2.load(Ordering::Relaxed) {
                            let _ = tx.send(ExportHirEvent::Cancelled);
                        } else {
                            let _ = tx.send(ExportHirEvent::Done { written, failed });
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(ExportHirEvent::Failed(format!("HIR export: {e}")));
                    }
                }
                wake(&on_event);
            });
        if let Err(e) = spawned {
            let _ = fail_tx.send(ExportHirEvent::Failed(format!(
                "HIR export thread spawn: {e}"
            )));
            wake(&fail_wake);
        }
        (rx, cancel)
    }
}

fn sanitize_export_stem(name: &str) -> String {
    let mut safe: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .take(80)
        .collect();
    if safe.is_empty() {
        safe.push_str("fn");
    }
    safe
}

#[allow(clippy::too_many_arguments)]
fn export_hir_dir_streaming(
    model: &SnapshotModel,
    overlay: &NameOverlay,
    resolved_funcs: &BTreeMap<FuncId, AnnotatedName>,
    resolved_fields: &BTreeMap<String, AnnotatedName>,
    return_types: &BTreeMap<FuncId, DartType>,
    pool: &rayon::ThreadPool,
    dir: &Path,
    cancel: &AtomicBool,
    progress: &(dyn Fn(usize, usize) + Sync + Send),
) -> Result<(usize, usize), std::io::Error> {
    use std::sync::atomic::AtomicUsize;
    std::fs::create_dir_all(dir)?;
    let ids: Vec<FuncId> = model
        .functions
        .values()
        .filter(|f| !f.is_stub)
        .map(|f| f.id)
        .collect();
    let total = ids.len();
    let done = AtomicUsize::new(0);
    let written = AtomicUsize::new(0);
    let failed = AtomicUsize::new(0);
    pool.install(|| {
        use rayon::prelude::*;
        ids.par_iter().for_each(|id| {
            if cancel.load(Ordering::Relaxed) {
                return;
            }
            let f = &model.functions[id];
            let display = overlay
                .func_name(*id)
                .map(str::to_owned)
                .or_else(|| {
                    resolved_funcs
                        .get(id)
                        .filter(|a| a.resolved_name != a.raw_name)
                        .map(|a| a.resolved_name.clone())
                })
                .unwrap_or_else(|| f.raw_name.clone());
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let lifter = fruitter_lifter::arm64();
                let mut mir = lifter.lift(model, f).mir;
                fruitter_deobf::p1_abi_normalize::normalize(&mut mir);
                let mut conflicts = Vec::new();
                fruitter_deobf::p3_type_inference::infer_single_function_with_returns(
                    &mut mir,
                    model,
                    &BTreeMap::new(),
                    return_types,
                    &mut conflicts,
                );
                let ctx = fruitter_emit::EmitContext {
                    overlay: Some(overlay),
                    resolved_funcs: Some(resolved_funcs),
                    return_types: Some(return_types),
                };
                let (text, _, _) = fruitter_emit::structurer::emit_hir_function_ctx(
                    &mir,
                    Some(model),
                    Some(resolved_fields),
                    Some(f),
                    resolved_funcs.get(id),
                    Some(&ctx),
                );
                let safe = sanitize_export_stem(&display);
                let path = dir.join(format!("{:08x}_{}.hir.dart", id.get(), safe));
                std::fs::write(&path, text)
            }));
            match r {
                Ok(Ok(())) => {
                    written.fetch_add(1, Ordering::Relaxed);
                }
                _ => {
                    failed.fetch_add(1, Ordering::Relaxed);
                }
            }
            let n = done.fetch_add(1, Ordering::Relaxed) + 1;
            if n.is_multiple_of(128) || n == total {
                progress(n, total);
            }
        });
    });
    if total == 0 {
        progress(0, 0);
    }
    Ok((
        written.load(Ordering::Relaxed),
        failed.load(Ordering::Relaxed),
    ))
}

/// ASM lines for one function: ELF slice disassembly when an
/// `ElfCodeReader` is available, else the snapshot's LIR texts.
fn build_asm_lines(
    _model: &SnapshotModel,
    f: &fruitter_core::snapshot::FunctionInfo,
    mir: &fruitter_core::mir::MirFunction,
    elf_reader: Option<&ElfCodeReader>,
) -> Vec<AsmLine> {
    let mut block_of = BTreeMap::new();
    for (bid, block) in &mir.blocks {
        for ins in &block.instructions {
            if let Some(a) = ins.addr {
                block_of.insert(a, *bid);
            }
        }
    }
    if let Some(reader) = elf_reader
        && f.size > 0
        && let Ok(raw) = reader.disassemble_range(f.addr, f.size)
        && !raw.is_empty()
    {
        let lir_text: BTreeMap<u64, String> = f
            .instructions
            .iter()
            .map(|i| (i.addr, i.text.to_string()))
            .collect();
        return raw
            .iter()
            .map(|r| {
                let mut text = format!("{} {}", r.mnemonic, r.op_str).trim().to_owned();
                if let Some(note) = lir_text.get(&r.addr)
                    && !note.is_empty()
                    && *note != text
                {
                    text = format!("{text}  ; {note}");
                }
                AsmLine {
                    addr: r.addr,
                    text,
                    mnemonic: r.mnemonic.clone(),
                    op_str: r.op_str.clone(),
                    raw_bytes: Some(r.bytes),
                    block: block_of.get(&r.addr).copied(),
                }
            })
            .collect();
    }
    // LIR fallback: no raw bytes exist here, but (mnemonic, op_str) must
    // still be split correctly — the GUI branch-target parser and the
    // Dart-register tint read `op_str` (v12.2 #1), so never hard-code "".
    fn split_mnemonic_op(text: &str) -> (String, String) {
        match text.split_once(char::is_whitespace) {
            Some((m, rest)) => (m.to_owned(), rest.trim().to_owned()),
            None => (text.to_owned(), String::new()),
        }
    }
    let mut out = Vec::new();
    for ins in &f.instructions {
        let block = block_of.get(&ins.addr).copied();
        let asm = ins.asm_lines();
        if asm.is_empty() {
            let text = ins.text.to_string();
            let (mnemonic, op_str) = split_mnemonic_op(&text);
            out.push(AsmLine {
                addr: ins.addr,
                text,
                mnemonic,
                op_str,
                raw_bytes: None,
                block,
            });
        } else {
            for line in asm {
                let (mnemonic, op_str) = split_mnemonic_op(line);
                out.push(AsmLine {
                    addr: ins.addr,
                    text: line.clone(),
                    mnemonic,
                    op_str,
                    raw_bytes: None,
                    block,
                });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plain_so() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join("testdata/build/plain/lib/arm64-v8a/libapp.so")
    }

    #[test]
    fn open_plain_indexes_and_seeds() {
        let so = plain_so();
        if !so.exists() {
            eprintln!("skip: fixture absent");
            return;
        }
        let mut s = SessionState::new();
        s.open_blocking(LoadRequest::Elf(so.clone())).unwrap();
        assert!(s.has_model());
        let n = s.model().unwrap().functions.len();
        assert!(n > 100, "expected >100 functions, got {n}");
        assert_eq!(s.search_index().functions(), n);
        assert!(s.xrefs().direct_edge_count() > 0);
        // search by an existing raw name fragment
        let some = s.model().unwrap().functions.values().next().unwrap();
        let (raw, addr) = (some.raw_name.clone(), some.addr);
        if !raw.is_empty() {
            let hits = s.search(&raw[..raw.len().min(4)], SearchFilter::Functions, 5);
            assert!(
                hits.iter().any(|h| h.func == Some(FuncId::new(addr))),
                "{hits:?}"
            );
        }
        // compile one function view headless
        let id = FuncId::new(addr);
        let v = s.view(id).unwrap();
        assert!(!v.hir_doc.lines.is_empty());
        assert!(v.lift_ms >= 0.0);
        // return_types pre-seeded (may be empty for this fixture)
        let _ = s.return_types();
    }

    /// Rule 25 regression (v12.2 #1): with the PT_LOAD fix, ASM lines
    /// come from `ElfCodeReader` (raw bytes present) and a direct `bl`
    /// carries its `#0x…` target in `op_str` so double-click navigation
    /// works — on the old build every range was rejected and the LIR
    /// fallback produced empty `op_str`s.
    #[test]
    fn asm_lines_use_elf_reader_and_resolve_bl_target() {
        let so = plain_so();
        if !so.exists() {
            eprintln!("skip: fixture absent");
            return;
        }
        let mut s = SessionState::new();
        s.open_blocking(LoadRequest::Elf(so)).unwrap();
        // Any caller with a proven direct callee must render a `bl #0x…`.
        let callers: Vec<FuncId> = s.xrefs().direct_callees.keys().copied().collect();
        assert!(!callers.is_empty(), "plain fixture must have direct calls");
        let mut found = false;
        for caller in callers.iter().take(64) {
            let Ok(view) = s.view(*caller) else { continue };
            if view
                .asm_lines
                .iter()
                .any(|l| l.mnemonic == "bl" && l.op_str.contains("#0x"))
            {
                assert!(
                    view.asm_lines.iter().any(|l| l.raw_bytes.is_some()),
                    "ELF-reader lines must carry raw_bytes"
                );
                found = true;
                break;
            }
        }
        assert!(found, "no compiled caller exposed a bl #0x… line");
    }

    /// Plan v13 #1: the Linear Dart view carries the same annotated
    /// spans as Structured HIR (not a bare `Vec::new()`), and a rename
    /// re-emits `linear_doc` with the new name.
    #[test]
    fn compiled_view_populates_linear_doc_spans() {
        use fruitter_emit::SpanTarget;
        let so = plain_so();
        if !so.exists() {
            eprintln!("skip: fixture absent");
            return;
        }
        let mut s = SessionState::new();
        s.open_blocking(LoadRequest::Elf(so)).unwrap();
        let callers: Vec<FuncId> = s.xrefs().direct_callees.keys().copied().collect();
        assert!(!callers.is_empty(), "plain fixture must have direct calls");
        let mut probed = false;
        for caller in callers.iter().take(64) {
            let Ok(view) = s.view(*caller) else { continue };
            // Plan v14 #3: linear doc is lazy — materialize on demand.
            assert!(!view.is_linear_materialized());
            let (linear_doc, linear_map) = s.ensure_linear(&view);
            assert!(
                !linear_doc.lines.is_empty(),
                "linear_doc must be populated for {:#x}",
                caller.get()
            );
            assert!(
                !linear_map.hir_line_to_addrs.is_empty(),
                "linear sync map must link lines for {:#x}",
                caller.get()
            );
            assert!(view.is_linear_materialized());
            let func_spans = linear_doc
                .lines
                .iter()
                .flat_map(|l| l.spans.iter())
                .filter(|sp| matches!(sp.target, SpanTarget::Func(_)))
                .count();
            if func_spans == 0 {
                continue;
            }
            // Rename a direct callee rendered in this view; the linear
            // document (re-emit path) must carry the new name + span.
            let callee = linear_doc
                .lines
                .iter()
                .flat_map(|l| l.spans.iter())
                .find_map(|sp| match sp.target {
                    SpanTarget::Func(f) if s.func_info(f).is_some() => Some(f),
                    _ => None,
                })
                .expect("a Func span with a snapshot entry");
            s.rename_func(callee, "linearProbeRenamed").unwrap();
            let v2 = s.view(*caller).unwrap();
            assert!(!v2.is_linear_materialized(), "re-emitted view starts lazy");
            let (linear_doc2, _) = s.ensure_linear(&v2);
            let text = linear_doc2.to_text();
            assert!(
                text.contains("linearProbeRenamed"),
                "rename must reach linear_doc of {:#x}:\n{text}",
                caller.get()
            );
            assert!(
                linear_doc2.lines.iter().any(|l| l.spans.iter().any(|sp| {
                    sp.target == SpanTarget::Func(callee)
                        && &l.text[sp.byte_range.clone()] == "linearProbeRenamed"
                })),
                "renamed callee must keep its Func span in linear_doc"
            );
            probed = true;
            break;
        }
        assert!(probed, "no probed caller exposed a linear Func span");
    }

    /// Rule 25 regression (v12.2 #3): background load + deobf must fire
    /// the wakeup callback (>= 2 per task: progress + terminal) and the
    /// session pool must respect the Rule 23 bound.
    #[test]
    fn async_loader_and_deobf_invoke_wakeup_on_bounded_pool() {
        use std::sync::atomic::AtomicUsize;
        let so = plain_so();
        if !so.exists() {
            eprintln!("skip: fixture absent");
            return;
        }
        let mut s = SessionState::new();
        s.open_blocking(LoadRequest::Elf(so.clone())).unwrap();
        let cpus = std::thread::available_parallelism()
            .map(|v| v.get())
            .unwrap_or(4);
        let bound = cpus.saturating_sub(2).clamp(1, 8);
        assert!(
            s.pool().current_num_threads() <= bound,
            "pool threads {} > bound {bound} (cpus={cpus})",
            s.pool().current_num_threads()
        );

        // Async load wakeup.
        let wakeups = Arc::new(AtomicUsize::new(0));
        let w = wakeups.clone();
        let loader = AsyncLoader::new();
        let (events, payload) = loader.start_with_payload_and_wakeup(
            LoadRequest::Elf(so),
            Some(bound),
            Some(Arc::new(move || {
                w.fetch_add(1, Ordering::Relaxed);
            })),
        );
        let deadline = Instant::now() + std::time::Duration::from_secs(120);
        loop {
            match events.recv_timeout(std::time::Duration::from_secs(10)) {
                Ok(LoadEvent::Loaded) => break,
                Ok(LoadEvent::Failed(e)) => panic!("async load failed: {e}"),
                Ok(LoadEvent::Cancelled) => panic!("async load cancelled unexpectedly"),
                Ok(LoadEvent::Progress { .. }) => {}
                Err(_) => assert!(
                    Instant::now() < deadline,
                    "async load timed out (wakeups so far: {})",
                    wakeups.load(Ordering::Relaxed)
                ),
            }
        }
        assert!(payload.try_recv().is_ok(), "payload must follow Loaded");
        let load_wakeups = wakeups.load(Ordering::Relaxed);
        assert!(
            load_wakeups >= 2,
            "loader wakeup fired {load_wakeups}x, expected >= 2"
        );

        // Async deobf wakeup (session already has the model loaded).
        let dwakeups = Arc::new(AtomicUsize::new(0));
        let w = dwakeups.clone();
        let (devents, _cancel) = s.spawn_deobf_async_with_wakeup(
            DeobfOptions::default(),
            Some(Arc::new(move || {
                w.fetch_add(1, Ordering::Relaxed);
            })),
        );
        let deadline = Instant::now() + std::time::Duration::from_secs(300);
        loop {
            match devents.recv_timeout(std::time::Duration::from_secs(10)) {
                Ok(DeobfEvent::Done(_)) => break,
                Ok(DeobfEvent::Failed(e)) => panic!("async deobf failed: {e}"),
                Ok(DeobfEvent::Cancelled) => panic!("async deobf cancelled unexpectedly"),
                Ok(DeobfEvent::Progress { .. }) => {}
                Err(_) => assert!(
                    Instant::now() < deadline,
                    "async deobf timed out (wakeups so far: {})",
                    dwakeups.load(Ordering::Relaxed)
                ),
            }
        }
        let deobf_wakeups = dwakeups.load(Ordering::Relaxed);
        assert!(
            deobf_wakeups >= 2,
            "deobf wakeup fired {deobf_wakeups}x, expected >= 2"
        );
    }

    /// Plan v14 #3: lazy linear_doc materializes on demand and its
    /// sync map matches an independent build; `block_starts` agrees
    /// with `block_to_asm_range`. Also: sparse resolved table.
    #[test]
    fn compiled_view_lazy_linear_doc_matches_sync() {
        let so = plain_so();
        if !so.exists() {
            eprintln!("skip: fixture absent");
            return;
        }
        let mut s = SessionState::new();
        s.set_cache_cap(64);
        assert_eq!(s.cache_capacity(), 64);
        s.open_blocking(LoadRequest::Elf(so)).unwrap();
        // Sparse (v14 #3): opening an ELF allocates no per-function
        // original entries.
        assert!(
            s.resolved_funcs().is_empty(),
            "set_loaded must not prefill resolved_funcs, got {}",
            s.resolved_funcs().len()
        );
        let id = s
            .model()
            .unwrap()
            .functions
            .values()
            .find(|f| !f.is_stub && !f.instructions.is_empty())
            .map(|f| f.id)
            .expect("a non-stub function");
        let v = s.view(id).unwrap();
        assert!(!v.is_linear_materialized(), "must start lazy");
        assert!(v.linear_doc().is_none());
        let (doc, map) = s.ensure_linear(&v);
        assert!(v.is_linear_materialized());
        assert!(!doc.lines.is_empty());
        let expected = SyncMap::build(&v.mir, doc, &v.asm_lines);
        assert_eq!(map.hir_line_to_addrs, expected.hir_line_to_addrs);
        assert_eq!(map.addr_to_hir_lines, expected.addr_to_hir_lines);
        // block_starts == starts of block_to_asm_range (both maps).
        for m in [&v.sync_map, map] {
            let starts: std::collections::BTreeSet<usize> =
                m.block_to_asm_range.values().map(|(a, _)| *a).collect();
            assert_eq!(m.block_starts, starts);
        }
    }

    /// Plan v14 #2: `prepare_fast_exit` releases the ELF file lock
    /// (Windows) and does not panic; the session is left empty.
    #[test]
    fn prepare_fast_exit_clears_handles_and_releases_file_lock() {
        let so = plain_so();
        if !so.exists() {
            eprintln!("skip: fixture absent");
            return;
        }
        let dir = std::env::temp_dir().join(format!("fruitter-fast-exit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let copy = dir.join("libapp-copy.so");
        std::fs::copy(&so, &copy).unwrap();
        let mut s = SessionState::new();
        s.open_blocking(LoadRequest::Elf(copy.clone())).unwrap();
        assert!(s.has_model());
        let _ = s.view(FuncId::new(
            s.model().unwrap().functions.keys().next().unwrap().get(),
        ));
        s.prepare_fast_exit();
        assert!(!s.has_model(), "model must be forgotten/taken");
        // On Windows deleting an open (locked) file fails; after
        // fast-exit preparation it must succeed immediately.
        std::fs::remove_file(&copy).expect("ELF lock must be released");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn bookmarks_mark_dirty_and_deobf_bumps_revision() {
        let so = plain_so();
        if !so.exists() {
            eprintln!("skip: fixture absent");
            return;
        }
        let dir = std::env::temp_dir().join(format!("fruitter-dirty-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut s = SessionState::new();
        s.open_blocking(LoadRequest::Elf(so)).unwrap();
        assert!(!s.is_dirty());
        let rev0 = s.deobf_revision();
        let first = *s.model().unwrap().functions.keys().next().unwrap();

        // Toggling a bookmark marks the session dirty; saving clears it.
        assert!(s.toggle_bookmark(first, None, "note".into()));
        assert!(s.is_dirty());
        let proj = dir.join("dirty.frproj.json");
        s.save_project(&proj).unwrap();
        assert!(!s.is_dirty());

        // Removing the bookmark marks dirty again; mark_database_saved clears it.
        assert!(!s.toggle_bookmark(first, None, "note".into()));
        assert!(s.is_dirty());
        s.mark_database_saved(dir.join("dirty.frdb"), s.overlay().revision);
        assert!(!s.is_dirty());

        // Applying Auto-Deobf bumps deobf_revision (and undo bumps it again).
        s.apply_deobf_result(LightweightDeobfResult::default());
        let rev1 = s.deobf_revision();
        assert!(rev1 > rev0, "rev1={rev1} must exceed rev0={rev0}");
        assert!(s.undo());
        assert!(s.deobf_revision() > rev1);
        std::fs::remove_dir_all(&dir).ok();
    }
}
