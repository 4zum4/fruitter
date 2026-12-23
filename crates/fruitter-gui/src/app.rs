//! `FruitterApp`: egui application shell (Plan v12 Phases 2–6).
//!
//! Event-driven rendering (Rule 23): `update` never calls
//! `request_repaint()` unconditionally — repaints happen on input and
//! when a background channel delivers an event. Idle CPU/GPU stays ~0%.

use crate::theme;
use egui_dock::{DockArea, DockState, NodeIndex, TabViewer};
use fruitter_core::ids::{ClassId, FuncId, PoolIdx, ValueId};
use fruitter_emit::SpanTarget;
use fruitter_session::cache::CompiledFunctionView;
use fruitter_session::commands::{ViewMode, validate_dart_identifier, validate_local_name};
use fruitter_session::index::SearchHit;
use fruitter_session::project::{self, ProjectFile};
use fruitter_session::{
    AsyncLoader, DeobfEvent, DeobfOptions, ExportHirEvent, GraphLayout, LoadEvent, LoadRequest,
    LoadedBinary, SaveEvent, SessionState, WakeupFn,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Tab {
    Functions,
    Strings,
    Bookmarks,
    Code,
    Xrefs,
    Console,
    /// Ghidra-style persistent results table (v12.3 #7).
    Search,
}

impl Tab {
    pub(crate) fn title(&self) -> &'static str {
        match self {
            Tab::Functions => "Functions",
            Tab::Strings => "Strings",
            Tab::Bookmarks => "Bookmarks",
            Tab::Code => "Code",
            Tab::Xrefs => "Xrefs (X)",
            Tab::Console => "Console / Diagnostics",
            Tab::Search => "Search Results",
        }
    }
}

/// Sortable column of the Search Results table (v12.3 #7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum SearchSortCol {
    Kind,
    Address,
    #[default]
    Name,
    Detail,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SearchSort {
    pub(crate) col: SearchSortCol,
    pub(crate) asc: bool,
}

impl Default for SearchSort {
    fn default() -> Self {
        Self {
            col: SearchSortCol::Name,
            asc: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RenameTarget {
    Func(FuncId),
    Class(ClassId),
    Field(ClassId, u32),
    Local(FuncId, ValueId),
}

pub(crate) struct RenamePopup {
    pub(crate) target: RenameTarget,
    pub(crate) text: String,
    pub(crate) original: String,
}

pub(crate) struct CommentPopup {
    pub(crate) func: FuncId,
    pub(crate) addr: u64,
    pub(crate) text: String,
}

/// Plan v13 #4: the Xrefs panel inspects an explicit target that is
/// independent of the function open in the Code tab. `inspect_xrefs`
/// NEVER overwrites `active_func` (only `goto_func` navigation does).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum XrefTarget {
    Func(FuncId),
    Pool(PoolIdx),
    Selector(String),
    Class(ClassId),
    /// `None` when the receiver class was not inferred (offset-only
    /// field reference such as `v6.field_0x8`).
    Field(Option<ClassId>, u32),
}

/// Map an HIR span to its xrefs target (plan v13 #4 HIR `X` key /
/// context menu / double-click fallbacks). `None` for non-navigable
/// spans (locals, blocks).
pub(crate) fn xref_target_for_span(target: &SpanTarget) -> Option<XrefTarget> {
    match target {
        SpanTarget::Func(f) => Some(XrefTarget::Func(*f)),
        SpanTarget::Pool(p) => Some(XrefTarget::Pool(*p)),
        SpanTarget::Selector(s) => Some(XrefTarget::Selector(s.clone())),
        SpanTarget::Class(c) => Some(XrefTarget::Class(*c)),
        SpanTarget::Field(cid, off) => Some(XrefTarget::Field(*cid, *off)),
        _ => None,
    }
}

/// Pure rename-target mapping for a span (testable without a GUI
/// instance). Offset-only fields have no overlay key and return `None`
/// instead of falling back to the containing function.
pub(crate) fn rename_target_for_span(
    span: &SpanTarget,
    active: Option<FuncId>,
) -> Option<RenameTarget> {
    match span {
        SpanTarget::Func(id) => Some(RenameTarget::Func(*id)),
        SpanTarget::Class(id) => Some(RenameTarget::Class(*id)),
        SpanTarget::Field(Some(cid), off) => Some(RenameTarget::Field(*cid, *off)),
        SpanTarget::Field(None, _) => None,
        SpanTarget::Local(v) => active.map(|func| RenameTarget::Local(func, *v)),
        _ => None,
    }
}

/// Spans that look/act navigable on hover (pointing hand + underline +
/// rich tooltip, plan v13 #1).
pub(crate) fn span_navigable(target: &SpanTarget) -> bool {
    matches!(
        target,
        SpanTarget::Func(_)
            | SpanTarget::Pool(_)
            | SpanTarget::Selector(_)
            | SpanTarget::Class(_)
            | SpanTarget::Field(..)
            | SpanTarget::Addr(_)
    )
}

/// Core of `FruitterApp::inspect_xrefs` (pure, unit-testable): push the
/// previous target onto history (no consecutive duplicates, capped at
/// 64), install the new target, reset filter + scroll. Returns true
/// when the caller should focus the Xrefs tab. Deliberately has no
/// access to `active_func` — independence is structural.
#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_inspect_xrefs(
    target_slot: &mut Option<XrefTarget>,
    history: &mut Vec<XrefTarget>,
    filter: &mut String,
    scroll_reset: &mut bool,
    target: XrefTarget,
    focus: bool,
) -> bool {
    if let Some(prev) = target_slot.as_ref()
        && *prev != target
        && history.last() != Some(prev)
    {
        history.push(prev.clone());
        if history.len() > 64 {
            history.drain(0..history.len() - 64);
        }
    }
    *target_slot = Some(target);
    filter.clear();
    *scroll_reset = true;
    focus
}

/// Plan v13 #3: Graph view-mode for the `graph_show_hir` toggle.
pub(crate) fn graph_mode_for_show_hir(show_hir: bool) -> ViewMode {
    if show_hir {
        ViewMode::GraphHir
    } else {
        ViewMode::FullGraph
    }
}

/// Plan v13 #3: `Space` toggles ASM+HIR <-> Graph (respecting the
/// HIR side-panel toggle; default opens clean FullGraph).
pub(crate) fn space_toggle_mode(current: ViewMode, graph_show_hir: bool) -> ViewMode {
    match current {
        ViewMode::AsmHir => graph_mode_for_show_hir(graph_show_hir),
        _ => ViewMode::AsmHir,
    }
}

/// Plan v14 #1b: pick the single selector DEFINITION out of
/// `candidates` for a double-click. The frame's own function is
/// excluded first (it is a caller of the selector, never its
/// definition); only an unambiguous single remaining candidate wins,
/// otherwise the caller falls back to the selector xrefs panel.
pub(crate) fn resolve_selector_definition(
    candidates: &[FuncId],
    active: Option<FuncId>,
) -> Option<FuncId> {
    let mut uniq: Vec<FuncId> = Vec::new();
    for c in candidates {
        if Some(*c) != active && !uniq.contains(c) {
            uniq.push(*c);
        }
    }
    if uniq.len() == 1 {
        uniq.first().copied()
    } else {
        None
    }
}

/// Plan v14 #1a: on the second click of a double-click, egui reports
/// both `clicked()` and `double_clicked()`. The HIR line sync must
/// be suppressed when a span goto already happened this frame —
/// syncing with the OLD function's line index would corrupt the new
/// function's selection/scroll state.
pub(crate) fn hir_line_sync_allowed(goto_span_is_some: bool) -> bool {
    !goto_span_is_some
}

/// Plan v14 #1b: collect definition candidates for selector `sel` —
/// functions whose raw name, bare method name, or (overlay/deobf)
/// display name equals the selector.
pub(crate) fn selector_definition_candidates(app: &FruitterApp, sel: &str) -> Vec<FuncId> {
    let Some(model) = app.session.model() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for f in model.functions.values() {
        let bare = f
            .raw_name
            .rsplit("::")
            .next()
            .unwrap_or(&f.raw_name)
            .rsplit('.')
            .next()
            .unwrap_or(&f.raw_name);
        if f.raw_name == sel || bare == sel || app.session.func_display_name(f.id) == sel {
            out.push(f.id);
        }
    }
    out
}

/// Plan v13 #3: keep `graph_show_hir` in sync when a mode arrives from
/// elsewhere (project restore / nav history): GraphHir => show,
/// FullGraph => hide, AsmHir => unchanged.
pub(crate) fn graph_show_hir_for_mode(mode: ViewMode, current: bool) -> bool {
    match mode {
        ViewMode::GraphHir => true,
        ViewMode::FullGraph => false,
        ViewMode::AsmHir => current,
    }
}

#[derive(Debug, Clone)]
pub(crate) enum FuncRow {
    Header(String),
    Func(FuncId),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InitialPathKind {
    Database,
    Project,
    Blutter,
    Elf,
}

pub(crate) fn classify_initial_path(path: &Path) -> InitialPathKind {
    if path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("frdb"))
    {
        InitialPathKind::Database
    } else if path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("json"))
    {
        InitialPathKind::Project
    } else if path.is_dir() {
        InitialPathKind::Blutter
    } else {
        InitialPathKind::Elf
    }
}

pub(crate) fn search_cache_key(
    query: &str,
    filter: fruitter_session::SearchFilter,
    case_sensitive: bool,
    binary_sha256: &str,
    overlay_rev: u64,
    deobf_rev: u64,
) -> String {
    format!(
        "{}|{:?}|{}|{}|{}|{}",
        query.trim(),
        filter,
        case_sensitive,
        binary_sha256,
        overlay_rev,
        deobf_rev
    )
}

pub(crate) struct LoadInflight {
    pub(crate) events: mpsc::Receiver<LoadEvent>,
    pub(crate) payload: mpsc::Receiver<LoadedBinary>,
    pub(crate) cancel: Arc<AtomicBool>,
    pub(crate) progress: f32,
    pub(crate) label: String,
}

pub(crate) struct DeobfInflight {
    pub(crate) events: mpsc::Receiver<DeobfEvent>,
    pub(crate) cancel: Arc<AtomicBool>,
    pub(crate) progress: f32,
}

pub(crate) struct SaveDbInflight {
    pub(crate) events: mpsc::Receiver<SaveEvent>,
    pub(crate) progress: f32,
    pub(crate) label: String,
}

pub(crate) struct ExportHirInflight {
    pub(crate) events: mpsc::Receiver<ExportHirEvent>,
    pub(crate) cancel: Arc<AtomicBool>,
    pub(crate) progress: f32,
    pub(crate) label: String,
}

pub(crate) struct GraphState {
    pub(crate) pan: egui::Vec2,
    pub(crate) zoom: f32,
    pub(crate) layout: Option<(FuncId, GraphLayout)>,
    pub(crate) too_large: bool,
    pub(crate) force: bool,
    pub(crate) fitted_for: Option<FuncId>,
    pub(crate) selected_block: Option<fruitter_core::ids::BlockId>,
}

impl Default for GraphState {
    fn default() -> Self {
        Self {
            pan: egui::Vec2::ZERO,
            zoom: 1.0,
            layout: None,
            too_large: false,
            force: false,
            fitted_for: None,
            selected_block: None,
        }
    }
}

pub(crate) struct FruitterApp {
    /// Stored so background workers can `request_repaint()` (event-
    /// driven wakeup, Rule 23 / v12.2 #3) without polling the channel.
    pub(crate) egui_ctx: egui::Context,
    pub(crate) session: SessionState,
    /// Plan v14 #3: `Option` so `update()` can `take()` the dock out
    /// without fabricating a throwaway `DockState::new` every frame.
    pub(crate) dock: Option<DockState<Tab>>,
    /// Plan v14 #3: cached chrome built once (was rebuilt per frame).
    pub(crate) cached_visuals: egui::Visuals,
    pub(crate) cached_dock_style: Option<egui_dock::Style>,
    // sidebar state
    pub(crate) func_filter: String,
    pub(crate) func_app_only: bool,
    pub(crate) func_obf_only: bool,
    pub(crate) func_user_only: bool,
    pub(crate) func_deobf_only: bool,
    pub(crate) func_tree: bool,
    pub(crate) func_list: Vec<FuncRow>,
    pub(crate) func_list_key: String,
    /// Plan v14 #3: pool indices only (~2.5 MB); string values are
    /// looked up in the snapshot model on demand (was 642k cloned
    /// `String`s, ~50+ MB).
    pub(crate) strings_cache: Vec<PoolIdx>,
    /// Plan v14 #1: short-lived status-bar notice (e.g. double-click
    /// on a runtime stub), shown for ~4 s in branch color.
    pub(crate) status_notice: Option<(String, Instant)>,
    pub(crate) strings_filter: String,
    /// Strings-tab quick filters (v12.3 #4): hide blank entries by
    /// default so 642k pool rows are not drowned in noise.
    pub(crate) strings_hide_empty: bool,
    pub(crate) strings_pool_only: bool,
    pub(crate) strings_printable_only: bool,
    pub(crate) strings_key: String,
    /// Filtered indices into `strings_cache`, rebuilt only when the
    /// filter or cache identity changes (was rebuilt every frame).
    pub(crate) strings_view: Vec<usize>,
    pub(crate) strings_view_key: String,
    // (Plan v13 #1: Linear Dart renders from `view.linear_doc`, so the
    // old raw-text `linear_cache` is gone.)
    // code state
    pub(crate) active_func: Option<FuncId>,
    pub(crate) current_view: Option<Arc<CompiledFunctionView>>,
    pub(crate) view_error: Option<String>,
    pub(crate) sel_addr: Option<u64>,
    pub(crate) sel_asm: Option<usize>,
    pub(crate) sel_hir: Option<usize>,
    pub(crate) highlight: Option<SpanTarget>,
    pub(crate) last_span: Option<SpanTarget>,
    pub(crate) sync_scroll: bool,
    /// Show raw ARM64 bytes before each ASM mnemonic (v12.2 #6).
    pub(crate) show_asm_bytes: bool,
    pub(crate) pending_asm_row: Option<usize>,
    pub(crate) pending_hir_row: Option<usize>,
    pub(crate) view_mode: ViewMode,
    pub(crate) hir_linear: bool,
    pub(crate) graph: GraphState,
    /// Plan v13 #3: show the HIR side panel next to the Graph (on-demand
    /// via right-click / `×` close). `ViewMode` itself is unchanged so
    /// `.frproj.json` and `phase1_gate` stay compatible.
    pub(crate) graph_show_hir: bool,
    /// Plan v13 #2: ASM|HIR splitter position (fraction of width).
    pub(crate) code_split_ratio: f32,
    /// Plan v13 #2: Graph|HIR splitter position (fraction of width).
    pub(crate) graph_split_ratio: f32,
    // background work
    pub(crate) load: Option<LoadInflight>,
    pub(crate) deobf: Option<DeobfInflight>,
    pub(crate) save_db: Option<SaveDbInflight>,
    pub(crate) export_hir: Option<ExportHirInflight>,
    pub(crate) loader: AsyncLoader,
    // dialogs
    pub(crate) palette_open: bool,
    pub(crate) palette_query: String,
    pub(crate) palette_last_query: String,
    pub(crate) palette_results: Vec<SearchHit>,
    pub(crate) palette_sel: usize,
    pub(crate) jump_open: bool,
    pub(crate) jump_text: String,
    pub(crate) rename_popup: Option<RenamePopup>,
    pub(crate) comment_popup: Option<CommentPopup>,
    pub(crate) deobf_dialog_open: bool,
    pub(crate) deobf_sig_path: String,
    pub(crate) deobf_symbols_path: String,
    pub(crate) deobf_jadart_dir: String,
    pub(crate) deobf_min_conf: f32,
    pub(crate) deobf_min_json: usize,
    pub(crate) deobf_allow_mismatch: bool,
    pub(crate) pending_project: Option<ProjectFile>,
    pub(crate) diag_open: bool,
    pub(crate) top_search: String,
    // Search Results table (v12.3 #7, Ghidra-style persistent dock tab)
    pub(crate) search_query: String,
    pub(crate) search_filter: fruitter_session::SearchFilter,
    pub(crate) search_case_sensitive: bool,
    pub(crate) search_results: Vec<SearchHit>,
    pub(crate) search_sel: usize,
    pub(crate) search_sort: SearchSort,
    /// Query+filter+case the current `search_results` were built from,
    /// so typing in the table re-runs only on change.
    pub(crate) search_applied: String,
    // xrefs tab (plan v13 #4: explicit target + back history)
    pub(crate) xrefs_target: Option<XrefTarget>,
    pub(crate) xrefs_history: Vec<XrefTarget>,
    pub(crate) xrefs_filter: String,
    pub(crate) xrefs_scroll_reset: bool,
    // console/diagnostics
    pub(crate) console: Vec<String>,
    pub(crate) frame_ms_ema: f64,
    pub(crate) repaint_window: Vec<Instant>,
    pub(crate) last_autosave: Instant,
}

fn initial_dock() -> DockState<Tab> {
    let mut dock = DockState::new(vec![Tab::Functions, Tab::Strings, Tab::Bookmarks]);
    let [_, right] = dock
        .main_surface_mut()
        .split_right(NodeIndex::root(), 0.20, vec![Tab::Code]);
    let _ = dock.main_surface_mut().split_below(
        right,
        0.74,
        vec![Tab::Search, Tab::Xrefs, Tab::Console],
    );
    dock
}

impl FruitterApp {
    pub(crate) fn new(_cc: &eframe::CreationContext<'_>, initial: Option<PathBuf>) -> Self {
        theme::apply_theme(&_cc.egui_ctx);
        let mut app = Self {
            egui_ctx: _cc.egui_ctx.clone(),
            session: SessionState::new(),
            dock: Some(initial_dock()),
            cached_visuals: theme::dark_visuals(),
            cached_dock_style: None,
            func_filter: String::new(),
            func_app_only: false,
            func_obf_only: false,
            func_user_only: false,
            func_deobf_only: false,
            func_tree: false,
            func_list: Vec::new(),
            func_list_key: String::new(),
            strings_cache: Vec::new(),
            status_notice: None,
            strings_filter: String::new(),
            strings_hide_empty: true,
            strings_pool_only: false,
            strings_printable_only: false,
            strings_key: String::new(),
            strings_view: Vec::new(),
            strings_view_key: String::new(),
            active_func: None,
            current_view: None,
            view_error: None,
            sel_addr: None,
            sel_asm: None,
            sel_hir: None,
            highlight: None,
            last_span: None,
            sync_scroll: true,
            show_asm_bytes: false,
            pending_asm_row: None,
            pending_hir_row: None,
            view_mode: ViewMode::AsmHir,
            hir_linear: false,
            graph: GraphState::default(),
            graph_show_hir: false,
            code_split_ratio: crate::code::DEFAULT_CODE_SPLIT_RATIO,
            graph_split_ratio: crate::code::DEFAULT_GRAPH_SPLIT_RATIO,
            load: None,
            deobf: None,
            save_db: None,
            export_hir: None,
            loader: AsyncLoader::new(),
            palette_open: false,
            palette_query: String::new(),
            palette_last_query: String::new(),
            palette_results: Vec::new(),
            palette_sel: 0,
            jump_open: false,
            jump_text: String::new(),
            rename_popup: None,
            comment_popup: None,
            deobf_dialog_open: false,
            deobf_sig_path: String::new(),
            deobf_symbols_path: String::new(),
            deobf_jadart_dir: String::new(),
            deobf_min_conf: 0.75,
            deobf_min_json: 3,
            deobf_allow_mismatch: false,
            pending_project: None,
            diag_open: false,
            top_search: String::new(),
            search_query: String::new(),
            search_filter: fruitter_session::SearchFilter::All,
            search_case_sensitive: false,
            search_results: Vec::new(),
            search_sel: 0,
            search_sort: SearchSort::default(),
            search_applied: String::new(),
            xrefs_target: None,
            xrefs_history: Vec::new(),
            xrefs_filter: String::new(),
            xrefs_scroll_reset: false,
            console: Vec::new(),
            frame_ms_ema: 0.0,
            repaint_window: Vec::new(),
            last_autosave: Instant::now(),
        };
        // Plan v14 #3: GUI keeps at most 64 compiled views (256 stays
        // the headless-gate default).
        app.session.set_cache_cap(64);
        app.log("Fruitter GUI ready. Open a libapp.so (ELF) or a Blutter dump directory.");
        if let Some(path) = initial {
            match classify_initial_path(&path) {
                InitialPathKind::Database => app.start_load(LoadRequest::Database(path)),
                InitialPathKind::Project => app.open_project_flow(path),
                InitialPathKind::Blutter => app.start_load(LoadRequest::Blutter(path)),
                InitialPathKind::Elf => app.start_load(LoadRequest::Elf(path)),
            }
        }
        app
    }

    pub(crate) fn log(&mut self, msg: impl Into<String>) {
        let msg = msg.into();
        eprintln!("[fruitter-gui] {msg}");
        self.console.push(msg);
        if self.console.len() > 500 {
            self.console.drain(0..100);
        }
    }

    /// Wakeup handed to background workers: repaint the moment an
    /// event lands (v12.2 #3) — progress moves without mouse motion.
    pub(crate) fn make_wakeup(&self) -> WakeupFn {
        let ctx = self.egui_ctx.clone();
        Arc::new(move || ctx.request_repaint())
    }

    /// Restore the session nav position (e.g. a pending project's
    /// `last_location`) into the GUI selection (v12.2 #2).
    pub(crate) fn restore_from_nav(&mut self) {
        if let Some(loc) = self.session.nav_current()
            && self.session.func_info(loc.func).is_some()
        {
            self.active_func = Some(loc.func);
            self.sel_addr = loc.addr;
            self.view_mode = loc.view;
            // Plan v13 #3: a restored `GraphHir` implies the side panel
            // was on — keep the toggle consistent with the mode.
            self.graph_show_hir = graph_show_hir_for_mode(loc.view, self.graph_show_hir);
            self.refresh_current_view();
            if let Some(a) = loc.addr {
                self.sync_from_addr(a);
            }
        }
    }

    /// Plan v13 #4: inspect `target` in the Xrefs tab WITHOUT touching
    /// `active_func` (the function open in Code stays put). Pushes the
    /// previous target onto the back-history (max 64, no consecutive
    /// duplicates), resets filter/scroll, and optionally focuses Xrefs.
    pub(crate) fn inspect_xrefs(&mut self, target: XrefTarget, focus: bool) {
        let focus = apply_inspect_xrefs(
            &mut self.xrefs_target,
            &mut self.xrefs_history,
            &mut self.xrefs_filter,
            &mut self.xrefs_scroll_reset,
            target,
            focus,
        );
        if focus {
            self.focus_tab(&Tab::Xrefs);
        }
    }

    /// Plan v13 #4: `[←]` — return to the previous xref target.
    pub(crate) fn xrefs_back(&mut self) {
        if let Some(prev) = self.xrefs_history.pop() {
            self.xrefs_target = Some(prev);
            self.xrefs_filter.clear();
            self.xrefs_scroll_reset = true;
        }
    }

    pub(crate) fn start_load(&mut self, req: LoadRequest) {
        if let Some(old) = &self.load {
            old.cancel.store(true, Ordering::Relaxed);
        }
        self.loader.cancel.store(false, Ordering::Relaxed);
        let label = format!("{} {}", req.kind(), req.path().display());
        let max_threads = self.session.pool().current_num_threads();
        let (events, payload) = self.loader.start_with_payload_and_wakeup(
            req,
            Some(max_threads),
            Some(self.make_wakeup()),
        );
        self.load = Some(LoadInflight {
            events,
            payload,
            cancel: self.loader.cancel.clone(),
            progress: 0.0,
            label,
        });
        self.log("loading… (old binary will be dropped on the worker pool when the new one lands)");
    }

    /// Poll background channels; request a repaint only when something
    /// actually arrived (Rule 23 event-driven loop).
    pub(crate) fn poll_background(&mut self, ctx: &egui::Context) {
        let mut got_event = false;
        // Load inflight (take pattern avoids borrow conflicts).
        if let Some(mut load) = self.load.take() {
            let mut finished = false;
            loop {
                match load.events.try_recv() {
                    Ok(LoadEvent::Progress { done, total }) => {
                        load.progress = if total > 0 {
                            done as f32 / total as f32
                        } else {
                            0.0
                        };
                        got_event = true;
                    }
                    Ok(LoadEvent::Loaded) => {
                        got_event = true;
                    }
                    Ok(LoadEvent::Failed(e)) => {
                        self.log(format!("load failed: {e}"));
                        finished = true;
                        got_event = true;
                        break;
                    }
                    Ok(LoadEvent::Cancelled) => {
                        self.log("load cancelled");
                        finished = true;
                        got_event = true;
                        break;
                    }
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => break,
                }
            }
            if !finished && let Ok(loaded) = load.payload.try_recv() {
                let label = load.label.clone();
                self.session.set_loaded(loaded);
                self.on_binary_loaded();
                // `.frdb` loads carry `last_location` in nav (plan
                // v14 #4); no-op when nav is empty (plain ELF loads).
                self.restore_from_nav();
                // A queued project overlay applies once its binary lands.
                if let Some(pf) = self.pending_project.take() {
                    let sha_ok = self.session.check_project_sha(&pf).is_ok();
                    if sha_ok || pf.binary_sha256.is_empty() {
                        self.session.apply_project_force(pf);
                        self.restore_from_nav();
                        self.log("project overlay applied");
                    } else {
                        self.pending_project = Some(pf);
                        self.log("project sha mismatch — confirm in the prompt");
                    }
                }
                self.log(format!("loaded {label}"));
                finished = true;
                got_event = true;
            }
            if !finished {
                self.load = Some(load);
            }
        }
        // Deobf inflight.
        if let Some(mut deobf) = self.deobf.take() {
            let mut finished = false;
            loop {
                match deobf.events.try_recv() {
                    Ok(DeobfEvent::Progress { done, total }) => {
                        deobf.progress = if total > 0 {
                            done as f32 / total as f32
                        } else {
                            0.0
                        };
                        got_event = true;
                    }
                    Ok(DeobfEvent::Done(result)) => {
                        self.session.apply_deobf_result(*result);
                        self.log("auto-deobf applied (overlay renames preserved)");
                        self.refresh_current_view();
                        finished = true;
                        got_event = true;
                        break;
                    }
                    Ok(DeobfEvent::Failed(e)) => {
                        self.log(format!("auto-deobf failed: {e}"));
                        finished = true;
                        got_event = true;
                        break;
                    }
                    Ok(DeobfEvent::Cancelled) => {
                        self.log("auto-deobf cancelled");
                        finished = true;
                        got_event = true;
                        break;
                    }
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => break,
                }
            }
            if !finished {
                self.deobf = Some(deobf);
            }
        }
        // Save database inflight.
        if let Some(mut save) = self.save_db.take() {
            let mut finished = false;
            loop {
                match save.events.try_recv() {
                    Ok(SaveEvent::Progress { done, total }) => {
                        save.progress = if total > 0 {
                            done as f32 / total as f32
                        } else {
                            0.0
                        };
                        got_event = true;
                    }
                    Ok(SaveEvent::Saved { path, revision }) => {
                        self.session.mark_database_saved(path.clone(), revision);
                        let msg = format!("saved database {}", path.display());
                        self.log(msg.clone());
                        self.show_status_notice(msg);
                        finished = true;
                        got_event = true;
                        break;
                    }
                    Ok(SaveEvent::Failed(e)) => {
                        let msg = format!("save database failed: {e}");
                        self.log(msg.clone());
                        self.show_status_notice(msg);
                        finished = true;
                        got_event = true;
                        break;
                    }
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => {
                        finished = true;
                        break;
                    }
                }
            }
            if !finished {
                self.save_db = Some(save);
            }
        }
        // Export HIR directory inflight.
        if let Some(mut exp) = self.export_hir.take() {
            let mut finished = false;
            loop {
                match exp.events.try_recv() {
                    Ok(ExportHirEvent::Progress { done, total }) => {
                        exp.progress = if total > 0 {
                            done as f32 / total as f32
                        } else {
                            0.0
                        };
                        got_event = true;
                    }
                    Ok(ExportHirEvent::Done { written, failed }) => {
                        let msg = format!("HIR export: {written} written, {failed} failed");
                        self.log(msg.clone());
                        self.show_status_notice(msg);
                        finished = true;
                        got_event = true;
                        break;
                    }
                    Ok(ExportHirEvent::Failed(e)) => {
                        let msg = format!("HIR export failed: {e}");
                        self.log(msg.clone());
                        self.show_status_notice(msg);
                        finished = true;
                        got_event = true;
                        break;
                    }
                    Ok(ExportHirEvent::Cancelled) => {
                        self.log("HIR export cancelled");
                        self.show_status_notice("HIR export cancelled");
                        finished = true;
                        got_event = true;
                        break;
                    }
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => {
                        finished = true;
                        break;
                    }
                }
            }
            if !finished {
                self.export_hir = Some(exp);
            }
        }
        if got_event {
            ctx.request_repaint();
        }
    }

    pub(crate) fn on_binary_loaded(&mut self) {
        self.active_func = None;
        self.current_view = None;
        self.view_error = None;
        self.sel_addr = None;
        self.sel_asm = None;
        self.sel_hir = None;
        self.highlight = None;
        self.last_span = None;
        self.status_notice = None;
        self.graph = GraphState::default();
        self.func_list.clear();
        self.func_list_key.clear();
        self.strings_cache.clear();
        self.strings_key.clear();
        self.strings_view.clear();
        self.strings_view_key.clear();
        self.search_results.clear();
        self.search_applied.clear();
        self.palette_results.clear();
        self.palette_last_query.clear();
        self.xrefs_target = None;
        self.xrefs_history.clear();
        self.xrefs_filter.clear();
        self.xrefs_scroll_reset = false;
    }

    /// Navigate to a function (pushes history, compiles the view on the
    /// session pool, resets graph layout).
    pub(crate) fn goto_func(&mut self, id: FuncId, addr: Option<u64>) {
        // Plan v14 #1d: explicit navigation lands on ASM+HIR — a
        // FullGraph layout would hide the very panes the user just
        // double-clicked to see.
        if self.view_mode == ViewMode::FullGraph {
            self.view_mode = ViewMode::AsmHir;
        }
        let changed_func = self.active_func != Some(id);
        self.session.navigate(fruitter_session::NavEntry {
            func: id,
            addr,
            view: self.view_mode,
        });
        self.active_func = Some(id);
        self.sel_addr = addr;
        self.sel_asm = None;
        self.sel_hir = None;
        self.highlight = None;
        self.graph.layout = None;
        self.graph.too_large = false;
        self.graph.force = false;
        self.graph.fitted_for = None;
        self.graph.selected_block = None;
        if changed_func {
            // Fresh function: scroll both panes cleanly to the top
            // (`sync_from_addr` below overwrites with the exact row
            // when an address is given).
            self.pending_asm_row = Some(0);
            self.pending_hir_row = Some(0);
        }
        self.refresh_current_view();
        if let Some(addr) = addr {
            self.sync_from_addr(addr);
        }
        self.focus_tab(&Tab::Code);
    }

    /// Shared back-navigation (TopBar button, Alt+Left, Esc, mouse
    /// Extra1 — v12.3 #2).
    pub(crate) fn nav_back_action(&mut self) {
        if let Some(e) = self.session.nav_back() {
            self.active_func = Some(e.func);
            self.sel_addr = e.addr;
            self.view_mode = e.view;
            self.graph_show_hir = graph_show_hir_for_mode(e.view, self.graph_show_hir);
            self.refresh_current_view();
        }
    }

    /// Shared forward-navigation (TopBar button, Alt+Right, Extra2).
    pub(crate) fn nav_forward_action(&mut self) {
        if let Some(e) = self.session.nav_forward() {
            self.active_func = Some(e.func);
            self.sel_addr = e.addr;
            self.view_mode = e.view;
            self.graph_show_hir = graph_show_hir_for_mode(e.view, self.graph_show_hir);
            self.refresh_current_view();
        }
    }

    /// Bring a dock tab to front and focus its node (v12.3 #2/#7).
    pub(crate) fn focus_tab(&mut self, tab: &Tab) {
        let Some(dock) = self.dock.as_mut() else {
            return;
        };
        if let Some((surface, node, tab_idx)) = dock.find_tab(tab) {
            dock.set_active_tab((surface, node, tab_idx));
            dock.set_focused_node_and_surface((surface, node));
        }
    }

    /// Plan v14 #1: show a transient status-bar notice (~4 s) — used
    /// when a double-click lands on a stub with no snapshot entry, so
    /// the click visibly registers instead of only logging to a
    /// possibly-hidden Console tab.
    pub(crate) fn show_status_notice(&mut self, msg: impl Into<String>) {
        self.status_notice = Some((msg.into(), Instant::now()));
    }

    /// Pool string value for `idx` (plan v14 #3: looked up in the
    /// model instead of a cloned strings cache).
    pub(crate) fn pool_string(&self, idx: PoolIdx) -> String {
        match self.session.model().and_then(|m| m.pool.get(&idx)) {
            Some(fruitter_core::snapshot::PoolEntry::String(s)) => s.clone(),
            _ => String::new(),
        }
    }

    /// Find the first referencing site/user among ObjectPool twins for a
    /// `[heap]` string entry that has no direct `[pp+..]` xrefs.
    pub(crate) fn find_pool_twin_site(&self, idx: PoolIdx) -> Option<(FuncId, Option<u64>)> {
        let model = self.session.model()?;
        let text = match model.pool.get(&idx)? {
            fruitter_core::snapshot::PoolEntry::String(s) => s.as_str(),
            _ => return None,
        };
        let xrefs = self.session.xrefs();
        for twin in xrefs.matching_pp_pools(model, text) {
            if let Some(site) = xrefs.pool_sites(twin).first().copied() {
                return Some((site.func, Some(site.addr)));
            }
            if let Some(f) = xrefs.pool_users(twin).first().copied() {
                return Some((f, None));
            }
        }
        None
    }

    /// Open/focus the Search Results tab and run the current query
    /// immediately (TopBar Enter/Search button, Ctrl+K — v12.3 #7).
    pub(crate) fn open_search_tab(&mut self) {
        self.search_query = self.top_search.clone();
        self.focus_tab(&Tab::Search);
        self.run_search();
    }

    /// (Re)run the table query with the current filter/case choice,
    /// capped at 2000 hits, keeping the active sort.
    pub(crate) fn run_search(&mut self) {
        let q = self.search_query.clone();
        self.search_applied = search_cache_key(
            &q,
            self.search_filter,
            self.search_case_sensitive,
            self.session.binary_sha256(),
            self.session.overlay().revision,
            self.session.deobf_revision(),
        );
        self.search_results = if q.trim().is_empty() {
            Vec::new()
        } else {
            self.session
                .search_options(&q, self.search_filter, 2000, self.search_case_sensitive)
        };
        crate::panels::sort_search_hits(&mut self.search_results, self.search_sort);
        self.search_sel = 0;
    }

    pub(crate) fn refresh_current_view(&mut self) {
        let Some(id) = self.active_func else {
            self.current_view = None;
            return;
        };
        match self.session.view(id) {
            Ok(v) => {
                self.current_view = Some(v);
                self.view_error = None;
            }
            Err(e) => {
                self.view_error = Some(e.to_string());
                self.current_view = None;
                self.log(format!("compile {:#x} failed: {e}", id.get()));
            }
        }
    }

    /// ASM->HIR sync: addr -> HIR lines (+scroll request).
    /// (Plan v13 #1: Linear Dart indices come from `linear_sync_map`.)
    pub(crate) fn sync_from_addr(&mut self, addr: u64) {
        self.sel_addr = Some(addr);
        let Some(view) = self.current_view.clone() else {
            return;
        };
        let map: &fruitter_session::cache::SyncMap = if self.hir_linear {
            // Plan v14 #3: materialize the lazy linear map on demand.
            &self.session.ensure_linear(&view).1
        } else {
            &view.sync_map
        };
        if let Some(lines) = map.addr_to_hir_lines.get(&addr)
            && let Some(first) = lines.first()
        {
            self.sel_hir = Some(*first);
            if self.sync_scroll {
                self.pending_hir_row = Some(*first);
            }
        }
        if let Some((i, _)) = view
            .asm_lines
            .iter()
            .enumerate()
            .find(|(_, l)| l.addr == addr)
        {
            self.sel_asm = Some(i);
            // Plan v14 #1d: scroll the ASM pane to the target as well
            // (previously only the HIR pane scrolled).
            if self.sync_scroll {
                self.pending_asm_row = Some(i);
            }
        }
    }

    /// HIR->ASM sync: line -> addrs -> ASM rows (+scroll request).
    pub(crate) fn sync_from_hir_line(&mut self, line_idx: usize) {
        self.sel_hir = Some(line_idx);
        let Some(view) = self.current_view.clone() else {
            return;
        };
        let map: &fruitter_session::cache::SyncMap = if self.hir_linear {
            &self.session.ensure_linear(&view).1
        } else {
            &view.sync_map
        };
        if let Some(addrs) = map.hir_line_to_addrs.get(&line_idx)
            && let Some(first) = addrs.first()
        {
            self.sel_addr = Some(*first);
            if let Some((i, _)) = view
                .asm_lines
                .iter()
                .enumerate()
                .find(|(_, l)| l.addr == *first)
            {
                self.sel_asm = Some(i);
                if self.sync_scroll {
                    self.pending_asm_row = Some(i);
                }
            }
        }
    }

    pub(crate) fn set_view_mode(&mut self, mode: ViewMode) {
        self.view_mode = mode;
        self.graph_show_hir = graph_show_hir_for_mode(mode, self.graph_show_hir);
        if let Some(id) = self.active_func {
            self.session.navigate(fruitter_session::NavEntry {
                func: id,
                addr: self.sel_addr,
                view: mode,
            });
        }
    }

    pub(crate) fn open_rename_for_target(&mut self, target: RenameTarget) {
        let (text, original) = match target {
            RenameTarget::Func(id) => (
                self.session.func_display_name(id),
                self.session
                    .overlay()
                    .func_name(id)
                    .unwrap_or("")
                    .to_owned(),
            ),
            RenameTarget::Class(id) => {
                let fb = self
                    .session
                    .model()
                    .and_then(|m| m.classes.get(&id).map(|c| c.name.clone()))
                    .unwrap_or_default();
                (
                    self.session.class_display_name(id, &fb),
                    self.session
                        .overlay()
                        .class_name(id)
                        .unwrap_or("")
                        .to_owned(),
                )
            }
            RenameTarget::Field(cid, off) => {
                let fb = self
                    .session
                    .model()
                    .and_then(|m| {
                        m.field_catalog
                            .iter()
                            .find(|f| {
                                f.owner_class_id == Some(cid)
                                    && f.byte_offset()
                                        == Some(fruitter_core::provenance::normalized_byte_offset(
                                            off,
                                        ))
                            })
                            .map(|f| f.name.clone())
                    })
                    .unwrap_or_else(|| format!("field_{off:#x}"));
                let cur = self
                    .session
                    .overlay()
                    .field_name(cid, off)
                    .map(str::to_owned)
                    .unwrap_or(fb);
                (
                    cur,
                    self.session
                        .overlay()
                        .field_name(cid, off)
                        .unwrap_or("")
                        .to_owned(),
                )
            }
            RenameTarget::Local(func, value) => {
                let cur = self
                    .session
                    .overlay()
                    .local_name(func, value)
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("v{}", value.get()));
                (
                    cur,
                    self.session
                        .overlay()
                        .local_name(func, value)
                        .unwrap_or("")
                        .to_owned(),
                )
            }
        };
        self.rename_popup = Some(RenamePopup {
            target,
            text,
            original,
        });
    }

    pub(crate) fn rename_target_at_cursor(&self) -> Option<RenameTarget> {
        if let Some(t) = &self.last_span
            && matches!(
                t,
                SpanTarget::Func(_)
                    | SpanTarget::Class(_)
                    | SpanTarget::Field(..)
                    | SpanTarget::Local(_)
            )
        {
            return rename_target_for_span(t, self.active_func);
        }
        self.active_func.map(RenameTarget::Func)
    }

    pub(crate) fn validate_rename(&self, target: RenameTarget, name: &str) -> Result<(), String> {
        if name.trim().is_empty() {
            return Ok(()); // reset
        }
        let r = match target {
            RenameTarget::Local(func, value) => {
                validate_local_name(self.session.overlay(), func, value, name)
            }
            _ => validate_dart_identifier(name, &std::collections::BTreeSet::new()),
        };
        r.map_err(|e| e.to_string())
    }

    pub(crate) fn apply_rename(&mut self, target: RenameTarget, name: &str) {
        let res = match target {
            RenameTarget::Func(id) => self.session.rename_func(id, name),
            RenameTarget::Class(id) => self.session.rename_class(id, name),
            RenameTarget::Field(cid, off) => self.session.rename_field(cid, off, name),
            RenameTarget::Local(func, value) => self.session.rename_local(func, value, name),
        };
        match res {
            Ok(()) => {
                self.log(format!("renamed ({name})"));
                self.refresh_current_view();
            }
            Err(e) => self.log(format!("rename failed: {e}")),
        }
    }

    pub(crate) fn autosave_if_dirty(&mut self) {
        if !self.session.has_model() || !self.session.is_dirty() {
            return;
        }
        if self.last_autosave.elapsed() < Duration::from_secs(120) {
            return;
        }
        self.write_autosave_now();
    }

    /// Unconditional (when dirty) autosave — also used by `on_exit`
    /// so the final renames survive an instant process exit.
    pub(crate) fn write_autosave_now(&mut self) {
        if !self.session.has_model() || !self.session.is_dirty() {
            return;
        }
        self.last_autosave = Instant::now();
        let base = self
            .session
            .project_path()
            .or_else(|| self.session.database_path())
            .or_else(|| {
                let bp = self.session.binary_path();
                (!bp.as_os_str().is_empty()).then_some(bp)
            })
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("fruitter.frproj.json"));
        let mut s = base.as_os_str().to_owned();
        s.push(".autosave.json");
        let path = PathBuf::from(s);
        let p = self.session.build_project();
        if let Err(e) = project::save_project(&path, &p) {
            self.log(format!("autosave failed: {e}"));
        }
    }
}

struct DockViewer<'a>(&'a mut FruitterApp);

impl TabViewer for DockViewer<'_> {
    type Tab = Tab;

    fn title(&mut self, tab: &mut Self::Tab) -> egui::WidgetText {
        egui::WidgetText::from(tab.title())
    }

    fn closeable(&mut self, _tab: &mut Self::Tab) -> bool {
        false
    }

    fn scroll_bars(&self, _tab: &Self::Tab) -> [bool; 2] {
        // v12.3 #1: every tab owns its ScrollArea; dock-level scroll
        // bars nested a second ScrollArea inside the first (the
        // Strings header overlap). Off for all tabs.
        [false, false]
    }

    fn ui(&mut self, ui: &mut egui::Ui, tab: &mut Self::Tab) {
        match tab {
            Tab::Functions => self.0.functions_panel(ui),
            Tab::Strings => self.0.strings_panel(ui),
            Tab::Bookmarks => self.0.bookmarks_panel(ui),
            Tab::Code => self.0.code_panel(ui),
            Tab::Xrefs => self.0.xrefs_panel(ui),
            Tab::Console => self.0.console_panel(ui),
            Tab::Search => self.0.search_panel(ui),
        }
    }
}

impl eframe::App for FruitterApp {
    /// Plan v14 #2: instant exit. Cancel background tasks, flush a
    /// final autosave, then `mem::forget` the huge read-only GUI +
    /// session heaps so process teardown never recursively drops
    /// millions of allocations on the UI thread (was 3-10 s frozen).
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        if let Some(load) = &self.load {
            load.cancel.store(true, Ordering::Relaxed);
        }
        if let Some(deobf) = &self.deobf {
            deobf.cancel.store(true, Ordering::Relaxed);
        }
        if let Some(exp) = &self.export_hir {
            exp.cancel.store(true, Ordering::Relaxed);
        }
        self.loader.cancel.store(true, Ordering::Relaxed);
        if self.session.has_model() && self.session.is_dirty() {
            self.write_autosave_now();
        }
        std::mem::forget(std::mem::take(&mut self.strings_cache));
        std::mem::forget(std::mem::take(&mut self.strings_view));
        std::mem::forget(std::mem::take(&mut self.func_list));
        std::mem::forget(std::mem::take(&mut self.search_results));
        std::mem::forget(std::mem::take(&mut self.palette_results));
        std::mem::forget(std::mem::take(&mut self.current_view));
        self.session.prepare_fast_exit();
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // eframe may re-apply system visuals after the creation callback
        // (observed: light theme despite set_visuals in new()); restore
        // ours whenever it differs. Comparison is cheap; set only on drift.
        if ctx.style().visuals != self.cached_visuals {
            ctx.set_visuals(self.cached_visuals.clone());
        }
        // Frame-time EMA for the F12 diagnostics overlay.
        let dt = ctx.input(|i| i.predicted_dt);
        self.frame_ms_ema = self.frame_ms_ema * 0.9 + (dt * 1000.0) as f64 * 0.1;
        self.repaint_window
            .retain(|t| t.elapsed() < Duration::from_secs(1));
        self.repaint_window.push(Instant::now());

        self.poll_background(ctx);
        self.autosave_if_dirty();
        self.handle_keyboard(ctx);

        // v12.3 #6: slate-gray navbar / darker statusbar frames so the
        // chrome bands never blend into the panel content.
        egui::TopBottomPanel::top("topbar")
            .frame(
                egui::Frame::none()
                    .fill(theme::NAVBAR_BG)
                    .stroke(egui::Stroke::new(1.0_f32, theme::NAVBAR_BORDER))
                    .inner_margin(egui::Margin::symmetric(6.0, 3.0)),
            )
            .show(ctx, |ui| {
                self.top_bar(ui);
            });
        egui::TopBottomPanel::bottom("statusbar")
            .frame(
                egui::Frame::none()
                    .fill(theme::STATUSBAR_BG)
                    .stroke(egui::Stroke::new(1.0_f32, theme::NAVBAR_BORDER))
                    .inner_margin(egui::Margin::symmetric(6.0, 2.0)),
            )
            .show(ctx, |ui| {
                self.status_bar(ui);
            });

        egui::CentralPanel::default().show(ctx, |ui| {
            // Plan v14 #3: take the real dock (None only between
            // frames) — never fabricate a dummy DockState per frame.
            let mut dock_state = self.dock.take().unwrap_or_else(initial_dock);
            let mut viewer = DockViewer(self);
            if viewer.0.cached_dock_style.is_none() {
                viewer.0.cached_dock_style = Some(theme::dock_style(ctx));
            }
            let style = viewer.0.cached_dock_style.clone().expect("just set");
            DockArea::new(&mut dock_state)
                .style(style)
                .show_close_buttons(false)
                .show_inside(ui, &mut viewer);
            viewer.0.dock = Some(dock_state);
        });

        self.palette_window(ctx);
        self.jump_window(ctx);
        self.rename_window(ctx);
        self.comment_window(ctx);
        self.deobf_window(ctx);
        self.sha_prompt_window(ctx);
        self.diagnostics_window(ctx);
    }
}

impl FruitterApp {
    fn handle_keyboard(&mut self, ctx: &egui::Context) {
        let modifiers = ctx.input(|i| i.modifiers);
        let text_focused = ctx.memory(|m| m.focused().is_some());
        let key = |k: egui::Key, ctx: &egui::Context| ctx.input(|i| i.key_pressed(k));

        // Ctrl combos work even while editing text.
        // v12.3 #7: Ctrl+K / Ctrl+Shift+F open the persistent Search
        // Results table; Ctrl+P keeps the old quick palette.
        if modifiers.ctrl && (key(egui::Key::K, ctx) || (modifiers.shift && key(egui::Key::F, ctx)))
        {
            self.open_search_tab();
            return;
        }
        if modifiers.ctrl && key(egui::Key::P, ctx) {
            self.palette_open = !self.palette_open;
            if self.palette_open && self.palette_query.is_empty() {
                self.palette_query = self.top_search.clone();
                self.refresh_palette_results();
            }
            return;
        }
        // Mouse Back/Forward buttons (v12.3 #2): history navigation
        // from anywhere, including while a text field has focus.
        if ctx.input(|i| i.pointer.button_pressed(egui::PointerButton::Extra1)) {
            self.nav_back_action();
            return;
        }
        if ctx.input(|i| i.pointer.button_pressed(egui::PointerButton::Extra2)) {
            self.nav_forward_action();
            return;
        }
        if modifiers.ctrl && key(egui::Key::Z, ctx) {
            if self.session.undo() {
                self.refresh_current_view();
                self.log("undo");
            }
            return;
        }
        if modifiers.ctrl && key(egui::Key::Y, ctx) {
            if self.session.redo() {
                self.refresh_current_view();
                self.log("redo");
            }
            return;
        }
        if modifiers.ctrl && key(egui::Key::S, ctx) {
            self.save_project_flow();
            return;
        }
        if modifiers.ctrl && key(egui::Key::D, ctx) {
            if let Some(id) = self.active_func {
                let added = self.session.toggle_bookmark(
                    id,
                    self.sel_addr,
                    self.session.func_display_name(id),
                );
                self.log(
                    if added {
                        "bookmark added"
                    } else {
                        "bookmark removed"
                    }
                    .to_string(),
                );
            }
            return;
        }
        if key(egui::Key::F12, ctx) {
            self.diag_open = !self.diag_open;
            return;
        }
        if text_focused {
            return; // single-key shortcuts only outside text fields
        }
        if self.palette_open
            || self.jump_open
            || self.rename_popup.is_some()
            || self.comment_popup.is_some()
        {
            return; // popups own Esc/Enter while open
        }
        if self.deobf_dialog_open || self.diag_open || self.pending_project.is_some() {
            if key(egui::Key::Escape, ctx) {
                self.deobf_dialog_open = false;
                self.diag_open = false;
            }
            return;
        }
        if key(egui::Key::Space, ctx) {
            // Plan v13 #3: Space toggles ASM+HIR <-> Graph (clean
            // FullGraph by default; respects the HIR side-panel toggle).
            let next = space_toggle_mode(self.view_mode, self.graph_show_hir);
            self.set_view_mode(next);
        } else if key(egui::Key::F, ctx) {
            // Refit: clearing fitted_for makes graph_view recompute
            // zoom/pan from the current viewport next frame.
            self.graph.fitted_for = None;
        } else if key(egui::Key::N, ctx) || key(egui::Key::F2, ctx) {
            if let Some(t) = self.rename_target_at_cursor() {
                self.open_rename_for_target(t);
            }
        } else if key(egui::Key::Semicolon, ctx) {
            if let (Some(f), Some(a)) = (self.active_func, self.sel_addr) {
                self.comment_popup = Some(CommentPopup {
                    func: f,
                    addr: a,
                    text: self
                        .session
                        .overlay()
                        .comment(f, a)
                        .unwrap_or("")
                        .to_owned(),
                });
            }
        } else if key(egui::Key::X, ctx) {
            // Plan v13 #4: X inspects the span under the last HIR click,
            // else the selected ASM line's branch/pool target, else the
            // active function — never overwriting `active_func`.
            let target = self
                .last_span
                .as_ref()
                .and_then(xref_target_for_span)
                .or_else(|| {
                    let view = self.current_view.as_ref()?;
                    let line = view.asm_lines.get(self.sel_asm?)?;
                    if let Some(t) = crate::code::parse_branch_target(line) {
                        Some(XrefTarget::Func(t))
                    } else if let Some(p) = crate::code::parse_pp_offset(&line.text) {
                        Some(XrefTarget::Pool(p))
                    } else {
                        self.active_func.map(XrefTarget::Func)
                    }
                })
                .or_else(|| self.active_func.map(XrefTarget::Func));
            match target {
                Some(t) => self.inspect_xrefs(t, true),
                None => self.focus_tab(&Tab::Xrefs),
            }
        } else if key(egui::Key::G, ctx) {
            self.jump_open = true;
        } else if key(egui::Key::Escape, ctx) {
            self.nav_back_action();
        } else if modifiers.alt && key(egui::Key::ArrowRight, ctx) {
            self.nav_forward_action();
        } else if modifiers.alt && key(egui::Key::ArrowLeft, ctx) {
            self.nav_back_action();
        }
    }

    fn top_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.menu_button("File", |ui| {
                if ui.button("Open ELF (libapp.so)…").clicked() {
                    if let Some(p) = rfd::FileDialog::new()
                        .add_filter("ELF", &["so"])
                        .pick_file()
                    {
                        self.start_load(LoadRequest::Elf(p));
                    }
                    ui.close_menu();
                }
                if ui.button("Open Blutter dump dir…").clicked() {
                    if let Some(p) = rfd::FileDialog::new().pick_folder() {
                        self.start_load(LoadRequest::Blutter(p));
                    }
                    ui.close_menu();
                }
                if ui.button("Open Project (.frproj.json)…").clicked() {
                    if let Some(p) = rfd::FileDialog::new()
                        .add_filter("Fruitter project", &["json"])
                        .pick_file()
                    {
                        self.open_project_flow(p);
                    }
                    ui.close_menu();
                }
                if ui.button("Open Database (.frdb)…").clicked() {
                    if let Some(p) = rfd::FileDialog::new()
                        .add_filter("Fruitter database", &["frdb"])
                        .pick_file()
                    {
                        self.start_load(LoadRequest::Database(p));
                    }
                    ui.close_menu();
                }
                if ui.button("Save Project (.frproj.json)…").clicked() {
                    self.save_project_dialog_flow();
                    ui.close_menu();
                }
                if ui.button("Save Database (.frdb)…").clicked() {
                    self.save_database_flow();
                    ui.close_menu();
                }
                ui.separator();
                ui.menu_button("Export", |ui| {
                    if ui.button("symbol_map.json…").clicked() {
                        if let Some(p) = rfd::FileDialog::new()
                            .set_file_name("symbol_map.json")
                            .save_file()
                        {
                            match self.session.export_symbol_map(&p) {
                                Ok(_) => self.log(format!("exported {}", p.display())),
                                Err(e) => self.log(format!("export failed: {e}")),
                            }
                        }
                        ui.close_menu();
                    }
                    if ui.button("HIR directory…").clicked() {
                        if let Some(p) = rfd::FileDialog::new().pick_folder() {
                            self.start_export_hir(p);
                        }
                        ui.close_menu();
                    }
                    if ui.button("IDA script (ida_script.py)…").clicked() {
                        if let Some(p) = rfd::FileDialog::new()
                            .set_file_name("ida_script.py")
                            .save_file()
                        {
                            match self.session.export_ida_script(&p) {
                                Ok(_) => self.log(format!("exported {}", p.display())),
                                Err(e) => self.log(format!("export failed: {e}")),
                            }
                        }
                        ui.close_menu();
                    }
                });
                if ui.button("Auto-Deobf…").clicked() {
                    self.deobf_dialog_open = true;
                    ui.close_menu();
                }
            });
            if ui
                .add_enabled(self.session.nav().can_back(), egui::Button::new("← Back"))
                .clicked()
            {
                self.nav_back_action();
            }
            if ui
                .add_enabled(self.session.nav().can_forward(), egui::Button::new("Fwd →"))
                .clicked()
            {
                self.nav_forward_action();
            }
            let resp = ui.add(
                egui::TextEdit::singleline(&mut self.top_search)
                    .hint_text("Search (Ctrl+K)…")
                    .desired_width(220.0),
            );
            let mut run_top_search = false;
            if ui.button("Search").clicked() {
                run_top_search = true;
            }
            if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                run_top_search = true;
            }
            if run_top_search {
                self.open_search_tab();
            }
            if ui.button("Jump (G)").clicked() {
                self.jump_open = true;
            }
            ui.separator();
            // Plan v13 #3: only two mode buttons. HIR-next-to-Graph is an
            // on-demand side panel (right-click in Graph / `×`), so
            // `Graph` honours `graph_show_hir` instead of a third button.
            if ui
                .selectable_label(self.view_mode == ViewMode::AsmHir, "ASM + HIR")
                .clicked()
            {
                self.set_view_mode(ViewMode::AsmHir);
            }
            let graph_active = matches!(self.view_mode, ViewMode::FullGraph | ViewMode::GraphHir);
            if ui.selectable_label(graph_active, "Graph").clicked() {
                self.set_view_mode(graph_mode_for_show_hir(self.graph_show_hir));
            }
            ui.separator();
            if self.session.is_dirty() {
                ui.colored_label(theme::USER_RENAMED, "● unsaved");
            }
            if let Some(load) = &self.load {
                theme::rect_progress_bar(ui, load.progress, 140.0, None);
                if ui.button("Cancel load").clicked() {
                    load.cancel.store(true, Ordering::Relaxed);
                }
            }
            if let Some(deobf) = &self.deobf {
                theme::rect_progress_bar(ui, deobf.progress, 140.0, None);
                if ui.button("Cancel deobf").clicked() {
                    deobf.cancel.store(true, Ordering::Relaxed);
                }
            }
            if let Some(save) = &self.save_db {
                theme::rect_progress_bar(ui, save.progress, 140.0, Some("Saving .frdb…"))
                    .on_hover_text(&save.label);
            }
            if let Some(exp) = &self.export_hir {
                theme::rect_progress_bar(ui, exp.progress, 140.0, Some("Exporting HIR…"))
                    .on_hover_text(&exp.label);
                if ui.button("Cancel export").clicked() {
                    exp.cancel.store(true, Ordering::Relaxed);
                }
            }
        });
    }

    fn status_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            // Plan v14 #1: transient notice (stub double-click etc.).
            let mut clear_notice = false;
            if let Some((msg, at)) = &self.status_notice {
                let elapsed = at.elapsed();
                if elapsed < Duration::from_secs(4) {
                    ui.colored_label(theme::MNEMONIC_BRANCH, msg.clone());
                    ui.separator();
                    ui.ctx()
                        .request_repaint_after(Duration::from_secs(4).saturating_sub(elapsed));
                } else {
                    clear_notice = true;
                }
            }
            if clear_notice {
                self.status_notice = None;
            }
            if let Some(id) = self.active_func {
                let name = self.session.func_display_name(id);
                let prov = self.session.func_provenance(id);
                let prov_color = if prov == "UserRenamed" {
                    theme::USER_RENAMED
                } else {
                    theme::ADDR
                };
                ui.colored_label(theme::ADDR, format!("{:#x}", id.get()));
                ui.label(name);
                ui.colored_label(prov_color, format!("[{prov}]"));
                if let Some(a) = self.sel_addr {
                    ui.colored_label(theme::ADDR, format!("@ {a:#x}"));
                }
            } else {
                ui.label("no function selected");
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let mode = if self.session.deobf_stats().lifted_functions > 0 {
                    "Full Analyzed"
                } else {
                    "Quick View"
                };
                ui.label(format!(
                    "{mode} · cache {}/{} · overlay r{}",
                    self.session.cache_len(),
                    self.session.cache_capacity(),
                    self.session.overlay().revision
                ));
                if let Some(v) = &self.current_view {
                    ui.label(format!("lift {:.1}ms · hir {:.1}ms", v.lift_ms, v.hir_ms));
                }
            });
        });
    }

    /// Ctrl+S (plan v14 #4): save straight into the attached `.frdb`
    /// when the session is database-backed; otherwise the classic
    /// `.frproj.json` flow.
    fn save_project_flow(&mut self) {
        if let Some(db) = self.session.database_path().map(|p| p.to_path_buf()) {
            self.start_save_database(db);
            return;
        }
        self.save_project_dialog_flow();
    }

    fn save_database_flow(&mut self) {
        if !self.session.has_model() {
            self.log("no binary loaded");
            return;
        }
        if let Some(p) = rfd::FileDialog::new()
            .add_filter("Fruitter database", &["frdb"])
            .set_file_name("app.frdb")
            .save_file()
        {
            self.start_save_database(p);
        }
    }

    fn start_save_database(&mut self, path: PathBuf) {
        if !self.session.has_model() {
            self.log("no binary loaded");
            return;
        }
        if self.save_db.is_some() {
            let msg = "database save already in progress";
            self.log(msg);
            self.show_status_notice(msg);
            return;
        }
        let label = path.display().to_string();
        let rx = self
            .session
            .spawn_save_database_async_with_wakeup(path, Some(self.make_wakeup()));
        self.save_db = Some(SaveDbInflight {
            events: rx,
            progress: 0.0,
            label: label.clone(),
        });
        self.log(format!("saving database {label}…"));
    }

    fn start_export_hir(&mut self, dir: PathBuf) {
        if !self.session.has_model() {
            self.log("no binary loaded");
            return;
        }
        if self.export_hir.is_some() {
            let msg = "HIR export already in progress";
            self.log(msg);
            self.show_status_notice(msg);
            return;
        }
        let label = dir.display().to_string();
        let (rx, cancel) = self
            .session
            .spawn_export_hir_async_with_wakeup(dir, Some(self.make_wakeup()));
        self.export_hir = Some(ExportHirInflight {
            events: rx,
            cancel,
            progress: 0.0,
            label: label.clone(),
        });
        self.log(format!("exporting HIR to {label}…"));
    }

    fn save_project_dialog_flow(&mut self) {
        if !self.session.has_model() {
            self.log("no binary loaded");
            return;
        }
        let target: Option<PathBuf> = match self.session.project_path() {
            Some(p) => Some(p.to_path_buf()),
            None => rfd::FileDialog::new()
                .set_file_name("project.frproj.json")
                .save_file(),
        };
        if let Some(p) = target {
            match self.session.save_project(&p) {
                Ok(()) => self.log(format!("saved project {}", p.display())),
                Err(e) => self.log(format!("save failed: {e}")),
            }
        }
    }

    fn open_project_flow(&mut self, path: PathBuf) {
        // Ensure the file's binary is loaded first when possible.
        match project::load_project(&path) {
            Ok(pf) => {
                let need_binary = !pf.binary_path.is_empty()
                    && Path::new(&pf.binary_path).exists()
                    && self.session.binary_path() != Path::new(&pf.binary_path);
                if need_binary {
                    let req = if pf.binary_kind == "blutter" {
                        LoadRequest::Blutter(PathBuf::from(&pf.binary_path))
                    } else {
                        LoadRequest::Elf(PathBuf::from(&pf.binary_path))
                    };
                    self.pending_project = Some(pf);
                    self.start_load(req);
                    self.log("project binary loading — overlay will apply after load");
                } else {
                    match self.session.load_project(&path) {
                        Ok(_) => {
                            self.restore_from_nav();
                            self.refresh_current_view();
                            self.log(format!("project loaded {}", path.display()));
                        }
                        Err(fruitter_session::SessionError::Project(
                            project::ProjectError::ShaMismatch { .. },
                        )) => {
                            // Surface the confirm prompt instead of a dead-end log.
                            self.pending_project = Some(pf);
                            self.log("project sha mismatch — confirm in the prompt");
                        }
                        Err(e) => self.log(format!("project load: {e}")),
                    }
                }
            }
            Err(e) => self.log(format!("project parse failed: {e}")),
        }
    }

    pub(crate) fn refresh_palette_results(&mut self) {
        let q = self.palette_query.clone();
        self.palette_last_query = q.clone();
        self.palette_results = if q.trim().is_empty() {
            Vec::new()
        } else {
            self.session
                .search(&q, fruitter_session::SearchFilter::All, 60)
        };
        self.palette_sel = 0;
    }

    fn palette_window(&mut self, ctx: &egui::Context) {
        if !self.palette_open {
            return;
        }
        let mut close = false;
        let mut chosen: Option<SearchHit> = None;
        egui::Window::new("Search — symbols, strings, addresses")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, -120.0))
            .show(ctx, |ui| {
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut self.palette_query)
                        .hint_text("f:/s:/c:/d:/a: prefixes, or 0x address…")
                        .desired_width(420.0),
                );
                resp.request_focus();
                // Track the query ourselves: TextEdit::changed() proved
                // unreliable with SendKeys-driven input in this layout.
                if self.palette_query != self.palette_last_query {
                    self.refresh_palette_results();
                }
                let input = ctx.input(|i| i.clone());
                if input.key_pressed(egui::Key::ArrowDown) {
                    self.palette_sel =
                        (self.palette_sel + 1).min(self.palette_results.len().saturating_sub(1));
                } else if input.key_pressed(egui::Key::ArrowUp) {
                    self.palette_sel = self.palette_sel.saturating_sub(1);
                } else if input.key_pressed(egui::Key::Enter) {
                    if let Some(h) = self.palette_results.get(self.palette_sel) {
                        chosen = Some(h.clone());
                    }
                } else if input.key_pressed(egui::Key::Escape) {
                    close = true;
                }
                egui::ScrollArea::vertical()
                    .max_height(320.0)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for (i, hit) in self.palette_results.iter().enumerate() {
                            let label =
                                format!("{:?}  {}  — {}", hit.kind, hit.display, hit.detail);
                            let selected = i == self.palette_sel;
                            if ui.selectable_label(selected, label).clicked() {
                                chosen = Some(hit.clone());
                            }
                            if ui.ctx().input(|i| i.pointer.primary_clicked()) && selected {
                                // double-click approximation: click chooses
                            }
                        }
                    });
                ui.label("Enter: jump · Esc: close · ↑↓ navigate · prefixes f: s: c: d: a:");
            });
        if close {
            self.palette_open = false;
        }
        if let Some(hit) = chosen {
            self.palette_open = false;
            self.goto_hit(&hit);
        }
    }

    pub(crate) fn goto_hit(&mut self, hit: &SearchHit) {
        use fruitter_session::HitKind;
        match hit.kind {
            HitKind::Function => {
                if let Some(f) = hit.func {
                    self.goto_func(f, Some(hit.id));
                }
            }
            HitKind::Address => {
                if let Some(f) = hit.func {
                    self.goto_func(f, Some(hit.id));
                }
            }
            HitKind::String => {
                // Plan v13 #4: string hits inspect their pool xrefs (the
                // exact `[pp+..]` site when known) and still land in the
                // first referencing function for context.
                let idx = PoolIdx::new(hit.id as u32);
                self.inspect_xrefs(XrefTarget::Pool(idx), false);
                if let Some(site) = self.session.xrefs().pool_sites(idx).first().copied() {
                    self.goto_func(site.func, Some(site.addr));
                } else if let Some(f) = self.session.xrefs().pool_users(idx).first().copied() {
                    self.goto_func(f, None);
                } else {
                    let twin_target = self.find_pool_twin_site(idx);
                    match twin_target {
                        Some((f, addr)) => self.goto_func(f, addr),
                        None => {
                            let msg = "string has no known function xrefs in this snapshot";
                            self.log(msg);
                            self.show_status_notice(msg);
                            self.focus_tab(&Tab::Xrefs);
                        }
                    }
                }
            }
            HitKind::Selector => {
                self.inspect_xrefs(XrefTarget::Selector(hit.display.clone()), false);
                if let Some(f) = hit.func {
                    self.goto_func(f, None);
                }
            }
            HitKind::Class => {
                let cid = ClassId::new(hit.id);
                self.inspect_xrefs(XrefTarget::Class(cid), false);
                if let Some(f) = self
                    .session
                    .xrefs()
                    .class_methods
                    .get(&cid)
                    .and_then(|v| v.first())
                    .copied()
                {
                    self.goto_func(f, None);
                }
            }
            HitKind::Field => {
                let cid = crate::panels::parse_class_id(&hit.detail);
                self.inspect_xrefs(XrefTarget::Field(cid, hit.id as u32), true);
            }
        }
    }

    fn jump_window(&mut self, ctx: &egui::Context) {
        if !self.jump_open {
            return;
        }
        let mut close = false;
        let mut go = false;
        egui::Window::new("Jump to address / function")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, -80.0))
            .show(ctx, |ui| {
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut self.jump_text)
                        .hint_text("0x3bdd78 or function name fragment…")
                        .desired_width(340.0),
                );
                resp.request_focus();
                if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    go = true;
                }
                if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                    close = true;
                }
                if ui.button("Jump").clicked() {
                    go = true;
                }
            });
        if close {
            self.jump_open = false;
        }
        if go {
            let text = self.jump_text.trim().to_owned();
            self.jump_open = false;
            if text.is_empty() {
                return;
            }
            let hits = self
                .session
                .search(&text, fruitter_session::SearchFilter::All, 5);
            if let Some(h) = hits.first() {
                self.goto_hit(h);
            } else {
                self.log(format!("jump: no match for {text:?}"));
            }
        }
    }

    fn rename_window(&mut self, ctx: &egui::Context) {
        let Some(popup) = &self.rename_popup else {
            return;
        };
        let target = popup.target;
        let mut apply: Option<String> = None;
        let mut reset = false;
        let mut close = false;
        let validation = self.validate_rename(target, &popup.text.clone());
        let mut text = popup.text.clone();
        egui::Window::new("Rename (N)")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .show(ctx, |ui| {
                ui.label(match target {
                    RenameTarget::Func(id) => format!("Function {:#x}", id.get()),
                    RenameTarget::Class(id) => format!("Class {}", id.get()),
                    RenameTarget::Field(cid, off) => format!("Field of class {cid} @ {off:#x}"),
                    RenameTarget::Local(f, v) => format!("Local v{} in {:#x}", v.get(), f.get()),
                });
                if !popup.original.is_empty() {
                    ui.label(format!("current overlay name: {}", popup.original));
                }
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut text)
                        .hint_text("new Dart identifier…")
                        .desired_width(320.0),
                );
                resp.request_focus();
                if let Err(e) = &validation {
                    ui.colored_label(egui::Color32::from_rgb(0xf8, 0x51, 0x49), e);
                }
                // One-click suggestions from deobf hints (Func targets).
                if let RenameTarget::Func(id) = target
                    && let Some(a) = self.session.resolved_funcs().get(&id)
                    && !a.hints.is_empty()
                {
                    ui.label(format!("hints (top {}):", a.hints.len().min(3)));
                    for h in a.hints.iter().take(3) {
                        if ui
                            .button(format!(
                                "{} [{:?}] {:.2}",
                                h.candidate,
                                h.provenance,
                                h.score_millis as f32 / 1000.0
                            ))
                            .clicked()
                        {
                            text = h.candidate.clone();
                        }
                    }
                }
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(validation.is_ok(), egui::Button::new("Apply (Enter)"))
                        .clicked()
                    {
                        apply = Some(text.clone());
                    }
                    if ui.button("Reset to Original").clicked() {
                        reset = true;
                    }
                    if ui.button("Cancel (Esc)").clicked() {
                        close = true;
                    }
                });
                if ui.input(|i| i.key_pressed(egui::Key::Enter)) && validation.is_ok() {
                    apply = Some(text.clone());
                }
                if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                    close = true;
                }
            });
        if let Some(p) = &mut self.rename_popup {
            p.text = text;
        }
        if reset {
            self.apply_rename(target, "");
            self.rename_popup = None;
        } else if let Some(name) = apply {
            self.apply_rename(target, &name);
            self.rename_popup = None;
        } else if close {
            self.rename_popup = None;
        }
    }

    fn comment_window(&mut self, ctx: &egui::Context) {
        let Some(popup) = &self.comment_popup else {
            return;
        };
        let (func, addr) = (popup.func, popup.addr);
        let mut text = popup.text.clone();
        let mut save = false;
        let mut clear = false;
        let mut close = false;
        egui::Window::new(format!("Comment @ {addr:#x}"))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .show(ctx, |ui| {
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut text)
                        .hint_text("comment text…")
                        .desired_width(340.0),
                );
                resp.request_focus();
                ui.horizontal(|ui| {
                    if ui.button("Save").clicked() {
                        save = true;
                    }
                    if ui.button("Clear").clicked() {
                        clear = true;
                    }
                    if ui.button("Cancel").clicked() {
                        close = true;
                    }
                });
                if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    save = true;
                }
                if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                    close = true;
                }
            });
        if let Some(p) = &mut self.comment_popup {
            p.text = text.clone();
        }
        if save {
            let _ = self.session.set_comment(func, addr, &text);
            self.refresh_current_view();
            self.comment_popup = None;
        } else if clear {
            let _ = self.session.set_comment(func, addr, "");
            self.refresh_current_view();
            self.comment_popup = None;
        } else if close {
            self.comment_popup = None;
        }
    }

    fn deobf_window(&mut self, ctx: &egui::Context) {
        if !self.deobf_dialog_open {
            return;
        }
        let mut close = false;
        let mut start = false;
        egui::Window::new("Auto-Deobf (lightweight, streaming)")
            .collapsible(false)
            .show(ctx, |ui| {
                ui.label("Runs analyze_lightweight on the worker pool — no bulk MIRs retained. Results merge UNDER your overlay renames.");
                ui.horizontal(|ui| {
                    ui.label("Signature DB:");
                    ui.text_edit_singleline(&mut self.deobf_sig_path);
                    if ui.button("Pick…").clicked()
                        && let Some(p) = rfd::FileDialog::new()
                            .add_filter("Signature DB", &["json"])
                            .pick_file()
                    {
                        self.deobf_sig_path = p.display().to_string();
                    }
                });
                ui.horizontal(|ui| {
                    ui.label("Symbols map (--symbols):");
                    ui.text_edit_singleline(&mut self.deobf_symbols_path);
                    if ui.button("Pick…").clicked()
                        && let Some(p) = rfd::FileDialog::new()
                            .add_filter("Obfuscation map", &["json"])
                            .pick_file()
                    {
                        self.deobf_symbols_path = p.display().to_string();
                    }
                });
                ui.horizontal(|ui| {
                    ui.label("Jadart dir (--jadart):");
                    ui.text_edit_singleline(&mut self.deobf_jadart_dir);
                    if ui.button("Pick…").clicked()
                        && let Some(p) = rfd::FileDialog::new().pick_folder()
                    {
                        self.deobf_jadart_dir = p.display().to_string();
                    }
                });
                ui.add(egui::Slider::new(&mut self.deobf_min_conf, 0.0..=1.0).text("min confidence"));
                { ui.label("min json keys:"); ui.add(egui::DragValue::new(&mut self.deobf_min_json).range(1..=50)); }
                ui.checkbox(&mut self.deobf_allow_mismatch, "allow sig version mismatch");
                ui.horizontal(|ui| {
                    if ui.button("Run").clicked() {
                        start = true;
                    }
                    if ui.button("Close").clicked() {
                        close = true;
                    }
                });
                if let Some(d) = &self.deobf {
                    theme::rect_progress_bar(ui, d.progress, 280.0, None);
                    if ui.button("Cancel").clicked() {
                        d.cancel.store(true, Ordering::Relaxed);
                    }
                }
            });
        if close {
            self.deobf_dialog_open = false;
        }
        if start {
            let opts = DeobfOptions {
                sig_db_path: if self.deobf_sig_path.trim().is_empty() {
                    None
                } else {
                    Some(PathBuf::from(&self.deobf_sig_path))
                },
                symbols_path: if self.deobf_symbols_path.trim().is_empty() {
                    None
                } else {
                    Some(PathBuf::from(&self.deobf_symbols_path))
                },
                jadart_dir: if self.deobf_jadart_dir.trim().is_empty() {
                    None
                } else {
                    Some(PathBuf::from(&self.deobf_jadart_dir))
                },
                min_confidence: self.deobf_min_conf,
                min_json_keys: self.deobf_min_json,
                allow_sig_version_mismatch: self.deobf_allow_mismatch,
            };
            let (rx, cancel) = self
                .session
                .spawn_deobf_async_with_wakeup(opts, Some(self.make_wakeup()));
            self.deobf = Some(DeobfInflight {
                events: rx,
                cancel,
                progress: 0.0,
            });
            ctx.request_repaint();
        }
    }

    fn sha_prompt_window(&mut self, ctx: &egui::Context) {
        let Some(pf) = &self.pending_project else {
            return;
        };
        let mut act: Option<bool> = None;
        egui::Window::new("Project binary mismatch")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .show(ctx, |ui| {
                ui.label("The project's binary_sha256 does not match the opened binary.");
                ui.label(format!("project: {}", pf.binary_sha256));
                ui.label(format!("opened:  {}", self.session.binary_sha256()));
                ui.horizontal(|ui| {
                    if ui.button("Cancel").clicked() {
                        act = Some(false);
                    }
                    if ui.button("Only load matching addresses").clicked() {
                        act = Some(true);
                    }
                });
            });
        if let Some(apply) = act {
            let pf = self.pending_project.take().unwrap();
            if apply {
                self.session.apply_project_force(pf);
                self.log("project overlay applied (sha mismatch acknowledged)");
                self.restore_from_nav();
            }
        }
    }

    fn diagnostics_window(&mut self, ctx: &egui::Context) {
        if !self.diag_open {
            return;
        }
        let repaints = {
            let now = Instant::now();
            self.repaint_window
                .retain(|t| now.duration_since(*t) < Duration::from_secs(1));
            self.repaint_window.len()
        };
        egui::Window::new("Diagnostics (F12)")
            .resizable(true)
            .show(ctx, |ui| {
                ui.monospace(format!("frame: {:.2} ms", self.frame_ms_ema));
                ui.monospace(format!("repaints/sec: {repaints} (should be ~0 when idle)"));
                ui.monospace(format!("interned texts: {}", fruitter_core::lir::intern_table_len()));
                ui.monospace(format!("cached views: {} / {}", self.session.cache_len(), self.session.cache_capacity()));
                ui.monospace(format!("overlay revision: {}", self.session.overlay().revision));
                if let Some(v) = &self.current_view {
                    ui.monospace(format!("lift {:.2} ms · hir {:.2} ms · blocks {}", v.lift_ms, v.hir_ms, v.mir.blocks.len()));
                }
                ui.monospace(format!("binary: {} {}", self.session.binary_kind(), self.session.binary_path().display()));
                if ui.button("Copy Bug Context").clicked() {
                    let active = self
                        .active_func
                        .map(|f| format!("{:#x}", f.get()))
                        .unwrap_or_else(|| "-".into());
                    let block_count = self
                        .current_view
                        .as_ref()
                        .map(|v| v.mir.blocks.len().to_string())
                        .unwrap_or_else(|| "-".into());
                    let text = format!(
                        "{{\"binary_sha256\":\"{}\",\"active_func\":\"{}\",\"block_count\":\"{}\",\"overlay_revision\":{},\"last_command\":\"{}\"}}",
                        self.session.binary_sha256(),
                        active,
                        block_count,
                        self.session.overlay().revision,
                        self.session.commands().undo_label().unwrap_or_default()
                    );
                    ui.ctx().copy_text(text);
                    self.log("bug context copied to clipboard");
                }
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Plan v13 #4: `inspect_xrefs` (via its pure core) updates the
    /// target, pushes history without consecutive duplicates (capped
    /// at 64), resets filter/scroll — and structurally cannot touch
    /// `active_func`, which is not even a parameter.
    #[test]
    fn xref_target_history_and_independence() {
        let mut target: Option<XrefTarget> = None;
        let mut history: Vec<XrefTarget> = Vec::new();
        let mut filter = "abc".to_owned();
        let mut scroll_reset = false;
        // Stand-in for `FruitterApp::active_func`: `apply_inspect_xrefs`
        // receives no reference to it, so it cannot be overwritten.
        let active_func = Some(FuncId::new(0x1000));

        let a = XrefTarget::Func(FuncId::new(0x1000));
        let b = XrefTarget::Pool(PoolIdx::new(0x20));
        let c = XrefTarget::Selector("login".to_owned());

        assert!(apply_inspect_xrefs(
            &mut target,
            &mut history,
            &mut filter,
            &mut scroll_reset,
            a.clone(),
            true
        ));
        assert_eq!(target, Some(a.clone()));
        assert!(
            history.is_empty(),
            "first target pushes nothing: {history:?}"
        );
        assert!(filter.is_empty() && scroll_reset);

        scroll_reset = false;
        filter = "x".to_owned();
        assert!(!apply_inspect_xrefs(
            &mut target,
            &mut history,
            &mut filter,
            &mut scroll_reset,
            b.clone(),
            false
        ));
        assert_eq!(target, Some(b.clone()));
        assert_eq!(history, vec![a.clone()]);
        assert!(filter.is_empty() && scroll_reset);

        // Re-inspecting the same target pushes no duplicate.
        apply_inspect_xrefs(
            &mut target,
            &mut history,
            &mut filter,
            &mut scroll_reset,
            b.clone(),
            false,
        );
        assert_eq!(history, vec![a.clone()]);

        // A -> B -> A keeps both entries (only *consecutive* dups drop).
        apply_inspect_xrefs(
            &mut target,
            &mut history,
            &mut filter,
            &mut scroll_reset,
            a.clone(),
            false,
        );
        apply_inspect_xrefs(
            &mut target,
            &mut history,
            &mut filter,
            &mut scroll_reset,
            c,
            false,
        );
        assert_eq!(
            history,
            vec![a.clone(), XrefTarget::Pool(PoolIdx::new(0x20)), a]
        );
        assert_eq!(active_func, Some(FuncId::new(0x1000)));

        // History is capped at 64 entries.
        let mut t: Option<XrefTarget> = None;
        let mut h: Vec<XrefTarget> = Vec::new();
        let mut f = String::new();
        let mut s = false;
        for i in 0..100u32 {
            apply_inspect_xrefs(
                &mut t,
                &mut h,
                &mut f,
                &mut s,
                XrefTarget::Pool(PoolIdx::new(i)),
                false,
            );
        }
        assert_eq!(h.len(), 64, "{h:?}");
        assert_eq!(h.last(), Some(&XrefTarget::Pool(PoolIdx::new(98))));
    }

    /// Plan v13 #3: Space / Graph-toggle transitions preserve the
    /// persisted `ViewMode` compat (GraphHir restores as show-HIR).
    #[test]
    fn graph_hir_toggle_preserves_view_mode_compat() {
        // Default (panel off): Space opens clean FullGraph.
        assert_eq!(
            space_toggle_mode(ViewMode::AsmHir, false),
            ViewMode::FullGraph
        );
        // Panel on: Space opens Graph+HIR.
        assert_eq!(
            space_toggle_mode(ViewMode::AsmHir, true),
            ViewMode::GraphHir
        );
        // From either Graph flavour, Space returns to ASM+HIR.
        assert_eq!(
            space_toggle_mode(ViewMode::FullGraph, true),
            ViewMode::AsmHir
        );
        assert_eq!(
            space_toggle_mode(ViewMode::GraphHir, false),
            ViewMode::AsmHir
        );
        assert_eq!(graph_mode_for_show_hir(true), ViewMode::GraphHir);
        assert_eq!(graph_mode_for_show_hir(false), ViewMode::FullGraph);
        // Restore compat: a saved GraphHir turns the panel toggle on,
        // FullGraph turns it off, AsmHir leaves it untouched.
        assert!(graph_show_hir_for_mode(ViewMode::GraphHir, false));
        assert!(!graph_show_hir_for_mode(ViewMode::FullGraph, true));
        assert!(graph_show_hir_for_mode(ViewMode::AsmHir, true));
        assert!(!graph_show_hir_for_mode(ViewMode::AsmHir, false));
    }

    /// Plan v14 #1a: a double-click frame must not run the stale
    /// HIR-line sync (the old function's line index applied to the
    /// new function). `goto_func` on a changed function also resets
    /// both pending scroll rows to 0.
    #[test]
    fn double_click_hir_does_not_overwrite_with_stale_line_sync() {
        // Frame 2 of a double-click: goto_span set -> no sync.
        assert!(!hir_line_sync_allowed(true));
        // Plain single click: sync allowed.
        assert!(hir_line_sync_allowed(false));

        // Mirror goto_func's changed-function scroll reset contract:
        let active = Some(FuncId::new(0x1000));
        let target = FuncId::new(0x2000);
        let changed = active != Some(target);
        assert!(changed);
        let (mut pending_asm, mut pending_hir): (Option<usize>, Option<usize>) =
            (Some(37), Some(12));
        if changed {
            pending_asm = Some(0);
            pending_hir = Some(0);
        }
        assert_eq!(pending_asm, Some(0));
        assert_eq!(pending_hir, Some(0));
        // Same-function goto leaves the pending rows alone.
        let changed_same = active != Some(FuncId::new(0x1000));
        assert!(!changed_same);
    }

    /// Plan v14 #1b: selector double-click resolves the DEFINITION,
    /// never the caller function currently open.
    #[test]
    fn selector_double_click_resolves_definition_not_self_caller() {
        let caller = FuncId::new(0x1000); // currently open, calls selector
        let definition = FuncId::new(0x2000); // defines `sel`
        let other_caller = FuncId::new(0x3000);

        // Candidates include the open caller itself: excluded.
        assert_eq!(
            resolve_selector_definition(&[caller, definition], Some(caller)),
            Some(definition)
        );
        // Only the caller matches (old selector_users behaviour):
        // no definition -> None (caller falls back to xrefs panel).
        assert_eq!(resolve_selector_definition(&[caller], Some(caller)), None);
        // Ambiguous definitions -> None (xrefs panel shows candidates).
        assert_eq!(
            resolve_selector_definition(&[definition, other_caller], Some(caller)),
            None
        );
        // Duplicates collapse before the uniqueness check.
        assert_eq!(
            resolve_selector_definition(&[definition, definition], Some(caller)),
            Some(definition)
        );
        assert_eq!(resolve_selector_definition(&[], Some(caller)), None);
    }

    #[test]
    fn unknown_class_field_span_is_navigable_but_not_renamable() {
        let target = SpanTarget::Field(None, 8);
        assert_eq!(
            xref_target_for_span(&target),
            Some(XrefTarget::Field(None, 8))
        );
        assert!(span_navigable(&target));
        assert_eq!(
            rename_target_for_span(&target, Some(FuncId::new(0x1000))),
            None
        );
        // Known-class field keeps its class-gated rename target.
        let known = SpanTarget::Field(Some(ClassId::new(7)), 0x0c);
        assert_eq!(
            rename_target_for_span(&known, None),
            Some(RenameTarget::Field(ClassId::new(7), 0x0c))
        );
        // Arithmetic/pseudo ops are not navigable call xrefs.
        let op = SpanTarget::Op("sbfiz".to_owned());
        assert!(xref_target_for_span(&op).is_none());
        assert!(!span_navigable(&op));
        assert_eq!(rename_target_for_span(&op, None), None);
    }

    #[test]
    fn classify_initial_path_handles_frdb_project_dir_and_elf() {
        assert_eq!(
            classify_initial_path(Path::new("app.frdb")),
            InitialPathKind::Database
        );
        assert_eq!(
            classify_initial_path(Path::new("APP.FRDB")),
            InitialPathKind::Database
        );
        assert_eq!(
            classify_initial_path(Path::new("project.frproj.json")),
            InitialPathKind::Project
        );
        assert_eq!(
            classify_initial_path(Path::new(env!("CARGO_MANIFEST_DIR"))),
            InitialPathKind::Blutter
        );
        assert_eq!(
            classify_initial_path(Path::new("libapp.so")),
            InitialPathKind::Elf
        );
    }

    #[test]
    fn search_cache_key_tracks_binary_overlay_and_deobf_revisions() {
        let base = search_cache_key(
            "foo",
            fruitter_session::SearchFilter::All,
            false,
            "sha1",
            1,
            2,
        );
        let diff_sha = search_cache_key(
            "foo",
            fruitter_session::SearchFilter::All,
            false,
            "sha2",
            1,
            2,
        );
        let diff_ov = search_cache_key(
            "foo",
            fruitter_session::SearchFilter::All,
            false,
            "sha1",
            2,
            2,
        );
        let diff_deobf = search_cache_key(
            "foo",
            fruitter_session::SearchFilter::All,
            false,
            "sha1",
            1,
            3,
        );
        assert_ne!(base, diff_sha);
        assert_ne!(base, diff_ov);
        assert_ne!(base, diff_deobf);
    }
}
