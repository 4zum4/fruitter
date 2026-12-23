//! Code tab: side-by-side ASM + HIR with two-way sync (Phase 3) and the
//! interactive CFG Graph View (Phase 4). Virtualized rows, viewport
//! culling + LOD in the graph canvas, minimap, Space/F navigation.

use crate::app::{
    CommentPopup, FruitterApp, RenameTarget, XrefTarget, hir_line_sync_allowed,
    resolve_selector_definition, selector_definition_candidates, xref_target_for_span,
};
use crate::theme;
use egui::{Align2, Color32, FontId, Pos2, Rect, RichText, Sense, Stroke, Vec2};
use fruitter_core::ids::{BlockId, FuncId};
use fruitter_emit::SpanTarget;
use fruitter_session::ViewMode;
use std::sync::{Arc, Mutex};

/// Row metrics for `show_rows` (v12.3 #1, verified live): egui's
/// `show_rows` pitch is `row_height_sans_spacing + item_spacing.y`
/// and rows are laid out at that pitch, so the sans-spacing height
/// MUST equal the real label height or positions drift (first row
/// half-clipped after a programmatic jump, blank gap at the bottom
/// of deep lists). Returns `(sans_spacing_height, pitch)`; pending
/// scroll offsets must use the pitch, not the sans height.
fn row_metrics(ui: &egui::Ui, style: &egui::TextStyle) -> (f32, f32) {
    let sans = ui.text_style_height(style);
    (sans, sans + ui.spacing().item_spacing.y)
}
const MINIMAP_W: f32 = 180.0;
const MINIMAP_H: f32 = 116.0;

/// Plan v13 #2: splitter defaults + clamp ranges.
pub(crate) const DEFAULT_CODE_SPLIT_RATIO: f32 = 0.50;
pub(crate) const DEFAULT_GRAPH_SPLIT_RATIO: f32 = 0.62;
pub(crate) const CODE_SPLIT_MIN: f32 = 0.15;
pub(crate) const CODE_SPLIT_MAX: f32 = 0.85;
pub(crate) const GRAPH_SPLIT_MIN: f32 = 0.20;
pub(crate) const GRAPH_SPLIT_MAX: f32 = 0.85;
/// Splitter hit-zone width (px).
const SPLITTER_W: f32 = 6.0;

/// Clamp a splitter ratio into `[min, max]` (NaN falls back to default).
pub(crate) fn clamp_split_ratio(ratio: f32, default: f32, min: f32, max: f32) -> f32 {
    if ratio.is_finite() {
        ratio.clamp(min, max)
    } else {
        default
    }
}

/// Which pane a side of `horizontal_resizable_split` renders.
#[derive(Debug, Clone, Copy)]
enum SplitSide {
    Asm,
    Hir,
    Graph,
}

/// Minimap rect (bottom-right of the graph canvas). Computed before
/// any canvas drag/click handling so minimap hit-testing wins
/// (v12.2 #6): dragging inside the minimap pans the viewport and must
/// never fall through to canvas pan or node selection underneath.
fn minimap_rect(rect: Rect) -> Rect {
    Rect::from_min_size(
        Pos2::new(rect.max.x - MINIMAP_W - 10.0, rect.max.y - MINIMAP_H - 10.0),
        Vec2::new(MINIMAP_W, MINIMAP_H),
    )
}

fn pointer_over(ui: &egui::Ui, rect: Rect) -> bool {
    ui.input(|i| i.pointer.interact_pos())
        .is_some_and(|p| rect.contains(p))
}

/// Plan v14 #1c: span hit-test by X range once the pointer Y is known
/// to be inside the row — `Rect::contains` misses by 1-2px on Y when
/// the label rect and row rect disagree slightly.
fn span_hit_at(
    span_rects: &[(Rect, SpanTarget, String)],
    p: Pos2,
    row_rect: Rect,
) -> Option<&(Rect, SpanTarget, String)> {
    if !(row_rect.min.y <= p.y && p.y <= row_rect.max.y) {
        return None;
    }
    span_rects
        .iter()
        .find(|(r, _, _)| r.min.x <= p.x && p.x <= r.max.x)
}

/// Framed column-header strip (v12.3 #1/#6): toolbar-colored band
/// with a clear bottom border separating header from rows.
fn column_header(ui: &mut egui::Ui, text: &str) {
    let _ = egui::Frame::none()
        .fill(theme::TOOLBAR_BG)
        .stroke(Stroke::new(1.0_f32, theme::NAVBAR_BORDER))
        .inner_margin(egui::Margin::symmetric(4.0, 2.0))
        .show(ui, |ui| {
            ui.label(RichText::new(text.to_owned()).strong());
        });
}

enum AsmAction {
    Jump(FuncId),
    Comment(FuncId, u64),
    Rename(FuncId),
    Bookmark(FuncId, u64),
    Xrefs(XrefTarget),
    CopyFullAsm,
}

enum HirAction {
    GotoSpan(SpanTarget),
    RenameSpan(SpanTarget),
    XrefsSpan(SpanTarget),
    Comment(FuncId, u64),
    CopyFullHir,
}

enum GraphAction {
    Select(BlockId, Option<u64>),
    GoAsm(BlockId, Option<u64>),
    Comment(FuncId, u64),
    Fit,
    ResetZoom,
    ModeAsmHir,
    /// Plan v13 #3: flip `graph_show_hir` (FullGraph <-> GraphHir).
    ToggleHir,
}

fn apply_pending_row_scroll(ui: &egui::Ui, salt: &str, row: Option<usize>, pitch: f32) {
    let Some(row) = row else { return };
    let id = ui.make_persistent_id(salt);
    let mut state = egui::scroll_area::State::load(ui.ctx(), id).unwrap_or_default();
    state.offset.y = (row as f32 * pitch).max(0.0);
    state.store(ui.ctx(), id);
}

impl FruitterApp {
    pub(crate) fn code_panel(&mut self, ui: &mut egui::Ui) {
        ui.vertical(|ui| {
            // Toolbar strip in its own framed band (v12.3 #1).
            let _ = egui::Frame::none()
                .fill(theme::TOOLBAR_BG)
                .stroke(Stroke::new(1.0_f32, theme::NAVBAR_BORDER))
                .inner_margin(egui::Margin::symmetric(6.0, 3.0))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        if ui
                            .selectable_label(!self.hir_linear, "Structured HIR")
                            .clicked()
                        {
                            self.hir_linear = false;
                        }
                        if ui
                            .selectable_label(self.hir_linear, "Linear Dart")
                            .clicked()
                        {
                            self.hir_linear = true;
                        }
                        ui.checkbox(&mut self.sync_scroll, "Sync Scroll");
                        ui.checkbox(&mut self.show_asm_bytes, "Hex Bytes");
                        if let Some(e) = &self.view_error {
                            ui.colored_label(
                                Color32::from_rgb(0xf8, 0x51, 0x49),
                                format!("compile error: {e}"),
                            );
                        }
                    });
                });
            if self.active_func.is_none() {
                ui.label(
                    "Open a binary and select a function (double-click in Functions, or Ctrl+K).",
                );
                return;
            }
            if self.current_view.is_none() {
                ui.spinner();
                ui.label("compiling function view…");
                return;
            }
            match self.view_mode {
                ViewMode::AsmHir => {
                    let r = self.code_split_ratio;
                    self.code_split_ratio = self.horizontal_resizable_split(
                        ui,
                        "code_split",
                        r,
                        DEFAULT_CODE_SPLIT_RATIO,
                        CODE_SPLIT_MIN,
                        CODE_SPLIT_MAX,
                        SplitSide::Asm,
                        SplitSide::Hir,
                    );
                }
                ViewMode::GraphHir => {
                    let r = self.graph_split_ratio;
                    self.graph_split_ratio = self.horizontal_resizable_split(
                        ui,
                        "graph_split",
                        r,
                        DEFAULT_GRAPH_SPLIT_RATIO,
                        GRAPH_SPLIT_MIN,
                        GRAPH_SPLIT_MAX,
                        SplitSide::Graph,
                        SplitSide::Hir,
                    );
                }
                ViewMode::FullGraph => {
                    self.graph_view(ui);
                }
            }
        });
    }

    /// Plan v13 #2: IDA-style resizable vertical splitter between two
    /// panes. `6px` hit zone, left-drag moves `*ratio` (clamped),
    /// double-click resets to `default_ratio`, hover/drag paints the
    /// accent centre line + grip dots and the resize cursor. Each pane
    /// is clipped to its own rect intersected with the parent clip, so
    /// neither column can ever paint across the divider.
    #[allow(clippy::too_many_arguments)]
    fn horizontal_resizable_split(
        &mut self,
        ui: &mut egui::Ui,
        id_salt: &str,
        ratio_in: f32,
        default_ratio: f32,
        min_ratio: f32,
        max_ratio: f32,
        left: SplitSide,
        right: SplitSide,
    ) -> f32 {
        let mut ratio = clamp_split_ratio(ratio_in, default_ratio, min_ratio, max_ratio);
        let parent_clip = ui.clip_rect();
        // Horizontal bounds come from the pane clip rect (the dock
        // node's exact rect; verified live via split-debug logging:
        // clip=[312.8..1527.5] for a 0.50 ratio -> divider at 920.2,
        // exactly 50% of the pane), clamped to the screen rect. The
        // Code tab is the rightmost dock node, so its right edge is
        // the window edge.
        let avail = ui.available_rect_before_wrap();
        let total = Rect::from_min_max(
            Pos2::new(parent_clip.min.x, avail.min.y),
            Pos2::new(parent_clip.max.x, avail.max.y),
        )
        .intersect(parent_clip)
        .intersect(ui.ctx().screen_rect());
        let boundary = total.min.x + total.width() * ratio;
        let splitter_rect = Rect::from_min_max(
            Pos2::new((boundary - SPLITTER_W / 2.0).max(total.min.x), total.min.y),
            Pos2::new((boundary + SPLITTER_W / 2.0).min(total.max.x), total.max.y),
        );
        // Splitter interaction first (state recorded; painted last so
        // the divider line stays on top of both panes).
        let splitter = ui.interact(
            splitter_rect,
            ui.make_persistent_id(id_salt),
            Sense::click_and_drag(),
        );
        if splitter.dragged()
            && let Some(p) = ui.input(|i| i.pointer.interact_pos())
            && total.width() > 0.0
        {
            ratio = clamp_split_ratio(
                (p.x - total.min.x) / total.width(),
                default_ratio,
                min_ratio,
                max_ratio,
            );
        }
        if splitter.double_clicked() {
            ratio = default_ratio;
        }
        let active = splitter.hovered() || splitter.dragged();
        if active {
            splitter
                .clone()
                .on_hover_cursor(egui::CursorIcon::ResizeHorizontal);
        }
        let render =
            |app: &mut FruitterApp, ui: &mut egui::Ui, pane_rect: Rect, side: SplitSide| {
                let pane_clip = parent_clip.intersect(pane_rect);
                ui.allocate_new_ui(egui::UiBuilder::new().max_rect(pane_rect), |ui| {
                    ui.set_clip_rect(pane_clip);
                    match side {
                        SplitSide::Asm => app.asm_view(ui),
                        SplitSide::Hir => app.hir_view(ui),
                        SplitSide::Graph => app.graph_view(ui),
                    }
                });
            };
        // Recompute rects after a possible drag this frame so the panes
        // track the pointer immediately.
        let boundary = total.min.x + total.width() * ratio;
        let splitter_cx = boundary.clamp(total.min.x + 1.0, total.max.x - 1.0);
        let left_rect = Rect::from_min_max(
            total.min,
            Pos2::new(
                (splitter_cx - SPLITTER_W / 2.0).max(total.min.x),
                total.max.y,
            ),
        );
        let right_rect = Rect::from_min_max(
            Pos2::new(
                (splitter_cx + SPLITTER_W / 2.0).min(total.max.x),
                total.min.y,
            ),
            total.max,
        );
        render(self, ui, left_rect, left);
        render(self, ui, right_rect, right);
        // Divider painting: resting 1px border line; active 2px accent
        // line with a 3-dot grip at mid-height.
        let painter = ui.painter();
        let (top, bottom) = (total.min.y, total.max.y);
        if active {
            painter.line_segment(
                [Pos2::new(splitter_cx, top), Pos2::new(splitter_cx, bottom)],
                Stroke::new(2.0_f32, theme::ACCENT),
            );
            let mid = total.center().y;
            for dy in [-8.0_f32, 0.0, 8.0] {
                painter.circle_filled(Pos2::new(splitter_cx, mid + dy), 1.6, theme::ACCENT);
            }
        } else {
            painter.line_segment(
                [Pos2::new(splitter_cx, top), Pos2::new(splitter_cx, bottom)],
                Stroke::new(1.0_f32, theme::NAVBAR_BORDER),
            );
        }
        ratio
    }

    fn asm_view(&mut self, ui: &mut egui::Ui) {
        let Some(view) = self.current_view.clone() else {
            return;
        };
        let func = view.func_id;
        // Plan v14 #3: prebuilt in SyncMap::build (was re-collected
        // every frame here).
        let block_starts = &view.sync_map.block_starts;
        let (row_h, pitch) = row_metrics(ui, &egui::TextStyle::Monospace);
        apply_pending_row_scroll(ui, "asm_scroll", self.pending_asm_row.take(), pitch);
        column_header(ui, "ARM64 ASM");
        let mut clicked_addr: Option<u64> = None;
        let mut goto_target: Option<FuncId> = None;
        let actions: Arc<Mutex<Vec<AsmAction>>> = Arc::new(Mutex::new(Vec::new()));
        // Plan v13 #2: horizontal scrolling too, so a pane narrowed by
        // the splitter still shows full long lines (`show_rows` keeps
        // vertical virtualization).
        egui::ScrollArea::both()
            .id_salt("asm_scroll")
            .auto_shrink([false, false])
            .max_height(ui.available_height())
            .show_rows(ui, row_h, view.asm_lines.len(), |ui, rows| {
                // Plan v14 follow-up: `ui.horizontal` reserves
                // `interact_size.y` (18 px default) for its row even though
                // the scroll area's pitch is `row_h + spacing` (~17 px), so
                // each realized row drifted ~4 px and the total content
                // height jumped at the bottom (visible ASM/HIR bounce).
                // Match the interaction metric to the virtualized row height.
                ui.spacing_mut().interact_size.y = row_h;
                for idx in rows {
                    let line = &view.asm_lines[idx];
                    let selected = self.sel_asm == Some(idx) || self.sel_addr == Some(line.addr);
                    // NOTE: available_rect_before_wrap() spans the rest of
                    // the viewport in show_rows — one row rect only, and
                    // clip row contents to it (long GDT lines otherwise
                    // paint over the neighbouring HIR column).
                    let row_rect = Rect::from_min_size(
                        ui.cursor().min,
                        Vec2::new(ui.available_width(), row_h),
                    );
                    if selected {
                        ui.painter().rect_filled(row_rect, 1.0, theme::SELECTION);
                    } else if pointer_over(ui, row_rect) {
                        ui.painter().rect_filled(row_rect, 1.0, theme::ROW_HOVER);
                    }
                    // v12.3 #1: intersect with the ScrollArea clip —
                    // replacing it let scrolled-off rows paint over
                    // the navbar/statusbar.
                    let prev_clip = ui.clip_rect();
                    ui.set_clip_rect(prev_clip.intersect(row_rect));
                    // Labels do not sense clicks by default in egui 0.30 —
                    // every interactive segment needs Sense::click().
                    let mut row_clicked = false;
                    let mut row_double = false;
                    ui.horizontal(|ui| {
                        if block_starts.contains(&idx)
                            && let Some(b) = line.block
                        {
                            ui.colored_label(theme::MNEMONIC_BRANCH, format!("B{}:", b.get()));
                        }
                        // Plan v14 #1e: labels carry NO click sense —
                        // the whole-row hit layer below is the single
                        // owner of click/double-click (two senses on
                        // overlapping widgets fight over dblclick).
                        ui.add(
                            egui::Label::new(
                                RichText::new(format!("{:#08x}", line.addr))
                                    .monospace()
                                    .color(theme::ADDR),
                            )
                            .selectable(false),
                        );
                        if self.show_asm_bytes
                            && let Some(b) = line.raw_bytes
                        {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(format!(
                                        "{:02x} {:02x} {:02x} {:02x}",
                                        b[0], b[1], b[2], b[3]
                                    ))
                                    .monospace()
                                    .color(theme::ADDR),
                                )
                                .selectable(false),
                            );
                        }
                        let (mnem, rest) = split_mnemonic(&line.text);
                        ui.add(
                            egui::Label::new(
                                RichText::new(mnem.to_owned())
                                    .monospace()
                                    .color(theme::mnemonic_color(mnem)),
                            )
                            .selectable(false),
                        );
                        if !rest.is_empty() {
                            // Operand part (before ';') is tokenized so
                            // Dart fixed registers (pp/thr/null/heap…)
                            // get their own tint (v12.2 #6); the trailing
                            // comment stays plain. Plan v13 #5: zero
                            // inter-token spacing so operands read as one
                            // glued expression (`[pp+0x20]`, not spaced
                            // fragments); a single leading space keeps the
                            // mnemonic separated.
                            let (operands, comment) = match rest.find(';') {
                                Some(i) => (&rest[..i], &rest[i..]),
                                None => (rest, ""),
                            };
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 0.0;
                                for (n, seg) in tokenize_asm(operands).into_iter().enumerate() {
                                    let color = if is_word_token(seg) {
                                        theme::dart_register_color(seg)
                                    } else {
                                        None
                                    };
                                    let text = if n == 0 {
                                        format!(" {seg}")
                                    } else {
                                        seg.to_owned()
                                    };
                                    let mut rt = RichText::new(text).monospace();
                                    if let Some(c) = color {
                                        rt = rt.color(c);
                                    }
                                    ui.add(egui::Label::new(rt).selectable(false));
                                }
                                if !comment.is_empty() {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(comment.to_owned()).monospace(),
                                        )
                                        .selectable(false),
                                    );
                                }
                            });
                        }
                        if let Some(c) = self.session.overlay().comment(func, line.addr) {
                            ui.colored_label(theme::USER_RENAMED, format!("; {c}"));
                        }
                    });
                    ui.set_clip_rect(prev_clip);
                    // Whole-row hit layer: label rects are only as wide as
                    // their text, so clicks on the rest of the row must
                    // still select (verified live: text-only hit failed).
                    // Plan v14 #1c: widen to the REAL content width so
                    // horizontally-scrolled long lines stay clickable
                    // (`available_width()` is viewport-bound only).
                    let content_right = ui.min_rect().max.x.max(row_rect.max.x);
                    let hit_rect =
                        Rect::from_min_max(row_rect.min, Pos2::new(content_right, row_rect.max.y));
                    let hit = ui.interact(
                        hit_rect,
                        ui.make_persistent_id(("asm_row", idx)),
                        Sense::click(),
                    );
                    row_clicked |= hit.clicked();
                    row_double |= hit.double_clicked();
                    let hit = hit.on_hover_cursor(egui::CursorIcon::PointingHand);
                    {
                        let actions_c = actions.clone();
                        let branch = parse_branch_target(line);
                        let addr = line.addr;
                        let instr = line.text.clone();
                        hit.context_menu(move |ui| {
                            if let Some(t) = branch
                                && ui
                                    .button(format!("Jump to Branch Target {:#x}", t.get()))
                                    .clicked()
                            {
                                actions_c.lock().unwrap().push(AsmAction::Jump(t));
                                ui.close_menu();
                            }
                            if ui.button("Add / Edit Comment (;)").clicked() {
                                actions_c
                                    .lock()
                                    .unwrap()
                                    .push(AsmAction::Comment(func, addr));
                                ui.close_menu();
                            }
                            if ui.button("Rename Function (N)").clicked() {
                                actions_c.lock().unwrap().push(AsmAction::Rename(func));
                                ui.close_menu();
                            }
                            if ui.button("Toggle Bookmark (Ctrl+D)").clicked() {
                                actions_c
                                    .lock()
                                    .unwrap()
                                    .push(AsmAction::Bookmark(func, addr));
                                ui.close_menu();
                            }
                            // Plan v13 #4: ASM xrefs are context-sensitive —
                            // branch target, else `[pp+0x..]` pool entry,
                            // else the current function.
                            let xref_target = match (branch, parse_pp_offset(&instr)) {
                                (Some(t), _) => XrefTarget::Func(t),
                                (None, Some(p)) => XrefTarget::Pool(p),
                                (None, None) => XrefTarget::Func(func),
                            };
                            if ui.button("Show Xrefs (X)").clicked() {
                                actions_c
                                    .lock()
                                    .unwrap()
                                    .push(AsmAction::Xrefs(xref_target));
                                ui.close_menu();
                            }
                            if ui.button("Copy Address").clicked() {
                                ui.ctx().copy_text(format!("{addr:#x}"));
                                ui.close_menu();
                            }
                            if ui.button("Copy Instruction").clicked() {
                                ui.ctx().copy_text(instr.clone());
                                ui.close_menu();
                            }
                            if ui.button("Copy Full Function ASM").clicked() {
                                actions_c.lock().unwrap().push(AsmAction::CopyFullAsm);
                                ui.close_menu();
                            }
                        });
                    }
                    if row_clicked {
                        clicked_addr = Some(line.addr);
                        self.sel_asm = Some(idx);
                    }
                    if row_double && let Some(t) = parse_branch_target(line) {
                        goto_target = Some(t);
                    }
                }
            });
        if let Ok(pending) = actions.lock() {
            for act in pending.iter() {
                match act {
                    AsmAction::Jump(t) => goto_target = Some(*t),
                    AsmAction::Comment(f, a) => {
                        self.comment_popup = Some(CommentPopup {
                            func: *f,
                            addr: *a,
                            text: self
                                .session
                                .overlay()
                                .comment(*f, *a)
                                .unwrap_or("")
                                .to_owned(),
                        });
                    }
                    AsmAction::Rename(f) => self.open_rename_for_target(RenameTarget::Func(*f)),
                    AsmAction::Bookmark(f, a) => {
                        let added = self.session.toggle_bookmark(
                            *f,
                            Some(*a),
                            self.session.func_display_name(*f),
                        );
                        self.log(if added {
                            "bookmark added"
                        } else {
                            "bookmark removed"
                        });
                    }
                    AsmAction::Xrefs(t) => {
                        self.inspect_xrefs(t.clone(), true);
                    }
                    AsmAction::CopyFullAsm => {
                        let text = view
                            .asm_lines
                            .iter()
                            .map(|l| l.text.clone())
                            .collect::<Vec<_>>()
                            .join("\n");
                        ui.ctx().copy_text(text);
                        self.log("full ASM copied");
                    }
                }
            }
        }
        if let Some(addr) = clicked_addr {
            self.sync_from_addr(addr);
        }
        if let Some(t) = goto_target {
            if self.session.func_info(t).is_some() {
                self.goto_func(t, Some(t.get()));
            } else if let Some(f) = self.session.search_index().func_at_addr(t.get()) {
                // Plan v14 #1: internal branch into a containing
                // function (not an entry point) still navigates.
                self.goto_func(f, Some(t.get()));
            } else {
                let msg = format!(
                    "branch target {:#x} has no snapshot entry (stub?) — cannot jump",
                    t.get()
                );
                self.log(msg.clone());
                self.show_status_notice(msg);
            }
        }
    }

    fn hir_view(&mut self, ui: &mut egui::Ui) {
        let Some(view) = self.current_view.clone() else {
            return;
        };
        let (row_h, pitch) = row_metrics(ui, &egui::TextStyle::Monospace);
        apply_pending_row_scroll(ui, "hir_scroll", self.pending_hir_row.take(), pitch);
        // Column header; in Graph+HIR mode a `×` closes the side panel
        // back to clean FullGraph in one click (plan v13 #3).
        {
            let title = if self.hir_linear {
                "Linear Dart"
            } else {
                "Structured HIR"
            };
            let mut close_hir = false;
            let _ = egui::Frame::none()
                .fill(theme::TOOLBAR_BG)
                .stroke(Stroke::new(1.0_f32, theme::NAVBAR_BORDER))
                .inner_margin(egui::Margin::symmetric(4.0, 2.0))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(title).strong());
                        if self.view_mode == ViewMode::GraphHir
                            && ui
                                .button("×")
                                .on_hover_text("Hide HIR side panel")
                                .clicked()
                        {
                            close_hir = true;
                        }
                    });
                });
            if close_hir {
                self.graph_show_hir = false;
                self.set_view_mode(ViewMode::FullGraph);
                return;
            }
        }
        // Plan v13 #1: Linear Dart reads its annotated `linear_doc`
        // (text + spans), exactly like Structured HIR — never raw text.
        // Plan v14 #3: materialized lazily on first Linear open.
        let doc: &fruitter_emit::HirDocument = if self.hir_linear {
            &self.session.ensure_linear(&view).0
        } else {
            &view.hir_doc
        };
        let total = doc.lines.len();
        let func = view.func_id;
        let mut clicked_line: Option<usize> = None;
        let mut goto_func: Option<FuncId> = None;
        let mut span_clicked: Option<SpanTarget> = None;
        let mut goto_span: Option<SpanTarget> = None;
        let actions: Arc<Mutex<Vec<HirAction>>> = Arc::new(Mutex::new(Vec::new()));
        egui::ScrollArea::both()
            .id_salt("hir_scroll")
            .auto_shrink([false, false])
            .max_height(ui.available_height())
            .show_rows(ui, row_h, total, |ui, rows| {
                // Plan v14 follow-up: keep `ui.horizontal` row height at
                // `row_h` (not egui's 18 px `interact_size.y`) so realized
                // rows match the virtualized pitch and the bottom of the
                // document does not shift/bounce while scrolling.
                ui.spacing_mut().interact_size.y = row_h;
                for idx in rows {
                    let doc_line = &doc.lines[idx];
                    let text = doc_line.text.clone();
                    let spans = doc_line.spans.clone();
                    let selected = self.sel_hir == Some(idx);
                    let row_rect = Rect::from_min_size(
                        ui.cursor().min,
                        Vec2::new(ui.available_width(), row_h),
                    );
                    if selected {
                        ui.painter().rect_filled(row_rect, 1.0, theme::SELECTION);
                    } else if pointer_over(ui, row_rect) {
                        ui.painter().rect_filled(row_rect, 1.0, theme::ROW_HOVER);
                    }
                    let line_addr = doc_line.addr;
                    let mut span_rects: Vec<(Rect, SpanTarget, String)> = Vec::new();
                    let prev_clip = ui.clip_rect();
                    ui.set_clip_rect(prev_clip.intersect(row_rect));
                    // Plan v13 #1/#5: labels carry NO click sense (the
                    // whole-row hit layer below is the single owner);
                    // zero inter-token spacing keeps `span_rects` glued
                    // to the rendered glyphs.
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 0.0;
                        render_hir_line(ui, self, &text, &spans, &mut span_rects);
                    });
                    ui.set_clip_rect(prev_clip);
                    let mut row_clicked = false;
                    // Plan v14 #1c: hit rect spans the REAL content
                    // width (past the viewport edge when horizontally
                    // scrolled), not just `available_width()`.
                    let content_right = ui
                        .min_rect()
                        .max
                        .x
                        .max(span_rects.last().map(|(r, _, _)| r.max.x).unwrap_or(0.0))
                        .max(row_rect.max.x);
                    let hit_rect =
                        Rect::from_min_max(row_rect.min, Pos2::new(content_right, row_rect.max.y));
                    let hit = ui.interact(
                        hit_rect,
                        ui.make_persistent_id(("hir_row", idx)),
                        Sense::click(),
                    );
                    row_clicked |= hit.clicked();
                    // Span under the pointer, resolved geometrically
                    // from the segment rects recorded during render
                    // (the hit layer on top blocks label hover — see
                    // render_hir_line). Drives tooltip, span click
                    // highlight, goto-on-double-click, and the
                    // token-specific context-menu items.
                    // Plan v14 #1c: pointer from the hit widget first,
                    // matched by X range within this row's Y band.
                    let pointer_pos = hit
                        .interact_pointer_pos()
                        .or_else(|| ui.input(|i| i.pointer.latest_pos()));
                    let span_hit =
                        pointer_pos.and_then(|p| span_hit_at(&span_rects, p, row_rect).cloned());
                    let span_at: Option<(SpanTarget, String)> =
                        span_hit.as_ref().map(|(_, t, s)| (t.clone(), s.clone()));
                    let span_hover_rect = span_hit.as_ref().map(|(r, _, _)| *r);
                    if hit.clicked()
                        && let Some((t, _)) = &span_at
                    {
                        span_clicked = Some(t.clone());
                    }
                    if hit.double_clicked()
                        && let Some((t, _)) = &span_at
                    {
                        goto_span = Some(t.clone());
                    }
                    // Plan v13 #1: pointing hand + underline ONLY over a
                    // navigable span; empty row areas keep the default
                    // cursor. The underline is painted under the hovered
                    // token rect (labels themselves are sense-free).
                    let navigable_hover = span_at
                        .as_ref()
                        .is_some_and(|(t, _)| crate::app::span_navigable(t));
                    let hit = if navigable_hover {
                        hit.on_hover_cursor(egui::CursorIcon::PointingHand)
                    } else {
                        hit
                    };
                    if navigable_hover && let Some(r) = span_hover_rect {
                        let y = r.max.y - 1.0;
                        ui.painter().line_segment(
                            [Pos2::new(r.min.x, y), Pos2::new(r.max.x, y)],
                            Stroke::new(1.0_f32, theme::ACCENT),
                        );
                    }
                    let hit = if let Some((t, _)) = &span_at {
                        hit.on_hover_text(span_tooltip(self, t))
                    } else {
                        hit
                    };
                    {
                        let actions_c = actions.clone();
                        let comment_addr = line_addr.or(self.sel_addr);
                        let token_text = span_at.as_ref().map(|(_, t)| t.clone());
                        let text_c = text.clone();
                        hit.context_menu(move |ui| {
                            if let Some((target, _token)) = &span_at {
                                let target = target.clone();
                                if matches!(target, SpanTarget::Func(_))
                                    && ui.button("Go to Definition").clicked()
                                {
                                    actions_c
                                        .lock()
                                        .unwrap()
                                        .push(HirAction::GotoSpan(target.clone()));
                                    ui.close_menu();
                                }
                                let rename_label = match &target {
                                    SpanTarget::Func(_) => Some("Rename Function (N)"),
                                    SpanTarget::Class(_) => Some("Rename Class (N)"),
                                    // Field overlays are keyed by ClassId:
                                    // cannot rename an offset-only field.
                                    SpanTarget::Field(Some(_), _) => Some("Rename Field (N)"),
                                    SpanTarget::Local(_) => Some("Rename Local (N)"),
                                    _ => None,
                                };
                                if let Some(label) = rename_label
                                    && ui.button(label).clicked()
                                {
                                    actions_c
                                        .lock()
                                        .unwrap()
                                        .push(HirAction::RenameSpan(target.clone()));
                                    ui.close_menu();
                                }
                                // Plan v13 #4: xrefs for every mappable span
                                // kind (Func/Pool/Selector/Class/Field).
                                if xref_target_for_span(&target).is_some()
                                    && ui.button("Show Xrefs (X)").clicked()
                                {
                                    actions_c.lock().unwrap().push(HirAction::XrefsSpan(target));
                                    ui.close_menu();
                                }
                            }
                            if let Some(a) = comment_addr
                                && ui.button("Add / Edit Comment (;)").clicked()
                            {
                                actions_c.lock().unwrap().push(HirAction::Comment(func, a));
                                ui.close_menu();
                            }
                            if let Some(tok) = &token_text
                                && ui.button("Copy Token").clicked()
                            {
                                ui.ctx().copy_text(tok.clone());
                                ui.close_menu();
                            }
                            if ui.button("Copy Line").clicked() {
                                ui.ctx().copy_text(text_c.clone());
                                ui.close_menu();
                            }
                            if ui.button("Copy Full Function HIR").clicked() {
                                actions_c.lock().unwrap().push(HirAction::CopyFullHir);
                                ui.close_menu();
                            }
                        });
                    }
                    if row_clicked {
                        clicked_line = Some(idx);
                    }
                    let _ = &mut goto_func;
                }
            });
        if let Ok(pending) = actions.lock() {
            for act in pending.iter() {
                match act {
                    HirAction::GotoSpan(SpanTarget::Func(f)) => {
                        if self.session.func_info(*f).is_some() {
                            self.goto_func(*f, Some(f.get()));
                        } else if let Some(owner) =
                            self.session.search_index().func_at_addr(f.get())
                        {
                            self.goto_func(owner, Some(f.get()));
                        } else {
                            let msg = format!(
                                "function {:#x} has no snapshot entry (stub?) — cannot jump",
                                f.get()
                            );
                            self.log(msg.clone());
                            self.show_status_notice(msg);
                        }
                    }
                    HirAction::GotoSpan(_) => {}
                    HirAction::RenameSpan(t) => {
                        self.last_span = Some(t.clone());
                        if let Some(rt) = self.rename_target_at_cursor() {
                            self.open_rename_for_target(rt);
                        }
                    }
                    HirAction::XrefsSpan(t) => {
                        if let Some(xt) = xref_target_for_span(t) {
                            self.inspect_xrefs(xt, true);
                        }
                    }
                    HirAction::Comment(f, a) => {
                        self.comment_popup = Some(CommentPopup {
                            func: *f,
                            addr: *a,
                            text: self
                                .session
                                .overlay()
                                .comment(*f, *a)
                                .unwrap_or("")
                                .to_owned(),
                        });
                    }
                    HirAction::CopyFullHir => {
                        let text = if self.hir_linear {
                            view.linear_text.clone()
                        } else {
                            view.hir_doc
                                .lines
                                .iter()
                                .map(|l| l.text.clone())
                                .collect::<Vec<_>>()
                                .join("\n")
                        };
                        ui.ctx().copy_text(text);
                        self.log("full HIR copied");
                    }
                }
            }
        }
        if let Some(t) = span_clicked {
            self.last_span = Some(t.clone());
            // Highlight every occurrence of the clicked token (any kind).
            self.highlight = Some(t);
        }
        let has_goto_span = goto_span.is_some();
        if let Some(t) = goto_span {
            self.double_click_span(&t);
        }
        // Plan v14 #1a: after a double-click goto, `clicked_line`
        // indexes the OLD function — never sync it into the new one.
        if let Some(idx) = clicked_line
            && hir_line_sync_allowed(has_goto_span)
        {
            self.sync_from_hir_line(idx);
        }
    }

    /// Plan v13 #1: double-click behaviour for EVERY navigable span kind.
    /// Plan v14 #1: Func falls back to the containing function and
    /// stubs surface a status-bar notice; Selector resolves the
    /// DEFINING function (never the open caller).
    fn double_click_span(&mut self, target: &SpanTarget) {
        match target {
            SpanTarget::Func(f) => {
                if self.session.func_info(*f).is_some() {
                    self.goto_func(*f, Some(f.get()));
                } else if let Some(owner) = self.session.search_index().func_at_addr(f.get()) {
                    self.goto_func(owner, Some(f.get()));
                } else {
                    let msg = format!(
                        "function {:#x} has no snapshot entry (stub?) — cannot jump",
                        f.get()
                    );
                    self.log(msg.clone());
                    self.show_status_notice(msg);
                }
            }
            SpanTarget::Pool(p) => {
                self.inspect_xrefs(XrefTarget::Pool(*p), true);
            }
            SpanTarget::Selector(sel) => {
                let candidates = selector_definition_candidates(self, sel);
                if let Some(def) = resolve_selector_definition(&candidates, self.active_func)
                    && self.session.func_info(def).is_some()
                {
                    self.goto_func(def, Some(def.get()));
                } else {
                    // 0 or ambiguous definitions: xrefs panel lists
                    // Candidate Definitions first (plan v14 #1).
                    self.inspect_xrefs(XrefTarget::Selector(sel.clone()), true);
                }
            }
            SpanTarget::Addr(a) => match self.session.search_index().func_at_addr(*a) {
                Some(f) if Some(f) == self.active_func => self.sync_from_addr(*a),
                Some(f) => self.goto_func(f, Some(*a)),
                None => self
                    .show_status_notice(format!("address {:#x} is not in any known function", a)),
            },
            SpanTarget::Class(cid) => {
                self.inspect_xrefs(XrefTarget::Class(*cid), true);
            }
            SpanTarget::Field(cid, off) => {
                self.inspect_xrefs(XrefTarget::Field(*cid, *off), true);
            }
            SpanTarget::Local(_) | SpanTarget::Block(_) | SpanTarget::Op(_) => {}
        }
    }

    fn graph_view(&mut self, ui: &mut egui::Ui) {
        let Some(view) = self.current_view.clone() else {
            return;
        };
        let fid = view.func_id;
        let block_count = view.mir.blocks.len();
        let max_blocks = std::env::var("FRUITTER_GRAPH_MAX_BLOCKS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(fruitter_session::MAX_GRAPH_BLOCKS);
        if self.graph.layout.as_ref().map(|(f, _)| *f) != Some(fid) {
            if block_count > max_blocks && !self.graph.force {
                self.graph.too_large = true;
            } else {
                match self.session.graph_layout(fid, self.graph.force) {
                    Ok(layout) => {
                        self.graph.layout = Some((fid, layout));
                        self.graph.too_large = false;
                        self.graph.fitted_for = None;
                    }
                    Err(e) => {
                        self.graph.too_large = true;
                        self.log(format!("graph layout: {e}"));
                    }
                }
            }
        }
        if self.graph.too_large {
            ui.vertical(|ui| {
                ui.label(format!(
                    "Function has {block_count} basic blocks (limit {max_blocks}). Graph layout is disabled to keep the UI responsive."
                ));
                ui.horizontal(|ui| {
                    if ui.button("Force Layout").clicked() {
                        self.graph.force = true;
                    }
                    if ui.button("Switch to Linear ASM").clicked() {
                        self.set_view_mode(ViewMode::AsmHir);
                    }
                });
            });
            return;
        }
        let Some((_, layout)) = self.graph.layout.clone() else {
            ui.label("no graph layout");
            return;
        };
        let (rect, resp) = ui.allocate_exact_size(ui.available_size(), Sense::click_and_drag());
        let painter = ui.painter_at(rect);
        painter.rect_filled(rect, 0.0, Color32::from_rgb(0x0a, 0x0e, 0x14));

        // Fit once per function. When the layout is taller/wider than the
        // viewport even at minimum zoom, top-left anchor instead of
        // centering (centering pushed every node off-screen — observed
        // live on compass 0x3bdd78).
        if self.graph.fitted_for != Some(fid) && layout.width > 0.0 && layout.height > 0.0 {
            let fit_zoom = ((rect.width() / layout.width as f32)
                .min(rect.height() / layout.height as f32)
                * 0.95)
                .clamp(0.15, 2.5);
            if fit_zoom < 0.65 {
                // v12.3 #3: fitting a 26+ block graph shrinks text to
                // unreadable ~27%. Start at a readable 80% anchored on
                // the ENTRY block (top-left) instead; user can Fit (F)
                // to force the whole-graph view.
                self.graph.zoom = 0.80;
                // Anchor on the layout's top-left corner (not ENTRY:
                // barycenter-centered lower layers can extend left of
                // the entry column and were cut off mid-box), below HUD.
                let min_x = layout
                    .nodes
                    .iter()
                    .map(|n| n.x as f32)
                    .fold(f32::INFINITY, f32::min);
                let min_y = layout
                    .nodes
                    .iter()
                    .map(|n| n.y as f32)
                    .fold(f32::INFINITY, f32::min);
                let (min_x, min_y) = if min_x.is_finite() && min_y.is_finite() {
                    (min_x, min_y)
                } else {
                    (0.0, 0.0)
                };
                self.graph.pan = Vec2::new(
                    8.0 - min_x * self.graph.zoom,
                    34.0 - min_y * self.graph.zoom,
                );
            } else {
                self.graph.zoom = fit_zoom;
                let scaled_w = layout.width as f32 * self.graph.zoom;
                let scaled_h = layout.height as f32 * self.graph.zoom;
                self.graph.pan = Vec2::new(
                    if scaled_w < rect.width() {
                        (rect.width() - scaled_w) / 2.0
                    } else {
                        8.0
                    },
                    if scaled_h < rect.height() {
                        (rect.height() - scaled_h) / 2.0
                    } else {
                        8.0
                    },
                );
            }
            self.graph.fitted_for = Some(fid);
        }
        // Minimap hit-test FIRST (v12.2 #6): map_rect is resolved
        // before the canvas `resp.dragged()`/`resp.clicked()` handling
        // below, so minimap interaction never pans the canvas under
        // the pointer nor selects the node beneath the minimap.
        let map_rect = minimap_rect(rect);
        let pointer_pos = ui.input(|i| i.pointer.interact_pos());
        let pointer_in_minimap =
            pointer_pos.is_some_and(|p| map_rect.contains(p)) && layout.width > 0.0;
        let minimap_dragging = pointer_in_minimap && ui.input(|i| i.pointer.primary_down());
        if minimap_dragging && let Some(p) = pointer_pos {
            let sx = MINIMAP_W / layout.width as f32;
            let sy = MINIMAP_H / layout.height.max(1.0) as f32;
            let world_pt = Pos2::new((p.x - map_rect.min.x) / sx, (p.y - map_rect.min.y) / sy);
            self.graph.pan = rect.size() / 2.0 - world_pt.to_vec2() * self.graph.zoom;
        } else if resp.dragged() {
            // Pan (drag canvas background).
            self.graph.pan += resp.drag_delta();
        }
        if resp.hovered() {
            let scroll = ui.input(|i| i.smooth_scroll_delta.y);
            if scroll != 0.0 {
                let pointer = ui
                    .input(|i| i.pointer.interact_pos())
                    .unwrap_or(rect.center());
                let world = (pointer - rect.min - self.graph.pan) / self.graph.zoom;
                self.graph.zoom = (self.graph.zoom * (1.0 + scroll * 0.001)).clamp(0.15, 2.5);
                self.graph.pan = pointer - rect.min - world * self.graph.zoom;
            }
        }
        let to_screen =
            |w: Pos2| -> Pos2 { rect.min + self.graph.pan + (w - Pos2::ZERO) * self.graph.zoom };
        let visible_world = Rect::from_min_max(
            Pos2::ZERO - self.graph.pan / self.graph.zoom,
            Pos2::ZERO - self.graph.pan / self.graph.zoom + rect.size() / self.graph.zoom,
        );
        // Node under the pointer (drives edge emphasis + cursor).
        let hovered_block: Option<BlockId> = pointer_pos.and_then(|p| {
            let world = (p - rect.min - self.graph.pan) / self.graph.zoom;
            layout
                .nodes
                .iter()
                .find(|n| {
                    let nw = Rect::from_min_size(
                        Pos2::new(n.x as f32, n.y as f32),
                        Vec2::new(n.w as f32, n.h as f32),
                    );
                    nw.contains(world.to_pos2())
                })
                .map(|n| n.block)
        });
        let focus_block = self.graph.selected_block.or(hovered_block);
        // Edges: incident to the focused (hovered/selected) block are
        // emphasized, the rest dimmed (v12.3 #3).
        for e in &layout.edges {
            let base_color = match e.kind {
                fruitter_session::EdgeKind::Then => theme::EDGE_THEN,
                fruitter_session::EdgeKind::Otherwise => theme::EDGE_OTHERWISE,
                fruitter_session::EdgeKind::Fallthrough => theme::EDGE_FALLTHROUGH,
                fruitter_session::EdgeKind::BackEdge => theme::EDGE_BACK,
                fruitter_session::EdgeKind::Handler => theme::EDGE_HANDLER,
            };
            let incident = focus_block.is_some_and(|b| e.from == b || e.to == b);
            let color = if focus_block.is_some() && !incident {
                base_color.linear_multiply(0.25)
            } else {
                base_color
            };
            let width = if e.kind == fruitter_session::EdgeKind::BackEdge {
                2.5
            } else {
                1.5
            } + if incident { 1.0 } else { 0.0 };
            let pts: Vec<Pos2> = e
                .points
                .iter()
                .map(|(x, y)| to_screen(Pos2::new(*x as f32, *y as f32)))
                .collect();
            if e.kind == fruitter_session::EdgeKind::Handler {
                draw_dashed(&painter, &pts, color, width);
            } else {
                painter.add(egui::Shape::line(pts.clone(), Stroke::new(width, color)));
            }
            if pts.len() >= 2 {
                draw_arrowhead(&painter, pts[pts.len() - 2], pts[pts.len() - 1], color);
            }
        }
        // Nodes (viewport culled).
        let lod = self.graph.zoom < 0.45;
        for n in &layout.nodes {
            let nw = Rect::from_min_size(
                Pos2::new(n.x as f32, n.y as f32),
                Vec2::new(n.w as f32, n.h as f32),
            );
            if !visible_world.intersects(nw) {
                continue;
            }
            let sr = Rect::from_min_max(to_screen(nw.min), to_screen(nw.max));
            let selected = self.graph.selected_block == Some(n.block);
            let border = if selected {
                Color32::from_rgb(0x58, 0xa6, 0xff)
            } else {
                Color32::from_rgb(0x30, 0x36, 0x3d)
            };
            // Clip node contents to the (possibly tiny at LOD) node rect,
            // intersected with the canvas clip (v12.3 #1).
            let zoom = self.graph.zoom;
            let header_h = 20.0 * zoom;
            let mut clip = painter.clone();
            clip.set_clip_rect(sr.intersect(painter.clip_rect()));
            clip.rect_filled(sr, 4.0, theme::PANEL);
            clip.rect_stroke(sr, 4.0, Stroke::new(1.5_f32, border));
            // Header band: darker fill + separator line (v12.3 #3).
            let header_rect = Rect::from_min_size(sr.min, Vec2::new(sr.width(), header_h));
            clip.rect_filled(header_rect, 4.0, Color32::from_rgb(0x0d, 0x11, 0x17));
            clip.line_segment(
                [
                    Pos2::new(sr.min.x, sr.min.y + header_h),
                    Pos2::new(sr.max.x, sr.min.y + header_h),
                ],
                Stroke::new(1.0_f32, theme::NAVBAR_BORDER),
            );
            clip.text(
                sr.min + Vec2::new(6.0, 3.0 * zoom),
                Align2::LEFT_TOP,
                &n.header,
                FontId::monospace((11.0 * zoom).clamp(6.0, 11.0)),
                theme::ADDR,
            );
            let mut badge_x = sr.max.x - 6.0;
            for (cond, label, color) in [
                (n.is_entry, "ENTRY", theme::EDGE_THEN),
                (n.is_exit, "EXIT", theme::ADDR),
                (n.is_catch, "CATCH", theme::EDGE_HANDLER),
                (n.is_loop, "LOOP", theme::EDGE_BACK),
            ] {
                if cond {
                    badge_x -= 44.0;
                    clip.text(
                        Pos2::new(badge_x, sr.min.y + 3.0 * zoom),
                        Align2::LEFT_TOP,
                        label,
                        FontId::monospace((9.0 * zoom).clamp(5.0, 9.0)),
                        color,
                    );
                }
            }
            if !lod {
                // v12.3 #3: font size and line pitch scale with zoom
                // (the old fixed 10px/13px overflowed the box whenever
                // zoom != 100%). Mnemonics/registers are tinted.
                let font_size = (10.5 * zoom).clamp(5.0, 12.0);
                let line_step = 13.5 * zoom;
                let body_clip = painter.with_clip_rect(sr.intersect(painter.clip_rect()));
                for (i, line) in n
                    .lines
                    .iter()
                    .take(fruitter_session::MAX_NODE_LINES)
                    .enumerate()
                {
                    let pos = Pos2::new(
                        sr.min.x + 6.0,
                        sr.min.y + header_h + 2.0 * zoom + i as f32 * line_step,
                    );
                    draw_node_asm_line(&body_clip, pos, line, font_size, zoom);
                }
            }
        }
        // Minimap (drawn here; interaction already handled above,
        // before canvas drag — v12.2 #6).
        let _ = draw_minimap(&painter, rect, &layout, visible_world);
        painter.text(
            rect.min + Vec2::new(8.0, 6.0),
            Align2::LEFT_TOP,
            format!(
                "zoom {:.0}% · {} blocks · Space: ASM · Right-click: HIR",
                self.graph.zoom * 100.0,
                layout.nodes.len()
            ),
            FontId::monospace(11.0),
            theme::ADDR,
        );
        // Floating HUD controls (v12.3 #3): Fit | 100% | - | +.
        {
            let mut hud_fit = false;
            let mut hud_reset = false;
            let mut hud_zoom_step = 0.0f32;
            egui::Area::new(egui::Id::new("graph_hud"))
                // Plan v13 #5: Middle layer — the HUD must never float
                // above popup windows or context menus (Forego/Tooltip).
                .order(egui::Order::Middle)
                .fixed_pos(rect.min + Vec2::new(8.0, 24.0))
                // Default pivot is CENTER: the HUD was centered on
                // (8,24), overlapping the zoom text and ENTRY node and
                // clipping off the left edge (verified live).
                .pivot(Align2::LEFT_TOP)
                .show(ui.ctx(), |ui| {
                    ui.horizontal(|ui| {
                        if ui.button("Fit (F)").clicked() {
                            hud_fit = true;
                        }
                        if ui.button("100%").clicked() {
                            hud_reset = true;
                        }
                        if ui.button("-").clicked() {
                            hud_zoom_step = -0.2;
                        }
                        if ui.button("+").clicked() {
                            hud_zoom_step = 0.25;
                        }
                    });
                });
            let center_world = (rect.center() - rect.min - self.graph.pan) / self.graph.zoom;
            if hud_fit {
                self.graph.fitted_for = None;
            } else if hud_reset {
                self.graph.zoom = 1.0;
                self.graph.pan = rect.center() - rect.min - center_world * self.graph.zoom;
            } else if hud_zoom_step != 0.0 {
                self.graph.zoom = (self.graph.zoom * (1.0 + hud_zoom_step)).clamp(0.15, 2.5);
                self.graph.pan = rect.center() - rect.min - center_world * self.graph.zoom;
            }
        }
        // Click-to-select node (syncs HIR/ASM). Guarded by the
        // minimap hit-test resolved earlier (v12.2 #6).
        let node_at_pointer: Option<(BlockId, Option<u64>)> = hovered_block.and_then(|b| {
            layout
                .nodes
                .iter()
                .find(|n| n.block == b)
                .map(|n| (n.block, n.addr))
        });
        if (resp.clicked() || resp.double_clicked())
            && !pointer_in_minimap
            && let Some((block, addr)) = node_at_pointer
        {
            self.graph.selected_block = Some(block);
            if let Some(addr) = addr {
                self.sync_from_addr(addr);
            }
            if resp.double_clicked() {
                // Double-click: jump to ASM+HIR at the block (v12.3 #2).
                self.set_view_mode(ViewMode::AsmHir);
            }
        }
        // Right-click menus (v12.3 #2): node menu when over a node,
        // canvas menu otherwise. Consumes `resp` last.
        {
            let actions: Arc<Mutex<Vec<GraphAction>>> = Arc::new(Mutex::new(Vec::new()));
            let actions_c = actions.clone();
            let node_c = node_at_pointer;
            let cursor = if hovered_block.is_some() {
                egui::CursorIcon::PointingHand
            } else {
                egui::CursorIcon::Grab
            };
            let show_hir = self.graph_show_hir;
            resp.on_hover_cursor(cursor).context_menu(move |ui| {
                // Plan v13 #3: single HIR side-panel toggle, present in
                // BOTH the node menu and the canvas menu.
                let hir_label = if show_hir {
                    "Hide HIR Side Panel"
                } else {
                    "Show HIR Side Panel"
                };
                if ui.button(hir_label).clicked() {
                    actions_c.lock().unwrap().push(GraphAction::ToggleHir);
                    ui.close_menu();
                }
                if let Some((block, addr)) = node_c {
                    if ui.button("Select & Sync ASM/HIR").clicked() {
                        actions_c
                            .lock()
                            .unwrap()
                            .push(GraphAction::Select(block, addr));
                        ui.close_menu();
                    }
                    if ui.button("Switch to ASM at Block").clicked() {
                        actions_c
                            .lock()
                            .unwrap()
                            .push(GraphAction::GoAsm(block, addr));
                        ui.close_menu();
                    }
                    if let Some(a) = addr {
                        if ui.button("Add Comment (;)").clicked() {
                            actions_c.lock().unwrap().push(GraphAction::Comment(fid, a));
                            ui.close_menu();
                        }
                        if ui.button("Copy Block Address").clicked() {
                            ui.ctx().copy_text(format!("{a:#x}"));
                            ui.close_menu();
                        }
                    }
                } else {
                    if ui.button("Fit Graph (F)").clicked() {
                        actions_c.lock().unwrap().push(GraphAction::Fit);
                        ui.close_menu();
                    }
                    if ui.button("Reset Zoom (100%)").clicked() {
                        actions_c.lock().unwrap().push(GraphAction::ResetZoom);
                        ui.close_menu();
                    }
                    if ui.button("ASM + HIR (Space)").clicked() {
                        actions_c.lock().unwrap().push(GraphAction::ModeAsmHir);
                        ui.close_menu();
                    }
                    // (Plan v13 #3: the redundant "Graph + HIR"/"Full Graph"
                    // entries are gone — the toggle above replaces both.)
                }
            });
            if let Ok(pending) = actions.lock() {
                for act in pending.iter() {
                    match act {
                        GraphAction::Select(block, addr) => {
                            self.graph.selected_block = Some(*block);
                            if let Some(a) = addr {
                                self.sync_from_addr(*a);
                            }
                        }
                        GraphAction::GoAsm(block, addr) => {
                            self.graph.selected_block = Some(*block);
                            if let Some(a) = addr {
                                self.sync_from_addr(*a);
                            }
                            self.set_view_mode(ViewMode::AsmHir);
                        }
                        GraphAction::Comment(f, a) => {
                            self.comment_popup = Some(CommentPopup {
                                func: *f,
                                addr: *a,
                                text: self
                                    .session
                                    .overlay()
                                    .comment(*f, *a)
                                    .unwrap_or("")
                                    .to_owned(),
                            });
                        }
                        GraphAction::Fit => self.graph.fitted_for = None,
                        GraphAction::ResetZoom => {
                            let center_world =
                                (rect.center() - rect.min - self.graph.pan) / self.graph.zoom;
                            self.graph.zoom = 1.0;
                            self.graph.pan =
                                rect.center() - rect.min - center_world * self.graph.zoom;
                        }
                        GraphAction::ModeAsmHir => self.set_view_mode(ViewMode::AsmHir),
                        GraphAction::ToggleHir => {
                            self.graph_show_hir = !self.graph_show_hir;
                            self.set_view_mode(crate::app::graph_mode_for_show_hir(
                                self.graph_show_hir,
                            ));
                        }
                    }
                }
            }
        }
        let _ = view;
    }
}

fn is_word_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
}

/// Split an operand string into alternating word / punctuation runs so
/// register tokens can be tinted individually.
fn tokenize_asm(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let word = bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$';
        let mut j = i + 1;
        while j < bytes.len()
            && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_' || bytes[j] == b'$') == word
        {
            j += 1;
        }
        out.push(&s[i..j]);
        i = j;
    }
    out
}

fn split_mnemonic(text: &str) -> (&str, &str) {
    let t = text.trim();
    match t.find(char::is_whitespace) {
        Some(i) => (&t[..i], t[i..].trim()),
        None => (t, ""),
    }
}

pub(crate) fn parse_branch_target(line: &fruitter_session::cache::AsmLine) -> Option<FuncId> {
    let m = line.mnemonic.to_ascii_lowercase();
    if !(m == "bl" || m == "b" || m.starts_with('b')) {
        return None;
    }
    let pos = line.op_str.find("#0x")?;
    let hex: String = line.op_str[pos + 3..]
        .chars()
        .take_while(|c| c.is_ascii_hexdigit())
        .collect();
    u64::from_str_radix(&hex, 16).ok().map(FuncId::new)
}

/// Plan v13 #4: `[pp+0x…]` pool offset mentioned in an ASM line text
/// (`ldr x0, [x27, #0x20] ; r0 = [pp+0x20] …`), for ASM-context xrefs.
pub(crate) fn parse_pp_offset(text: &str) -> Option<fruitter_core::ids::PoolIdx> {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i + 4 <= bytes.len() {
        if &bytes[i..i + 4] == b"[pp+" {
            let rest = &text[i + 4..];
            let end = rest.find(']')?;
            let hex = rest[..end]
                .trim()
                .trim_start_matches("0x")
                .trim_start_matches("0X");
            if let Ok(v) = u32::from_str_radix(hex, 16) {
                return Some(fruitter_core::ids::PoolIdx::new(v));
            }
            return None;
        }
        i += 1;
    }
    None
}

/// Render one HIR line (plan v13 #1/#5): every segment is a plain
/// non-selectable label with NO `Sense::click()` — the caller's
/// whole-row hit layer is the single owner of click / double-click /
/// hover / context-menu. Spans only record their rects (plus token
/// text) so the caller can resolve the span under the pointer
/// geometrically. Overlapping/out-of-order spans are skipped
/// defensively (`if s < cursor { continue; }`).
fn render_hir_line(
    ui: &mut egui::Ui,
    app: &FruitterApp,
    text: &str,
    spans: &[fruitter_emit::InteractiveSpan],
    span_rects: &mut Vec<(Rect, SpanTarget, String)>,
) {
    let seg_label = |ui: &mut egui::Ui, rt: RichText| -> egui::Response {
        ui.add(egui::Label::new(rt).selectable(false))
    };
    if spans.is_empty() {
        let _ = seg_label(ui, RichText::new(text.to_owned()).monospace());
        return;
    }
    let mut cursor = 0usize;
    for span in spans {
        let (s, e) = (span.byte_range.start, span.byte_range.end);
        if s < cursor {
            continue;
        }
        if s > cursor && cursor < text.len() {
            let _ = seg_label(
                ui,
                RichText::new(&text[cursor..s.min(text.len())]).monospace(),
            );
        }
        if e <= text.len() && s < e {
            let seg = &text[s..e];
            let color = span_color(app, &span.target);
            let mut rt = RichText::new(seg.to_owned()).monospace().color(color);
            if app.highlight.as_ref() == Some(&span.target) {
                rt = rt.background_color(theme::HIGHLIGHT_TOKEN);
            }
            let resp = seg_label(ui, rt);
            span_rects.push((resp.rect, span.target.clone(), seg.to_owned()));
        }
        cursor = e.max(cursor);
    }
    if cursor < text.len() {
        let _ = seg_label(ui, RichText::new(&text[cursor..]).monospace());
    }
}

fn span_color(app: &FruitterApp, target: &SpanTarget) -> Color32 {
    match target {
        SpanTarget::Func(id) => {
            if app.session.overlay().funcs.contains_key(id) {
                theme::USER_RENAMED
            } else {
                Color32::from_rgb(0xff, 0xd3, 0x3d)
            }
        }
        SpanTarget::Class(_) => Color32::from_rgb(0x79, 0xc8, 0xff),
        SpanTarget::Field(_, _) => Color32::from_rgb(0xa5, 0xd6, 0xa7),
        SpanTarget::Local(_) => theme::REGISTER,
        SpanTarget::Pool(_) => theme::STRING_LIT,
        SpanTarget::Selector(_) => theme::EDGE_BACK,
        SpanTarget::Op(_) => Color32::from_rgb(0xff, 0xa6, 0x57),
        SpanTarget::Block(_) | SpanTarget::Addr(_) => theme::ADDR,
    }
}

/// Explain a call-like non-call token in the HIR (`sbfiz(v12, 1)`,
/// `smiTag(v4)`, …) so it reads as an ARM64 instruction / compiler
/// pseudo-op rather than an unresolved function.
fn op_kind_and_description(op: &str) -> (&'static str, &'static str) {
    let pseudo = match op {
        "phi" => Some("SSA merge pseudo-instruction"),
        "smiTag" => Some("compiler pseudo-op: small-integer tag (`(x << 1) | 1`)"),
        "smiUntag" => Some("compiler pseudo-op: small-integer untag (`x >> 1`)"),
        "box" | "boxDouble" => Some("compiler pseudo-op: box a primitive into a heap number"),
        "unbox" | "unboxDouble" => Some("compiler pseudo-op: unbox a heap number to a primitive"),
        "decompress" => Some("compiler pseudo-op: decompress a tagged pointer"),
        _ => None,
    };
    if let Some(desc) = pseudo {
        return ("pseudo-op", desc);
    }
    let desc = match op {
        "sbfiz" | "sbfm" => "signed bitfield insert / move",
        "ubfiz" | "ubfm" => "unsigned bitfield insert / move",
        "sbfx" => "signed bitfield extract",
        "ubfx" => "unsigned bitfield extract",
        "bfi" => "bitfield insert",
        "bfxil" => "bitfield extract and insert low",
        "movk" => "move wide with keep",
        "movz" => "move wide with zero",
        "movn" => "move wide with NOT",
        "madd" => "multiply-add",
        "msub" | "mneg" => "multiply-subtract / negate",
        "csel" => "conditional select",
        "csinc" => "conditional select increment",
        "csinv" => "conditional select invert",
        "csneg" => "conditional select negate",
        "fcmp" => "floating-point compare",
        "fcsel" => "floating-point conditional select",
        "fmul" => "floating-point multiply",
        "fadd" => "floating-point add",
        "fsub" => "floating-point subtract",
        "fdiv" => "floating-point divide",
        "fneg" => "floating-point negate",
        "fabs" => "floating-point absolute value",
        "fsqrt" => "floating-point square root",
        "scvtf" | "ucvtf" => "signed/unsigned integer to float convert",
        "fcvtzs" | "fcvtzu" => "float to signed/unsigned integer convert",
        "fcvt" => "float precision convert",
        "extr" => "extract bits from a register pair",
        "neg" => "negate",
        "mvn" => "bitwise NOT",
        "bic" => "bit clear",
        "orn" => "bitwise OR NOT",
        "eon" => "bitwise XOR NOT",
        "sdiv" | "udiv" => "signed/unsigned divide",
        "lsl" => "logical shift left",
        "lsr" => "logical shift right",
        "asr" => "arithmetic shift right",
        "rbit" => "reverse bits",
        "rev" | "rev16" | "rev32" => "reverse bytes",
        "clz" => "count leading zeros",
        "cls" => "count leading sign bits",
        "ccmp" => "conditional compare",
        _ => "ARM64 arithmetic / bitfield operation",
    };
    ("ARM64 instruction", desc)
}

fn op_tooltip(op: &str) -> String {
    let (kind, desc) = op_kind_and_description(op);
    format!("{op} — {kind} ({desc})\nNot a function call · no call xrefs")
}

fn span_tooltip(app: &FruitterApp, target: &SpanTarget) -> String {
    let head = match target {
        SpanTarget::Func(id) => format!(
            "{} ({:#x}) [{}]",
            app.session.func_display_name(*id),
            id.get(),
            app.session.func_provenance(*id)
        ),
        SpanTarget::Class(id) => format!(
            "class {}",
            app.session
                .model()
                .and_then(|m| m.classes.get(id).map(|c| c.name.clone()))
                .unwrap_or_default()
        ),
        SpanTarget::Field(Some(cid), off) => format!("field of class {cid} @ offset {off:#x}"),
        SpanTarget::Field(None, off) => format!(
            "field @ offset {off:#x} (receiver class unresolved — click/double-click for field xrefs)"
        ),
        SpanTarget::Local(v) => format!("local v{}", v.get()),
        SpanTarget::Pool(p) => app
            .session
            .model()
            .and_then(|m| m.pool.get(p).map(|e| format!("{e:?}")))
            .unwrap_or_else(|| format!("pool {:#x}", p.get())),
        SpanTarget::Block(b) => format!("basic block B{}", b.get()),
        SpanTarget::Addr(a) => format!("{a:#x}"),
        SpanTarget::Selector(sel) => format!("selector {sel}"),
        SpanTarget::Op(op) => op_tooltip(op),
    };
    // Plan v13 #1: rich tooltip for navigable spans.
    if crate::app::span_navigable(target) {
        format!("{head}\nDouble-click: jump · X: xrefs · N: rename")
    } else {
        head
    }
}

/// Draw one ASM line inside a graph node with the same tints as the
/// ASM list (mnemonic + Dart fixed registers), advancing segment by
/// segment so colors align. Sizes arrive pre-scaled by zoom.
fn draw_node_asm_line(painter: &egui::Painter, pos: Pos2, line: &str, font_size: f32, _zoom: f32) {
    let font = FontId::monospace(font_size);
    let default = Color32::from_rgb(0xe6, 0xed, 0xf3);
    let mut x = pos.x;
    let draw_seg = |text: &str, color: Color32, x: &mut f32| {
        if text.is_empty() {
            return;
        }
        let galley = painter.layout_no_wrap(text.to_owned(), font.clone(), color);
        *x += galley.size().x;
        painter.add(egui::Shape::galley(
            Pos2::new(*x - galley.size().x, pos.y),
            galley,
            color,
        ));
    };
    let (mnem, rest) = split_mnemonic(line);
    if mnem.is_empty() {
        draw_seg(line, default, &mut x);
        return;
    }
    draw_seg(mnem, theme::mnemonic_color(mnem), &mut x);
    if !rest.is_empty() {
        let (operands, comment) = match rest.find(';') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        // operands keep their leading spacing via the split point:
        // rest was trimmed, so re-add a single space before operands.
        draw_seg(" ", default, &mut x);
        for seg in tokenize_asm(operands) {
            let color = if is_word_token(seg) {
                theme::dart_register_color(seg).unwrap_or(default)
            } else {
                default
            };
            draw_seg(seg, color, &mut x);
        }
        if !comment.is_empty() {
            draw_seg(comment, theme::COMMENT, &mut x);
        }
    }
}

fn draw_dashed(painter: &egui::Painter, pts: &[Pos2], color: Color32, width: f32) {
    for w in pts.windows(2) {
        let (a, b) = (w[0], w[1]);
        let len = (b - a).length();
        if len == 0.0 {
            continue;
        }
        let dir = (b - a) / len;
        let mut d = 0.0f32;
        while d < len {
            let end = (d + 6.0).min(len);
            painter.line_segment([a + dir * d, a + dir * end], Stroke::new(width, color));
            d += 11.0;
        }
    }
}

fn draw_arrowhead(painter: &egui::Painter, from: Pos2, to: Pos2, color: Color32) {
    let dir = to - from;
    if dir.length_sq() == 0.0 {
        return;
    }
    let dir = dir.normalized();
    let perp = Vec2::new(-dir.y, dir.x);
    let tip = to;
    let base = tip - dir * 8.0;
    painter.add(egui::Shape::convex_polygon(
        vec![tip, base + perp * 3.0, base - perp * 3.0],
        color,
        Stroke::NONE,
    ));
}

fn draw_minimap(
    painter: &egui::Painter,
    rect: Rect,
    layout: &fruitter_session::GraphLayout,
    visible_world: Rect,
) -> Option<(Pos2, f32, f32)> {
    if layout.width <= 0.0 || layout.height <= 0.0 {
        return None;
    }
    let mw = MINIMAP_W;
    let mh = MINIMAP_H;
    let map_rect = minimap_rect(rect);
    let origin = map_rect.min;
    painter.rect_filled(
        map_rect,
        4.0,
        Color32::from_rgba_unmultiplied(13, 17, 23, 200),
    );
    painter.rect_stroke(
        map_rect,
        4.0,
        Stroke::new(1.0_f32, Color32::from_rgb(0x30, 0x36, 0x3d)),
    );
    let sx = mw / layout.width as f32;
    let sy = mh / layout.height as f32;
    for n in &layout.nodes {
        let r = Rect::from_min_size(
            origin + Vec2::new(n.x as f32 * sx, n.y as f32 * sy),
            Vec2::new((n.w as f32 * sx).max(2.0), (n.h as f32 * sy).max(2.0)),
        );
        painter.rect_filled(r, 1.0, Color32::from_rgb(0x58, 0xa6, 0xff));
    }
    let vp = Rect::from_min_max(
        origin + Vec2::new(visible_world.min.x * sx, visible_world.min.y * sy),
        origin + Vec2::new(visible_world.max.x * sx, visible_world.max.y * sy),
    );
    painter.rect_stroke(
        vp.intersect(map_rect),
        0.0,
        Stroke::new(1.5_f32, theme::EDGE_HANDLER),
    );
    let _ = BlockId::new(0);
    Some((origin, sx, sy))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Plan v13 #2: splitter ratio clamps to its range, and a
    /// double-click reset restores the documented default.
    #[test]
    fn split_ratio_clamps_and_resets() {
        assert_eq!(
            clamp_split_ratio(
                0.5,
                DEFAULT_CODE_SPLIT_RATIO,
                CODE_SPLIT_MIN,
                CODE_SPLIT_MAX
            ),
            0.5
        );
        assert_eq!(
            clamp_split_ratio(
                -1.0,
                DEFAULT_CODE_SPLIT_RATIO,
                CODE_SPLIT_MIN,
                CODE_SPLIT_MAX
            ),
            CODE_SPLIT_MIN
        );
        assert_eq!(
            clamp_split_ratio(
                9.0,
                DEFAULT_CODE_SPLIT_RATIO,
                CODE_SPLIT_MIN,
                CODE_SPLIT_MAX
            ),
            CODE_SPLIT_MAX
        );
        assert_eq!(
            clamp_split_ratio(
                0.01,
                DEFAULT_GRAPH_SPLIT_RATIO,
                GRAPH_SPLIT_MIN,
                GRAPH_SPLIT_MAX
            ),
            GRAPH_SPLIT_MIN
        );
        // Dragging past either edge saturates instead of collapsing a pane.
        assert_eq!(
            clamp_split_ratio(
                0.0,
                DEFAULT_GRAPH_SPLIT_RATIO,
                GRAPH_SPLIT_MIN,
                GRAPH_SPLIT_MAX
            ),
            GRAPH_SPLIT_MIN
        );
        assert_eq!(
            clamp_split_ratio(
                1.0,
                DEFAULT_GRAPH_SPLIT_RATIO,
                GRAPH_SPLIT_MIN,
                GRAPH_SPLIT_MAX
            ),
            GRAPH_SPLIT_MAX
        );
        // Double-click reset target (what `horizontal_resizable_split`
        // assigns on `splitter.double_clicked()`).
        let mut ratio = clamp_split_ratio(
            0.3,
            DEFAULT_CODE_SPLIT_RATIO,
            CODE_SPLIT_MIN,
            CODE_SPLIT_MAX,
        );
        assert_eq!(ratio, 0.3);
        ratio = DEFAULT_CODE_SPLIT_RATIO;
        assert_eq!(ratio, 0.50);
        let mut gratio = clamp_split_ratio(
            0.3,
            DEFAULT_GRAPH_SPLIT_RATIO,
            GRAPH_SPLIT_MIN,
            GRAPH_SPLIT_MAX,
        );
        assert_eq!(gratio, 0.3);
        gratio = DEFAULT_GRAPH_SPLIT_RATIO;
        assert_eq!(gratio, 0.62);
        // NaN (degenerate rect) falls back to the default, never propagates.
        assert_eq!(
            clamp_split_ratio(
                f32::NAN,
                DEFAULT_CODE_SPLIT_RATIO,
                CODE_SPLIT_MIN,
                CODE_SPLIT_MAX
            ),
            DEFAULT_CODE_SPLIT_RATIO
        );
    }

    /// Regression for the bottom-of-scroll bounce: `show_rows` realizes
    /// rows at `row_h` pitch, so `ui.horizontal` must not reserve egui's
    /// default 18 px `interact_size.y`. Runs the same virtualized
    /// ASM/HIR row layout headlessly and scrolls each pane to the bottom.
    fn run_scroll_bottom_probe(pointer_x: f32) -> (f32, f32) {
        let ctx = egui::Context::default();
        let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(400.0, 320.0));
        let row_h = 13.96875_f32;
        let pitch = row_h + 3.0;
        let mut max_drift = 0.0_f32;
        let mut target_height_min = f32::INFINITY;
        let mut target_height_max = f32::NEG_INFINITY;
        for frame in 0..220 {
            let mut raw = egui::RawInput {
                screen_rect: Some(screen),
                time: Some(frame as f64 * 0.016),
                predicted_dt: 0.016,
                ..Default::default()
            };
            raw.events
                .push(egui::Event::PointerMoved(Pos2::new(pointer_x, 150.0)));
            if (2..170).contains(&frame) {
                raw.events.push(egui::Event::MouseWheel {
                    unit: egui::MouseWheelUnit::Point,
                    delta: Vec2::new(0.0, -120.0),
                    modifiers: egui::Modifiers::NONE,
                });
            }
            let mut asm_height = 0.0_f32;
            let mut hir_height = 0.0_f32;
            let _output = ctx.run(raw, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    ui.vertical(|ui| {
                        ui.allocate_new_ui(
                            egui::UiBuilder::new().max_rect(Rect::from_min_size(
                                Pos2::new(10.0, 10.0),
                                Vec2::new(180.0, 290.0),
                            )),
                            |ui| {
                                ui.label("ARM64 ASM");
                                let mut drift = 0.0_f32;
                                let out = egui::ScrollArea::both()
                                    .id_salt("asm_scroll")
                                    .auto_shrink([false, false])
                                    .max_height(ui.available_height())
                                    .show_rows(ui, row_h, 1000, |ui, rows| {
                                        ui.spacing_mut().interact_size.y = row_h;
                                        for idx in rows {
                                            let row_rect = Rect::from_min_size(
                                                ui.cursor().min,
                                                Vec2::new(ui.available_width(), row_h),
                                            );
                                            let prev = ui.clip_rect();
                                            ui.set_clip_rect(prev.intersect(row_rect));
                                            ui.horizontal(|ui| {
                                                ui.spacing_mut().item_spacing.x = 0.0;
                                                for tok in
                                                    ["0x1000", " ", "ldr", " ", "x0, ", "[x1, #8]"]
                                                {
                                                    let rt = egui::RichText::new(tok).monospace();
                                                    ui.add(egui::Label::new(rt).selectable(false));
                                                }
                                            });
                                            ui.set_clip_rect(prev);
                                            let after = ui.cursor().min.y - row_rect.min.y;
                                            drift = drift.max((after - pitch).abs());
                                            let content_right =
                                                ui.min_rect().max.x.max(row_rect.max.x);
                                            let hit_rect = Rect::from_min_max(
                                                row_rect.min,
                                                Pos2::new(content_right, row_rect.max.y),
                                            );
                                            let _hit = ui.interact(
                                                hit_rect,
                                                ui.make_persistent_id(("asm_row", idx)),
                                                Sense::click(),
                                            );
                                        }
                                    });
                                asm_height = out.content_size.y;
                                max_drift = max_drift.max(drift);
                            },
                        );
                        ui.allocate_new_ui(
                            egui::UiBuilder::new().max_rect(Rect::from_min_size(
                                Pos2::new(210.0, 10.0),
                                Vec2::new(180.0, 290.0),
                            )),
                            |ui| {
                                ui.label("HIR");
                                let mut drift = 0.0_f32;
                                let out = egui::ScrollArea::both()
                                    .id_salt("hir_scroll")
                                    .auto_shrink([false, false])
                                    .max_height(ui.available_height())
                                    .show_rows(ui, row_h, 1000, |ui, rows| {
                                        ui.spacing_mut().interact_size.y = row_h;
                                        for idx in rows {
                                            let row_rect = Rect::from_min_size(
                                                ui.cursor().min,
                                                Vec2::new(ui.available_width(), row_h),
                                            );
                                            let prev = ui.clip_rect();
                                            ui.set_clip_rect(prev.intersect(row_rect));
                                            ui.horizontal(|ui| {
                                                ui.spacing_mut().item_spacing.x = 0.0;
                                                let rt = egui::RichText::new(format!(
                                                    "final v{idx} = foo(v{});",
                                                    idx + 1
                                                ))
                                                .monospace();
                                                ui.add(egui::Label::new(rt).selectable(false));
                                            });
                                            ui.set_clip_rect(prev);
                                            let after = ui.cursor().min.y - row_rect.min.y;
                                            drift = drift.max((after - pitch).abs());
                                            let hit_rect = Rect::from_min_max(
                                                row_rect.min,
                                                Pos2::new(
                                                    ui.min_rect().max.x.max(row_rect.max.x),
                                                    row_rect.max.y,
                                                ),
                                            );
                                            let _hit = ui.interact(
                                                hit_rect,
                                                ui.make_persistent_id(("hir_row", idx)),
                                                Sense::click(),
                                            );
                                        }
                                    });
                                hir_height = out.content_size.y;
                                max_drift = max_drift.max(drift);
                            },
                        );
                    });
                });
            });
            let measured = if pointer_x < 200.0 {
                asm_height
            } else {
                hir_height
            };
            target_height_min = target_height_min.min(measured);
            target_height_max = target_height_max.max(measured);
        }
        (max_drift, target_height_max - target_height_min)
    }

    #[test]
    fn scroll_bottom_has_no_row_drift_or_content_jump() {
        for x in [100.0_f32, 300.0] {
            let (max_drift, height_spread) = run_scroll_bottom_probe(x);
            assert!(
                max_drift < 0.5,
                "realized row drifted from virtualized pitch at x={x}: {max_drift:.2}px"
            );
            assert!(
                height_spread < 2.0,
                "content height jumped at scroll bottom at x={x}: {height_spread:.2}px"
            );
        }
    }

    /// Plan v13 #4: `[pp+0x…]` offsets parse out of ASM line text.
    #[test]
    fn parse_pp_offset_finds_pool_refs() {
        assert_eq!(
            parse_pp_offset("ldr x0, [x27, #0x20]  ; r0 = [pp+0x20] \"hi\""),
            Some(fruitter_core::ids::PoolIdx::new(0x20))
        );
        assert_eq!(parse_pp_offset("mov w0, #1"), None);
        assert_eq!(parse_pp_offset("[pp+0xZZ]"), None);
    }

    #[test]
    fn call_like_op_tooltip_explains_it_is_not_a_call() {
        let sbfiz = op_tooltip("sbfiz");
        assert!(sbfiz.contains("sbfiz"), "{sbfiz}");
        assert!(sbfiz.contains("ARM64 instruction"), "{sbfiz}");
        assert!(sbfiz.contains("Not a function call"), "{sbfiz}");
        assert!(sbfiz.contains("bitfield"), "{sbfiz}");
        let pseudo = op_tooltip("smiTag");
        assert!(pseudo.contains("pseudo-op"), "{pseudo}");
        assert!(pseudo.contains("Not a function call"), "{pseudo}");
    }
}
