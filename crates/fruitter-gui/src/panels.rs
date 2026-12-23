//! Dock tab panels: Functions, Strings, Bookmarks, Xrefs, Console and
//! the Ghidra-style Search Results table (Plan v12 Phase 2, v12.3
//! #1/#2/#4/#5/#7). Lists are virtualized (`show_rows`) so 155k-row
//! corpora scroll without jank; every row clips to
//! `prev_clip.intersect(row_rect)` so scrolled-off rows can never
//! paint over the navbar/tab bar/statusbar (v12.3 #1).

use crate::app::{FruitterApp, FuncRow, RenameTarget, SearchSort, SearchSortCol, Tab, XrefTarget};
use crate::theme;
use egui::{Color32, RichText};
use fruitter_core::ids::{ClassId, FuncId, PoolIdx};
use fruitter_core::snapshot::PoolEntry;
use fruitter_session::{HitKind, SearchHit};
use std::sync::{Arc, Mutex};

pub(crate) const SEARCH_COL_TYPE_W: f32 = 70.0;
pub(crate) const SEARCH_COL_ADDR_W: f32 = 118.0;
pub(crate) const SEARCH_COL_DETAIL_W: f32 = 160.0;
/// Fixed width consumed by Type + Address + Detail columns plus the
/// three `│` separators and inter-widget spacing.
pub(crate) const SEARCH_COLS_OVERHEAD: f32 = 384.0;

pub(crate) fn search_name_col_width(total_w: f32) -> f32 {
    (total_w - SEARCH_COLS_OVERHEAD).max(60.0)
}

/// Search rows allocate a fixed 20px height, so their pitch
/// (20 + spacing) matches `show_rows` by construction. Functions /
/// Strings rows instead measure the real Body text height (see
/// `row_metrics` in code.rs): a hardcoded sans height that disagrees
/// with the label height makes deep-scroll positions drift.
pub(crate) const SEARCH_ROW_H: f32 = 20.0;
/// Pool indices at/above this are supplementary heap strings, not
/// ObjectPool slots (v12.3 #4).
pub(crate) const HEAP_POOL_BASE: u64 = 0x4000_0000;

/// Escape control characters so a pool string always renders as one
/// clean line: `\n`/`\r`/`\t`/`\0` get letter escapes, other controls
/// become `\xNN`. Long results are cut to `max_chars` chars plus `…`.
pub(crate) fn sanitize_string_preview(s: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            c if c.is_control() => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            c => out.push(c),
        }
    }
    if out.chars().count() > max_chars {
        let cut: String = out.chars().take(max_chars).collect();
        format!("{cut}…")
    } else {
        out
    }
}

/// True when at least 80% of the characters are printable (binary
/// pool junk falls below that).
pub(crate) fn is_mostly_printable(s: &str) -> bool {
    let total = s.chars().count();
    if total == 0 {
        return false;
    }
    let printable = s
        .chars()
        .filter(|c| !c.is_control() && *c != '\u{fffd}')
        .count();
    printable as f64 / total as f64 >= 0.8
}

/// Split a display name into an optional dim `ClassName.` prefix and
/// the method part for Flat list rendering (v12.3 #5). Dart VM default
/// constructors are named `"ClassName."` — those render as
/// `ClassName.new`. User renames are shown verbatim (no prefix, no
/// rewriting).
pub(crate) fn func_flat_parts(
    class_name: &str,
    display: &str,
    user_renamed: bool,
) -> (Option<String>, String) {
    if user_renamed {
        return (None, display.to_owned());
    }
    if !class_name.is_empty() && display == format!("{class_name}.") {
        return (Some(class_name.to_owned()), "new".to_owned());
    }
    if !class_name.is_empty() && !display.starts_with(&format!("{class_name}.")) {
        return (Some(class_name.to_owned()), display.to_owned());
    }
    if class_name.is_empty()
        && display.len() > 1
        && display.ends_with('.')
        && !display[..display.len() - 1].contains('.')
    {
        // Bare `"UnsupportedError."` form without class metadata.
        return (None, format!("{display}new"));
    }
    (None, display.to_owned())
}

/// Short badge label for a search hit kind (Search Results `Type`).
pub(crate) fn search_kind_label(kind: HitKind) -> &'static str {
    match kind {
        HitKind::Function => "Func",
        HitKind::String => "String",
        HitKind::Class => "Class",
        HitKind::Field => "Field",
        HitKind::Selector => "Selector",
        HitKind::Address => "Addr",
    }
}

fn search_kind_color(kind: HitKind) -> Color32 {
    match kind {
        HitKind::Function => Color32::from_rgb(0xff, 0xd3, 0x3d),
        HitKind::String => theme::STRING_LIT,
        HitKind::Class => theme::ACCENT,
        HitKind::Field => Color32::from_rgb(0xa5, 0xd6, 0xa7),
        HitKind::Selector => theme::EDGE_BACK,
        HitKind::Address => theme::MNEMONIC_BRANCH,
    }
}

/// Address/pool column text for a search hit (v12.3 #7).
pub(crate) fn search_hit_address(hit: &SearchHit) -> String {
    match hit.kind {
        HitKind::Function | HitKind::Address => format!("{:#x}", hit.id),
        HitKind::String => {
            if hit.id >= HEAP_POOL_BASE {
                format!("heap:{:#x}", hit.id)
            } else {
                format!("pp+{:#x}", hit.id)
            }
        }
        HitKind::Class => format!("class {}", hit.id),
        HitKind::Field => format!("{:#x}", hit.id),
        HitKind::Selector => "—".to_owned(),
    }
}

/// Name/value column text: functions gain their `ClassName.` context
/// (and `.new` constructors), strings are sanitized to one line.
pub(crate) fn search_hit_display(hit: &SearchHit) -> String {
    match hit.kind {
        HitKind::Function => {
            let (prefix, method) = func_flat_parts(&hit.class_name, &hit.display, false);
            match prefix {
                Some(p) => format!("{p}.{method}"),
                None => method,
            }
        }
        HitKind::String => sanitize_string_preview(&hit.display, 120),
        _ => hit.display.clone(),
    }
}

/// Split `text` into `(segment, is_match)` runs highlighting every
/// occurrence of `query` (char-wise, safer than byte offsets from a
/// lowercased copy for non-ASCII names).
pub(crate) fn highlight_parts(
    text: &str,
    query: &str,
    case_sensitive: bool,
) -> Vec<(String, bool)> {
    let text_chars: Vec<char> = text.chars().collect();
    let query_chars: Vec<char> = query.chars().collect();
    if query_chars.is_empty() || text_chars.is_empty() || query_chars.len() > text_chars.len() {
        return vec![(text.to_owned(), false)];
    }
    let char_eq = |a: char, b: char| -> bool {
        if case_sensitive {
            a == b
        } else {
            a.to_lowercase().eq(b.to_lowercase())
        }
    };
    let mut out: Vec<(String, bool)> = Vec::new();
    let mut plain_start = 0usize;
    let mut i = 0usize;
    while i + query_chars.len() <= text_chars.len() {
        if (0..query_chars.len()).all(|k| char_eq(text_chars[i + k], query_chars[k])) {
            if i > plain_start {
                out.push((text_chars[plain_start..i].iter().collect(), false));
            }
            out.push((text_chars[i..i + query_chars.len()].iter().collect(), true));
            i += query_chars.len();
            plain_start = i;
        } else {
            i += 1;
        }
    }
    if plain_start < text_chars.len() {
        out.push((text_chars[plain_start..].iter().collect(), false));
    }
    if out.is_empty() {
        out.push((text.to_owned(), false));
    }
    out
}

/// Strip a `f:`/`s:`/`c:`/`d:`/`a:` query prefix, returning the bare
/// fragment used for match highlighting.
pub(crate) fn strip_search_prefix(query: &str) -> &str {
    let q = query.trim();
    for prefix in ["f:", "s:", "c:", "d:", "a:"] {
        if q.len() >= prefix.len() && q[..prefix.len()].eq_ignore_ascii_case(prefix) {
            return q[prefix.len()..].trim();
        }
    }
    q
}

/// Sort Search Results rows by the active column/direction.
pub(crate) fn sort_search_hits(hits: &mut [SearchHit], sort: SearchSort) {
    hits.sort_by(|a, b| {
        let ord = match sort.col {
            SearchSortCol::Kind => search_kind_label(a.kind)
                .cmp(search_kind_label(b.kind))
                .then_with(|| a.id.cmp(&b.id)),
            SearchSortCol::Address => a.id.cmp(&b.id).then_with(|| a.display.cmp(&b.display)),
            SearchSortCol::Name => a
                .display
                .to_lowercase()
                .cmp(&b.display.to_lowercase())
                .then_with(|| a.id.cmp(&b.id)),
            SearchSortCol::Detail => a
                .detail
                .to_lowercase()
                .cmp(&b.detail.to_lowercase())
                .then_with(|| a.id.cmp(&b.id)),
        };
        if sort.asc { ord } else { ord.reverse() }
    });
}

fn pointer_over(ui: &egui::Ui, rect: egui::Rect) -> bool {
    ui.input(|i| i.pointer.interact_pos())
        .is_some_and(|p| rect.contains(p))
}

fn row_rect_at(ui: &egui::Ui, h: f32) -> egui::Rect {
    egui::Rect::from_min_size(ui.cursor().min, egui::Vec2::new(ui.available_width(), h))
}

enum FuncAction {
    Goto(FuncId),
    Rename(FuncId),
    Xrefs(FuncId),
    Bookmark(FuncId),
}

enum StrAction {
    Xrefs(PoolIdx),
    JumpFirst(PoolIdx),
}

impl FruitterApp {
    fn rebuild_func_list(&mut self) {
        let Some(model) = self.session.model() else {
            self.func_list.clear();
            return;
        };
        let q = self.func_filter.trim().to_lowercase();
        let overlay_rev = self.session.overlay().revision;
        let key = format!(
            "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            q,
            self.func_app_only,
            self.func_obf_only,
            self.func_user_only,
            self.func_deobf_only,
            self.func_tree,
            overlay_rev,
            self.session.deobf_revision(),
            self.session.binary_sha256(),
            model.functions.len()
        );
        if key == self.func_list_key {
            return;
        }
        self.func_list_key = key;

        let (app_only, obf_only, user_only, deobf_only) = (
            self.func_app_only,
            self.func_obf_only,
            self.func_user_only,
            self.func_deobf_only,
        );
        let resolved = self.session.resolved_funcs();
        let overlay_funcs = &self.session.overlay().funcs;
        let matches = |f: &fruitter_core::snapshot::FunctionInfo| -> bool {
            if app_only
                && (f.library_uri.starts_with("dart:")
                    || f.library_uri.starts_with("package:flutter")
                    || f.library_uri.is_empty())
            {
                return false;
            }
            let ann = resolved.get(&f.id);
            if obf_only && !ann.is_some_and(|a| a.is_obfuscated) {
                return false;
            }
            if user_only && !overlay_funcs.contains_key(&f.id) {
                return false;
            }
            if deobf_only
                && !ann.is_some_and(|a| {
                    a.resolved_name != a.raw_name && !overlay_funcs.contains_key(&f.id)
                })
            {
                return false;
            }
            if !q.is_empty() {
                let display = overlay_funcs
                    .get(&f.id)
                    .map(String::as_str)
                    .or_else(|| {
                        ann.filter(|a| a.resolved_name != a.raw_name)
                            .map(|a| a.resolved_name.as_str())
                    })
                    .unwrap_or(&f.raw_name);
                let hit = display.to_lowercase().contains(&q)
                    || f.raw_name.to_lowercase().contains(&q)
                    || f.class_name.to_lowercase().contains(&q)
                    || f.library_uri.to_lowercase().contains(&q)
                    || format!("{:#x}", f.addr).contains(&q);
                if !hit {
                    return false;
                }
            }
            true
        };
        let mut funcs: Vec<&fruitter_core::snapshot::FunctionInfo> = model
            .functions
            .values()
            .filter(|f| !f.is_stub && matches(f))
            .collect();
        let mut rows = Vec::new();
        if self.func_tree {
            funcs.sort_by(|a, b| {
                a.library_uri
                    .cmp(&b.library_uri)
                    .then_with(|| a.class_name.cmp(&b.class_name))
                    .then_with(|| a.addr.cmp(&b.addr))
            });
            // Group counts so headers never read as bare `" :: "` (v12.3 #5).
            let mut counts: std::collections::BTreeMap<(String, String), usize> =
                std::collections::BTreeMap::new();
            for f in &funcs {
                *counts
                    .entry((f.library_uri.clone(), f.class_name.clone()))
                    .or_default() += 1;
            }
            let mut last_group: Option<(String, String)> = None;
            for f in funcs {
                let group = (f.library_uri.clone(), f.class_name.clone());
                if last_group.as_ref() != Some(&group) {
                    let lib = if group.0.is_empty() {
                        "(stripped / anonymous)".to_owned()
                    } else {
                        group.0.clone()
                    };
                    let cls = if group.1.is_empty() {
                        "(stripped / anonymous)".to_owned()
                    } else {
                        group.1.clone()
                    };
                    let n = counts.get(&group).copied().unwrap_or(0);
                    rows.push(FuncRow::Header(format!("{lib} :: {cls} · {n} functions")));
                    last_group = Some(group);
                }
                rows.push(FuncRow::Func(f.id));
            }
        } else {
            funcs.sort_by_key(|f| f.addr);
            rows = funcs.iter().map(|f| FuncRow::Func(f.id)).collect();
        }
        self.func_list = rows;
    }

    pub(crate) fn functions_panel(&mut self, ui: &mut egui::Ui) {
        ui.vertical(|ui| {
            ui.horizontal(|ui| {
                ui.text_edit_singleline(&mut self.func_filter);
            });
            ui.horizontal(|ui| {
                if ui.selectable_label(!self.func_tree, "Flat").clicked() {
                    self.func_tree = false;
                }
                if ui
                    .selectable_label(self.func_tree, "Library/Class Tree")
                    .clicked()
                {
                    self.func_tree = true;
                }
            });
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(&mut self.func_app_only, "App only");
                ui.checkbox(&mut self.func_obf_only, "Obfuscated");
                ui.checkbox(&mut self.func_user_only, "User Renamed");
                ui.checkbox(&mut self.func_deobf_only, "Deobf Renamed");
            });
            self.rebuild_func_list();
            let total = self.func_list.len();
            ui.label(format!("{total} functions"));
            let mut goto: Option<FuncId> = None;
            let mut select: Option<FuncId> = None;
            let actions: Arc<Mutex<Vec<FuncAction>>> = Arc::new(Mutex::new(Vec::new()));
            let row_h = ui.text_style_height(&egui::TextStyle::Body);
            let tree = self.func_tree;
            egui::ScrollArea::vertical()
                .id_salt("functions")
                .auto_shrink([false, false])
                .max_height(ui.available_height())
                .show_rows(ui, row_h, total, |ui, rows| {
                    ui.spacing_mut().interact_size.y = row_h;
                    for row_idx in rows {
                        match &self.func_list[row_idx] {
                            FuncRow::Header(h) => {
                                let prev_clip = ui.clip_rect();
                                let row_rect = row_rect_at(ui, row_h);
                                ui.set_clip_rect(prev_clip.intersect(row_rect));
                                ui.label(RichText::new(h.clone()).strong().color(theme::ADDR));
                                ui.set_clip_rect(prev_clip);
                            }
                            FuncRow::Func(id) => {
                                let id = *id;
                                let name = self.session.func_display_name(id);
                                let prov = self.session.func_provenance(id);
                                let user = prov == "UserRenamed";
                                let active = self.active_func == Some(id);
                                let row_rect = row_rect_at(ui, row_h);
                                if active {
                                    ui.painter()
                                        .rect_filled(row_rect, 2.0, theme::SELECTION);
                                } else if pointer_over(ui, row_rect) {
                                    ui.painter()
                                        .rect_filled(row_rect, 2.0, theme::ROW_HOVER);
                                }
                                // Snapshot metadata for tooltip/context menu.
                                let (class_name, library_uri, raw_name, size) =
                                    self.session.func_info(id).map_or_else(
                                        || (String::new(), String::new(), String::new(), 0),
                                        |f| {
                                            (
                                                f.class_name.clone(),
                                                f.library_uri.clone(),
                                                f.raw_name.clone(),
                                                f.size,
                                            )
                                        },
                                    );
                                let (prefix, method) =
                                    func_flat_parts(&class_name, &name, user);
                                // Plan v14 #3: tooltip text is formatted
                                // lazily below, only when this row is
                                // actually hovered (was per-row per-frame).
                                let make_tooltip = |app: &FruitterApp| {
                                    let callers = app.session.xrefs().callers(id).len();
                                    let callees = app.session.xrefs().callees(id).len();
                                    format!(
                                        "{} :: {} :: {}\n{:#x} ({} bytes)\n{}\ncallers {} · callees {}",
                                        if library_uri.is_empty() {
                                            "(stripped / anonymous)"
                                        } else {
                                            &library_uri
                                        },
                                        if class_name.is_empty() {
                                            "(stripped / anonymous)"
                                        } else {
                                            &class_name
                                        },
                                        raw_name,
                                        id.get(),
                                        size,
                                        prov,
                                        callers,
                                        callees
                                    )
                                };
                                let prev_clip = ui.clip_rect();
                                ui.set_clip_rect(prev_clip.intersect(row_rect));
                                let mut row_clicked = false;
                                let mut row_double = false;
                                ui.horizontal(|ui| {
                                    ui.colored_label(theme::ADDR, format!("{:#010x}", id.get()));
                                    // Zero spacing between the class prefix
                                    // and the method so it reads as one
                                    // name (`UnsupportedError.new`, not
                                    // `UnsupportedError. new`) — verified
                                    // live with an 8px gap otherwise.
                                    let saved_spacing =
                                        if !tree && prefix.is_some() {
                                            let saved = ui.spacing_mut().item_spacing.x;
                                            ui.spacing_mut().item_spacing.x = 0.0;
                                            Some(saved)
                                        } else {
                                            None
                                        };
                                    if !tree && let Some(p) = &prefix {
                                        ui.colored_label(
                                            theme::CLASS_PREFIX,
                                            format!("{p}."),
                                        );
                                    }
                                    let mut text = RichText::new(method.clone());
                                    if user {
                                        text = text.color(theme::USER_RENAMED);
                                    }
                                    // Plan v14 #1e: no click sense on
                                    // the label — the row hit layer below
                                    // is the single dblclick owner.
                                    ui.add(
                                        egui::Label::new(text)
                                            .selectable(false)
                                            .wrap_mode(egui::TextWrapMode::Truncate),
                                    );
                                    if let Some(saved) = saved_spacing {
                                        ui.spacing_mut().item_spacing.x = saved;
                                    }
                                    if user {
                                        ui.colored_label(theme::USER_RENAMED, "✎");
                                    }
                                });
                                ui.set_clip_rect(prev_clip);
                                let hit = ui.interact(
                                    row_rect,
                                    ui.make_persistent_id(("func_row", id.get())),
                                    egui::Sense::click(),
                                );
                                let hit =
                                    hit.on_hover_cursor(egui::CursorIcon::PointingHand);
                                let hit = if hit.hovered() {
                                    hit.on_hover_text(make_tooltip(self))
                                } else {
                                    hit
                                };
                                row_clicked |= hit.clicked();
                                row_double |= hit.double_clicked();
                                {
                                    let actions_c = actions.clone();
                                    let name_c = name.clone();
                                    let qualified = if class_name.is_empty() {
                                        name.clone()
                                    } else if name.starts_with(&format!("{class_name}.")) {
                                        format!("{} :: {}", library_uri, name)
                                    } else {
                                        format!(
                                            "{} :: {}.{}",
                                            library_uri, class_name, method
                                        )
                                    };
                                    let addr_str = format!("{:#x}", id.get());
                                    hit.context_menu(move |ui| {
                                        if ui.button("Go to Function").clicked() {
                                            actions_c.lock().unwrap().push(FuncAction::Goto(id));
                                            ui.close_menu();
                                        }
                                        if ui.button("Rename Function (N)").clicked() {
                                            actions_c
                                                .lock()
                                                .unwrap()
                                                .push(FuncAction::Rename(id));
                                            ui.close_menu();
                                        }
                                        if ui.button("Show Xrefs (X)").clicked() {
                                            actions_c.lock().unwrap().push(FuncAction::Xrefs(id));
                                            ui.close_menu();
                                        }
                                        if ui.button("Toggle Bookmark (Ctrl+D)").clicked() {
                                            actions_c
                                                .lock()
                                                .unwrap()
                                                .push(FuncAction::Bookmark(id));
                                            ui.close_menu();
                                        }
                                        if ui.button("Copy Name").clicked() {
                                            ui.ctx().copy_text(name_c.clone());
                                            ui.close_menu();
                                        }
                                        if ui.button("Copy Qualified Name").clicked() {
                                            ui.ctx().copy_text(qualified.clone());
                                            ui.close_menu();
                                        }
                                        if ui.button("Copy Address").clicked() {
                                            ui.ctx().copy_text(addr_str.clone());
                                            ui.close_menu();
                                        }
                                    });
                                }
                                if row_double {
                                    goto = Some(id);
                                } else if row_clicked {
                                    select = Some(id);
                                }
                            }
                        }
                    }
                });
            if let Ok(pending) = actions.lock() {
                for act in pending.iter() {
                    match act {
                        FuncAction::Goto(id) => goto = Some(*id),
                        FuncAction::Rename(id) => {
                            self.open_rename_for_target(RenameTarget::Func(*id))
                        }
                        FuncAction::Xrefs(id) => {
                            // Plan v13 #4: inspect without hijacking the
                            // function open in the Code tab.
                            self.inspect_xrefs(XrefTarget::Func(*id), true);
                        }
                        FuncAction::Bookmark(id) => {
                            let added = self.session.toggle_bookmark(
                                *id,
                                None,
                                self.session.func_display_name(*id),
                            );
                            self.log(if added {
                                "bookmark added"
                            } else {
                                "bookmark removed"
                            });
                        }
                    }
                }
            }
            if let Some(id) = select {
                self.active_func = Some(id);
                self.refresh_current_view();
            }
            if let Some(id) = goto {
                self.goto_func(id, None);
            }
        });
    }

    pub(crate) fn strings_panel(&mut self, ui: &mut egui::Ui) {
        let key = format!(
            "{}:{}",
            self.session.binary_sha256(),
            self.session.model().map(|m| m.pool.len()).unwrap_or(0)
        );
        if key != self.strings_key {
            self.strings_key = key.clone();
            // Plan v14 #3: indices only — values live in the model.
            self.strings_cache = self
                .session
                .model()
                .map(|m| {
                    m.string_pool_entries()
                        .into_iter()
                        .map(|(i, _)| i)
                        .collect()
                })
                .unwrap_or_default();
            self.strings_view_key.clear();
        }
        // Filtered view keyed on text + quick filters (v12.3 #4), so
        // toggling a filter rebuilds once, not per frame.
        let view_key = format!(
            "{key}|{}|{}|{}|{}",
            self.strings_filter.trim().to_lowercase(),
            self.strings_hide_empty,
            self.strings_pool_only,
            self.strings_printable_only
        );
        if view_key != self.strings_view_key {
            self.strings_view_key = view_key;
            let q = self.strings_filter.trim().to_lowercase();
            let (hide_empty, pool_only, printable_only) = (
                self.strings_hide_empty,
                self.strings_pool_only,
                self.strings_printable_only,
            );
            self.strings_view = self
                .strings_cache
                .iter()
                .enumerate()
                .filter(|(_, idx)| {
                    let s = self.pool_string(**idx);
                    if hide_empty && s.trim().is_empty() {
                        return false;
                    }
                    if pool_only && self.session.xrefs().pool_users(**idx).is_empty() {
                        return false;
                    }
                    if printable_only && !is_mostly_printable(&s) {
                        return false;
                    }
                    q.is_empty() || s.to_lowercase().contains(&q)
                })
                .map(|(i, _)| i)
                .collect();
        }
        let view = std::mem::take(&mut self.strings_view);
        ui.vertical(|ui| {
            ui.text_edit_singleline(&mut self.strings_filter);
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(&mut self.strings_hide_empty, "Hide empty");
                ui.checkbox(&mut self.strings_pool_only, "Pool only (×>0)");
                ui.checkbox(&mut self.strings_printable_only, "Printable only");
            });
            ui.label(format!("{} pool strings", view.len()));
            let mut picked: Option<PoolIdx> = None;
            let mut jump_first = false;
            let actions: Arc<Mutex<Vec<StrAction>>> = Arc::new(Mutex::new(Vec::new()));
            let row_h = ui.text_style_height(&egui::TextStyle::Body);
            egui::ScrollArea::vertical()
                .id_salt("strings")
                .auto_shrink([false, false])
                .max_height(ui.available_height())
                .show_rows(ui, row_h, view.len(), |ui, rows| {
                    ui.spacing_mut().interact_size.y = row_h;
                    for row_idx in rows {
                        let cache_idx = view[row_idx];
                        let idx = self.strings_cache[cache_idx];
                        let value = self.pool_string(idx);
                        let users = self.session.xrefs().pool_users(idx).len();
                        let row_rect = row_rect_at(ui, row_h);
                        if pointer_over(ui, row_rect) {
                            ui.painter().rect_filled(row_rect, 2.0, theme::ROW_HOVER);
                        }
                        let short = sanitize_string_preview(&value, 90);
                        let prev_clip = ui.clip_rect();
                        ui.set_clip_rect(prev_clip.intersect(row_rect));
                        let mut hit_clicked = false;
                        let mut hit_double = false;
                        ui.horizontal(|ui| {
                            ui.colored_label(theme::ADDR, format!("{:#x}", idx.get()));
                            // Plan v14 #1e/#3: sense-free label; the long
                            // tooltip is formatted only when hovered.
                            let resp = ui.add(
                                egui::Label::new(
                                    RichText::new(short.clone()).color(theme::STRING_LIT),
                                )
                                .selectable(false)
                                .wrap_mode(egui::TextWrapMode::Truncate),
                            );
                            if resp.hovered() {
                                resp.on_hover_text(sanitize_string_preview(&value, 500));
                            }
                            if u64::from(idx.get()) >= HEAP_POOL_BASE {
                                ui.colored_label(theme::COMMENT, "[heap]");
                            } else {
                                ui.colored_label(theme::COMMENT, format!("×{users}"));
                            }
                        });
                        ui.set_clip_rect(prev_clip);
                        let hit = ui.interact(
                            row_rect,
                            ui.make_persistent_id(("str_row", idx.get())),
                            egui::Sense::click(),
                        );
                        let hit = hit.on_hover_cursor(egui::CursorIcon::PointingHand);
                        hit_clicked |= hit.clicked();
                        hit_double |= hit.double_clicked();
                        {
                            let actions_c = actions.clone();
                            let value_c = value.clone();
                            let offset_str = format!("{:#x}", idx.get());
                            hit.context_menu(move |ui| {
                                if ui.button("Show Xrefs").clicked() {
                                    actions_c.lock().unwrap().push(StrAction::Xrefs(idx));
                                    ui.close_menu();
                                }
                                if ui.button("Jump to First User").clicked() {
                                    actions_c.lock().unwrap().push(StrAction::JumpFirst(idx));
                                    ui.close_menu();
                                }
                                if ui.button("Copy String").clicked() {
                                    ui.ctx().copy_text(value_c.clone());
                                    ui.close_menu();
                                }
                                if ui.button("Copy Offset").clicked() {
                                    ui.ctx().copy_text(offset_str.clone());
                                    ui.close_menu();
                                }
                            });
                        }
                        if hit_double {
                            picked = Some(idx);
                            jump_first = true;
                        } else if hit_clicked {
                            picked = Some(idx);
                        }
                    }
                });
            if let Ok(pending) = actions.lock() {
                for act in pending.iter() {
                    match act {
                        StrAction::Xrefs(idx) => {
                            self.inspect_xrefs(XrefTarget::Pool(*idx), true);
                        }
                        StrAction::JumpFirst(idx) => {
                            picked = Some(*idx);
                            jump_first = true;
                        }
                    }
                }
            }
            if let Some(idx) = picked {
                // Plan v13 #4: selecting a string inspects its xrefs
                // (works before any function is opened); double-click
                // additionally jumps to the first exact `[pp+..]` site.
                self.inspect_xrefs(XrefTarget::Pool(idx), false);
                self.log(format!("pool {:#x} xrefs → Xrefs panel", idx.get()));
                if jump_first {
                    if let Some(site) = self.session.xrefs().pool_sites(idx).first().copied() {
                        self.goto_func(site.func, Some(site.addr));
                    } else if let Some(f) = self.session.xrefs().pool_users(idx).first().copied() {
                        self.goto_func(f, None);
                    } else if let Some((f, addr)) = self.find_pool_twin_site(idx) {
                        self.goto_func(f, addr);
                    } else {
                        let msg = "string has no known function xrefs in this snapshot";
                        self.log(msg);
                        self.show_status_notice(msg);
                        self.focus_tab(&Tab::Xrefs);
                    }
                }
            }
        });
        self.strings_view = view;
    }

    pub(crate) fn bookmarks_panel(&mut self, ui: &mut egui::Ui) {
        ui.vertical(|ui| {
            ui.label("Bookmarks (Ctrl+D toggles at the cursor)");
            let mut goto: Option<(u64, Option<u64>)> = None;
            let actions: Arc<Mutex<Vec<BookmarkAction>>> = Arc::new(Mutex::new(Vec::new()));
            let removals = actions.clone();
            egui::ScrollArea::vertical()
                .id_salt("bookmarks")
                .auto_shrink([false, false])
                .max_height(ui.available_height())
                .show(ui, |ui| {
                    let bookmarks = self.session.bookmarks().to_vec();
                    for b in &bookmarks {
                        let name = self.session.func_display_name(FuncId::new(b.func_id));
                        let label = match b.addr {
                            Some(a) => format!("{name} @ {a:#x} — {}", b.label),
                            None => format!("{name} — {}", b.label),
                        };
                        let resp = ui.button(label);
                        let (fid, faddr) = (b.func_id, b.addr);
                        if resp.clicked() {
                            goto = Some((fid, faddr));
                        }
                        let removals_c = removals.clone();
                        resp.context_menu(move |ui| {
                            if ui.button("Go to Bookmark").clicked() {
                                removals_c
                                    .lock()
                                    .unwrap()
                                    .push(BookmarkAction::Goto(fid, faddr));
                                ui.close_menu();
                            }
                            if ui.button("Remove Bookmark").clicked() {
                                removals_c
                                    .lock()
                                    .unwrap()
                                    .push(BookmarkAction::Remove(fid, faddr));
                                ui.close_menu();
                            }
                        });
                    }
                    if bookmarks.is_empty() {
                        ui.label("none");
                    }
                });
            if let Ok(pending) = actions.lock() {
                for act in pending.iter() {
                    match act {
                        BookmarkAction::Goto(fid, faddr) => goto = Some((*fid, *faddr)),
                        BookmarkAction::Remove(fid, faddr) => {
                            // toggle_bookmark removes when (func, addr) matches.
                            self.session
                                .toggle_bookmark(FuncId::new(*fid), *faddr, String::new());
                            self.log("bookmark removed");
                        }
                    }
                }
            }
            if let Some((f, a)) = goto {
                self.goto_func(FuncId::new(f), a);
            }
        });
    }

    /// Plan v13 #4: context-sensitive Xrefs panel. Shows ONLY the
    /// current `xrefs_target` (falling back to the active function when
    /// no target was ever inspected) from the very first row — it works
    /// before any function is opened and never gets buried under the
    /// active function's own xrefs.
    pub(crate) fn xrefs_panel(&mut self, ui: &mut egui::Ui) {
        // Effective display target: explicit target wins; the active
        // function is only the fallback when nothing was inspected yet.
        let target = self
            .xrefs_target
            .clone()
            .or_else(|| self.active_func.map(XrefTarget::Func));
        ui.vertical(|ui| {
            // ---- Fixed header strip -----------------------------------
            let mut back_clicked = false;
            let mut active_clicked = false;
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(!self.xrefs_history.is_empty(), egui::Button::new("←"))
                    .on_hover_text("Back to previous xref target")
                    .clicked()
                {
                    back_clicked = true;
                }
                match &target {
                    Some(t) => {
                        let (badge, title) = self.xref_target_title(t);
                        ui.colored_label(theme::ACCENT, format!("[{badge}]"));
                        ui.label(RichText::new(title).strong());
                    }
                    None => {
                        ui.label("Xrefs");
                    }
                }
                if let Some(af) = self.active_func
                    && self.xrefs_target != Some(XrefTarget::Func(af))
                    && ui
                        .button("Active Func")
                        .on_hover_text("Inspect xrefs of the function open in Code")
                        .clicked()
                {
                    active_clicked = true;
                }
            });
            ui.horizontal(|ui| {
                ui.label("filter:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.xrefs_filter)
                        .hint_text("filter rows…")
                        .desired_width(180.0),
                );
            });
            if back_clicked {
                self.xrefs_back();
                return;
            }
            if active_clicked && let Some(af) = self.active_func {
                self.inspect_xrefs(XrefTarget::Func(af), false);
                return;
            }
            let Some(target) = target else {
                ui.label(
                    "Inspect a string, function, selector, class or field \
                     (Strings/Functions/Search, HIR/ASM X or right-click).",
                );
                return;
            };
            // ---- Scroll reset on target change ------------------------
            if self.xrefs_scroll_reset {
                let id = ui.make_persistent_id("xrefs");
                let mut state = egui::scroll_area::State::load(ui.ctx(), id).unwrap_or_default();
                state.offset.y = 0.0;
                state.store(ui.ctx(), id);
                self.xrefs_scroll_reset = false;
            }
            let filter = self.xrefs_filter.trim().to_lowercase();
            let mut goto: Option<(FuncId, Option<u64>)> = None;
            let mut inspect: Option<XrefTarget> = None;
            let actions: Arc<Mutex<Vec<XrefAction>>> = Arc::new(Mutex::new(Vec::new()));
            egui::ScrollArea::vertical()
                .id_salt("xrefs")
                .auto_shrink([false, false])
                .max_height(ui.available_height())
                .show(ui, |ui| match &target {
                    XrefTarget::Pool(idx) => {
                        self.xref_pool_body(ui, *idx, &filter, &mut goto, &mut inspect, &actions);
                    }
                    XrefTarget::Func(fid) => {
                        self.xref_func_body(ui, *fid, &filter, &mut goto, &mut inspect, &actions);
                    }
                    XrefTarget::Class(cid) => {
                        self.xref_class_body(ui, *cid, &filter, &mut goto, &mut inspect, &actions);
                    }
                    XrefTarget::Selector(sel) => {
                        self.xref_selector_body(
                            ui,
                            sel,
                            &filter,
                            &mut goto,
                            &mut inspect,
                            &actions,
                        );
                    }
                    XrefTarget::Field(cid, off) => {
                        self.xref_field_body(
                            ui,
                            *cid,
                            *off,
                            &filter,
                            &mut goto,
                            &mut inspect,
                            &actions,
                        );
                    }
                });
            if let Ok(pending) = actions.lock() {
                for act in pending.iter() {
                    match act {
                        XrefAction::Goto(f, a) => goto = Some((*f, *a)),
                        XrefAction::Target(t) => inspect = Some(t.clone()),
                    }
                }
            }
            if let Some(t) = inspect {
                self.inspect_xrefs(t, true);
            }
            if let Some((f, a)) = goto {
                self.goto_func(f, a);
            }
        });
    }

    /// `(badge, title)` for the Xrefs header strip.
    fn xref_target_title(&self, target: &XrefTarget) -> (&'static str, String) {
        match target {
            XrefTarget::Func(fid) => (
                "FUNC",
                format!(
                    "{} ({:#x}) · {} callers · {} callees",
                    self.session.func_display_name(*fid),
                    fid.get(),
                    self.session.xrefs().callers(*fid).len(),
                    self.session.xrefs().callees(*fid).len()
                ),
            ),
            XrefTarget::Pool(idx) => {
                let is_heap = u64::from(idx.get()) >= HEAP_POOL_BASE;
                let desc = self
                    .session
                    .model()
                    .and_then(|m| m.pool.get(idx))
                    .map(|e| match e {
                        PoolEntry::String(s) => sanitize_string_preview(s, 60),
                        other => format!("{other:?}"),
                    })
                    .unwrap_or_default();
                (
                    if is_heap { "HEAP" } else { "POOL" },
                    format!(
                        "{:#x} {desc} · {} sites",
                        idx.get(),
                        self.session.xrefs().pool_sites(*idx).len()
                    ),
                )
            }
            XrefTarget::Selector(sel) => (
                "SELECTOR",
                format!(
                    "{sel:?} · {} functions mention it",
                    self.session.xrefs().selector_users(sel).len()
                ),
            ),
            XrefTarget::Class(cid) => (
                "CLASS",
                format!(
                    "{} · {} methods",
                    self.session
                        .model()
                        .and_then(|m| m.classes.get(cid).map(|c| c.name.clone()))
                        .unwrap_or_default(),
                    self.session
                        .xrefs()
                        .class_methods
                        .get(cid)
                        .map(Vec::len)
                        .unwrap_or(0)
                ),
            ),
            XrefTarget::Field(Some(cid), off) => ("FIELD", format!("class {cid} @ {off:#x}")),
            XrefTarget::Field(None, off) => (
                "FIELD",
                format!("offset {off:#x} (receiver class unresolved)"),
            ),
        }
    }

    fn xref_pool_body(
        &self,
        ui: &mut egui::Ui,
        idx: PoolIdx,
        filter: &str,
        goto: &mut Option<(FuncId, Option<u64>)>,
        inspect: &mut Option<XrefTarget>,
        actions: &Arc<Mutex<Vec<XrefAction>>>,
    ) {
        let is_heap = u64::from(idx.get()) >= HEAP_POOL_BASE;
        let mut string_text: Option<String> = None;
        if let Some(model) = self.session.model()
            && let Some(entry) = model.pool.get(&idx)
        {
            match entry {
                PoolEntry::String(s) => {
                    string_text = Some(s.clone());
                    ui.horizontal(|ui| {
                        ui.colored_label(
                            theme::STRING_LIT,
                            format!("\"{}\"", sanitize_string_preview(s, 200)),
                        );
                        if ui.button("Copy").clicked() {
                            ui.ctx().copy_text(s.clone());
                        }
                        ui.colored_label(theme::COMMENT, if is_heap { "[heap]" } else { "[PP]" });
                    });
                }
                other => {
                    ui.label(format!("pool {:#x} = {other:?}", idx.get()));
                }
            }
        } else {
            ui.label(format!("pool {:#x}", idx.get()));
        }
        // Exact `[pp+..]` sites first (row 0 = first site).
        let sites = self.session.xrefs().pool_sites(idx).to_vec();
        if sites.is_empty() {
            // Fall back to function-level users when no exact sites exist.
            let users = self.session.xrefs().pool_users(idx).to_vec();
            if users.is_empty() {
                ui.label("  no referencing sites recorded");
            } else {
                let mut shown = 0usize;
                for u in &users {
                    let name = self.session.func_display_name(*u);
                    if xref_filter_matches(filter, &name) {
                        shown += 1;
                        let resp = ui.button(format!("{name} @ {:#x} (function-level)", u.get()));
                        if resp.clicked() {
                            *goto = Some((*u, None));
                        }
                        xref_button_menu(&resp, actions, *u, u.get());
                    }
                }
                if shown == 0 && !users.is_empty() {
                    ui.label("  (filtered out)");
                }
            }
        } else {
            ui.label(RichText::new(format!("Referencing sites ({})", sites.len())).strong());
            for site in &sites {
                let name = self.session.func_display_name(site.func);
                let lbl = format!("{name} @ {:#x}", site.addr);
                if !xref_filter_matches(filter, &lbl) {
                    continue;
                }
                let resp = ui.button(lbl);
                if resp.clicked() {
                    *goto = Some((site.func, Some(site.addr)));
                }
                xref_button_menu(&resp, actions, site.func, site.addr);
            }
        }
        // `[heap]` strings have no direct sites: offer ObjectPool twins.
        if is_heap
            && let Some(text) = &string_text
            && let Some(model) = self.session.model()
        {
            let twins = self.session.xrefs().matching_pp_pools(model, text);
            ui.separator();
            ui.label(RichText::new("Matched ObjectPool entries (same string value)").strong());
            if twins.is_empty() {
                ui.label("  none");
            }
            for t in &twins {
                let resp = ui.button(format!(
                    "pp+{:#x} — {} sites",
                    t.get(),
                    self.session.xrefs().pool_sites(*t).len()
                ));
                if resp.clicked() {
                    *inspect = Some(XrefTarget::Pool(*t));
                }
                xref_pool_menu(&resp, actions, *t);
            }
        }
    }

    fn xref_func_body(
        &self,
        ui: &mut egui::Ui,
        target: FuncId,
        filter: &str,
        goto: &mut Option<(FuncId, Option<u64>)>,
        inspect: &mut Option<XrefTarget>,
        actions: &Arc<Mutex<Vec<XrefAction>>>,
    ) {
        let callers = self.session.xrefs().callers(target).to_vec();
        let callees = self.session.xrefs().callees(target).to_vec();
        let site_button = |ui: &mut egui::Ui,
                           func: FuncId,
                           addr: u64,
                           goto: &mut Option<(FuncId, Option<u64>)>| {
            let lbl = format!("{} @ {:#x}", self.session.func_display_name(func), addr);
            if !xref_filter_matches(filter, &lbl) {
                return;
            }
            let resp = ui.button(lbl);
            if resp.clicked() {
                *goto = Some((func, Some(addr)));
            }
            xref_button_menu(&resp, actions, func, addr);
        };
        egui::CollapsingHeader::new(format!("Direct Callers ({})", callers.len()))
            .default_open(true)
            .show(ui, |ui| {
                if callers.is_empty() {
                    ui.label("  none");
                }
                for c in &callers {
                    site_button(ui, c.func, c.addr, goto);
                }
            });
        egui::CollapsingHeader::new(format!("Direct Callees ({})", callees.len()))
            .default_open(true)
            .show(ui, |ui| {
                if callees.is_empty() {
                    ui.label("  none");
                }
                for c in &callees {
                    site_button(ui, c.func, c.addr, goto);
                }
            });
        let pool_refs_to_func = self.session.xrefs().func_pool_refs(target).to_vec();
        egui::CollapsingHeader::new(format!("Pool / Closure Refs ({})", pool_refs_to_func.len()))
            .default_open(!pool_refs_to_func.is_empty())
            .show(ui, |ui| {
                if pool_refs_to_func.is_empty() {
                    ui.label("  none");
                }
                for c in &pool_refs_to_func {
                    site_button(ui, c.func, c.addr, goto);
                }
            });
        // Candidates collapsed by default so they never bury the proven
        // edges (the old panel scrolled pool refs past the fold).
        let Some(model) = self.session.model() else {
            return;
        };
        let Some(f) = model.functions.get(&target) else {
            ui.colored_label(
                theme::MNEMONIC_BRANCH,
                format!("function {:#x} is not in the snapshot", target.get()),
            );
            return;
        };
        egui::CollapsingHeader::new(format!("Pool / Strings Referenced ({})", f.pool_refs.len()))
            .show(ui, |ui| {
                for p in &f.pool_refs {
                    let entry = model
                        .pool
                        .get(p)
                        .map(|e| match e {
                            PoolEntry::String(s) => {
                                format!("\"{}\"", sanitize_string_preview(s, 70))
                            }
                            other => format!("{other:?}"),
                        })
                        .unwrap_or_default();
                    let lbl = format!(
                        "pool {:#x} {entry} — {} users",
                        p.get(),
                        self.session.xrefs().pool_users(*p).len()
                    );
                    if !xref_filter_matches(filter, &lbl) {
                        continue;
                    }
                    let resp = ui.button(lbl);
                    if resp.clicked() {
                        *inspect = Some(XrefTarget::Pool(*p));
                    }
                    xref_pool_menu(&resp, actions, *p);
                }
            });
        egui::CollapsingHeader::new(format!("Selectors ({})", f.selector_calls.len())).show(
            ui,
            |ui| {
                ui.label(
                    RichText::new("Selector / Pool Candidates (NOT proven calls — GDT/switchable)")
                        .color(theme::MNEMONIC_BRANCH),
                );
                for sel in &f.selector_calls {
                    let lbl = format!(
                        "selector {sel:?} — in {} functions",
                        self.session.xrefs().selector_users(sel).len()
                    );
                    if !xref_filter_matches(filter, &lbl) {
                        continue;
                    }
                    let resp = ui.button(lbl);
                    if resp.clicked() {
                        *inspect = Some(XrefTarget::Selector(sel.clone()));
                    }
                }
            },
        );
    }

    fn xref_class_body(
        &self,
        ui: &mut egui::Ui,
        cid: ClassId,
        filter: &str,
        goto: &mut Option<(FuncId, Option<u64>)>,
        inspect: &mut Option<XrefTarget>,
        _actions: &Arc<Mutex<Vec<XrefAction>>>,
    ) {
        match self.session.model().and_then(|m| m.classes.get(&cid)) {
            Some(c) => {
                ui.label(format!("class {} ({})", c.name, c.library_uri));
                if let Some(sup) = &c.super_name {
                    ui.label(format!("super: {sup}"));
                }
            }
            None => {
                ui.colored_label(
                    theme::MNEMONIC_BRANCH,
                    format!("class {cid} is not in the snapshot"),
                );
                return;
            }
        }
        let methods = self
            .session
            .xrefs()
            .class_methods
            .get(&cid)
            .cloned()
            .unwrap_or_default();
        ui.label(RichText::new(format!("Methods ({})", methods.len())).strong());
        for m in &methods {
            let lbl = self.session.func_display_name(*m);
            if !xref_filter_matches(filter, &lbl) {
                continue;
            }
            if ui.button(lbl).clicked() {
                *goto = Some((*m, None));
            }
        }
        if let Some(model) = self.session.model() {
            let fields: Vec<_> = model
                .field_catalog
                .iter()
                .filter(|f| f.owner_class_id == Some(cid))
                .collect();
            if !fields.is_empty() {
                ui.label(RichText::new(format!("Fields ({})", fields.len())).strong());
                for f in fields {
                    let off = f.byte_offset().unwrap_or(f.host_offset) as u64;
                    let lbl = format!("{} @ {off:#x}", f.name);
                    if !xref_filter_matches(filter, &lbl) {
                        continue;
                    }
                    if ui.button(lbl).clicked() {
                        *inspect = Some(XrefTarget::Field(Some(cid), off as u32));
                    }
                }
            }
        }
    }

    fn xref_selector_body(
        &self,
        ui: &mut egui::Ui,
        sel: &str,
        filter: &str,
        goto: &mut Option<(FuncId, Option<u64>)>,
        _inspect: &mut Option<XrefTarget>,
        actions: &Arc<Mutex<Vec<XrefAction>>>,
    ) {
        // Plan v14 #1b: Candidate Definitions FIRST (functions actually
        // named after the selector), then functions mentioning it.
        ui.label(RichText::new("Candidate Definitions (same name, NOT proven calls)").strong());
        let candidates = crate::app::selector_definition_candidates(self, sel);
        if candidates.is_empty() {
            ui.label("  none");
        }
        for fid in &candidates {
            let lbl = format!(
                "{} ({:#x})",
                self.session.func_display_name(*fid),
                fid.get()
            );
            if !xref_filter_matches(filter, &lbl) {
                continue;
            }
            if ui.button(lbl).clicked() {
                *goto = Some((*fid, None));
            }
        }
        ui.separator();
        let users = self.session.xrefs().selector_users(sel).to_vec();
        ui.label(RichText::new(format!("Functions mentioning {sel:?} ({})", users.len())).strong());
        if users.is_empty() {
            ui.label("  none recorded");
        }
        for u in &users {
            let lbl = self.session.func_display_name(*u);
            if !xref_filter_matches(filter, &lbl) {
                continue;
            }
            let resp = ui.button(lbl);
            if resp.clicked() {
                *goto = Some((*u, None));
            }
            xref_button_menu(&resp, actions, *u, u.get());
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn xref_field_body(
        &self,
        ui: &mut egui::Ui,
        cid: Option<ClassId>,
        off: u32,
        filter: &str,
        goto: &mut Option<(FuncId, Option<u64>)>,
        inspect: &mut Option<XrefTarget>,
        _actions: &Arc<Mutex<Vec<XrefAction>>>,
    ) {
        // Raw MIR field offsets are tagged-word offsets; catalog entries
        // and overlays are keyed by normalized object byte offset.
        let norm = fruitter_core::provenance::normalized_byte_offset(off);
        match cid {
            Some(cid) => {
                let class_name = self
                    .session
                    .model()
                    .and_then(|m| m.classes.get(&cid).map(|c| c.name.clone()))
                    .unwrap_or_default();
                ui.label(format!(
                    "field of class {class_name} ({cid}) @ offset {off:#x}"
                ));
                if let Some(overlay_name) = self.session.overlay().field_name(cid, off) {
                    ui.label(format!("overlay name: {overlay_name}"));
                }
                let hit = self.session.model().and_then(|model| {
                    model
                        .field_catalog
                        .iter()
                        .find(|f| f.owner_class_id == Some(cid) && f.byte_offset() == Some(norm))
                });
                match hit {
                    Some(f) => {
                        ui.label(format!("catalog field: {}", f.name));
                    }
                    None => {
                        ui.label("  (no catalog entry at this offset)");
                    }
                }
                if ui
                    .button(format!("Inspect class ({class_name}) xrefs"))
                    .clicked()
                {
                    *inspect = Some(XrefTarget::Class(cid));
                }
                let methods = self
                    .session
                    .xrefs()
                    .class_methods
                    .get(&cid)
                    .cloned()
                    .unwrap_or_default();
                ui.label(
                    RichText::new(format!("Methods of owning class ({})", methods.len())).strong(),
                );
                for m in &methods {
                    let lbl = self.session.func_display_name(*m);
                    if !xref_filter_matches(filter, &lbl) {
                        continue;
                    }
                    if ui.button(lbl).clicked() {
                        *goto = Some((*m, None));
                    }
                }
            }
            None => {
                ui.label(format!(
                    "field @ offset {off:#x} (byte offset {norm:#x}) — receiver class unresolved"
                ));
                ui.label(
                    "Candidate catalog fields at this offset (click one to inspect its class field):",
                );
                let mut candidates: Vec<(ClassId, String, String)> = Vec::new();
                if let Some(model) = self.session.model() {
                    for f in &model.field_catalog {
                        if f.byte_offset() != Some(norm) {
                            continue;
                        }
                        let Some(owner) = f.owner_class_id else {
                            continue;
                        };
                        let class_name = model
                            .classes
                            .get(&owner)
                            .map(|c| c.name.clone())
                            .unwrap_or_default();
                        candidates.push((owner, class_name, f.name.clone()));
                    }
                }
                candidates.sort();
                candidates.dedup();
                if candidates.is_empty() {
                    ui.label("  none matched in the snapshot field catalog");
                }
                for (owner, class_name, field_name) in candidates {
                    let lbl = format!(
                        "{class_name} ({owner}) · {} @ {off:#x}",
                        if field_name.is_empty() {
                            "(unnamed)"
                        } else {
                            &field_name
                        }
                    );
                    if !xref_filter_matches(filter, &lbl) {
                        continue;
                    }
                    if ui.button(lbl).clicked() {
                        *inspect = Some(XrefTarget::Field(Some(owner), off));
                    }
                }
            }
        }
    }

    pub(crate) fn console_panel(&mut self, ui: &mut egui::Ui) {
        ui.vertical(|ui| {
            let stats = self.session.deobf_stats().clone();
            ui.horizontal_wrapped(|ui| {
                ui.label(format!("opaque ratio: {:.4}", stats.opaque_ratio));
                ui.label(format!("instructions: {}", stats.total_instructions));
                ui.label(format!("lifted: {}", stats.lifted_functions));
                ui.label(format!("votes: {}", stats.pass_votes));
                ui.label(format!(
                    "interned texts: {}",
                    fruitter_core::lir::intern_table_len()
                ));
                if stats.cancelled {
                    ui.colored_label(
                        Color32::from_rgb(0xf8, 0x51, 0x49),
                        "deobf cancelled (partial)",
                    );
                }
                if ui.button("Diagnostics (F12)").clicked() {
                    self.diag_open = !self.diag_open;
                }
            });
            ui.separator();
            // Plan v14 #3: no `console.join("\n")` per frame — the copy
            // text is built only when "Copy Console" is clicked.
            let actions: Arc<Mutex<Vec<ConsoleAction>>> = Arc::new(Mutex::new(Vec::new()));
            egui::ScrollArea::vertical()
                .id_salt("console")
                .auto_shrink([false, false])
                .stick_to_bottom(true)
                .max_height(ui.available_height())
                .show_rows(ui, 16.0, self.console.len(), |ui, rows| {
                    for i in rows {
                        let row_rect = row_rect_at(ui, 16.0);
                        let prev_clip = ui.clip_rect();
                        ui.set_clip_rect(prev_clip.intersect(row_rect));
                        let resp = ui.label(RichText::new(&self.console[i]).monospace().size(12.0));
                        ui.set_clip_rect(prev_clip);
                        let actions_c = actions.clone();
                        resp.context_menu(move |ui| {
                            if ui.button("Copy Console").clicked() {
                                actions_c.lock().unwrap().push(ConsoleAction::CopyAll);
                                ui.close_menu();
                            }
                            if ui.button("Clear Console").clicked() {
                                actions_c.lock().unwrap().push(ConsoleAction::Clear);
                                ui.close_menu();
                            }
                        });
                    }
                });
            if let Ok(pending) = actions.lock() {
                if pending.iter().any(|a| matches!(a, ConsoleAction::CopyAll)) {
                    ui.ctx().copy_text(self.console.join("\n"));
                    self.log("console copied");
                }
                if pending.iter().any(|a| matches!(a, ConsoleAction::Clear)) {
                    self.console.clear();
                }
            }
        });
    }

    /// Ghidra-style persistent results table (v12.3 #7): filter chips,
    /// sortable 4-column virtualized rows, match highlighting, and
    /// click-to-jump that never dismisses the table.
    pub(crate) fn search_panel(&mut self, ui: &mut egui::Ui) {
        // Re-run when query/filter/case changed (typing in the table
        // or via the TopBar sync in `open_search_tab`).
        let key = crate::app::search_cache_key(
            &self.search_query,
            self.search_filter,
            self.search_case_sensitive,
            self.session.binary_sha256(),
            self.session.overlay().revision,
            self.session.deobf_revision(),
        );
        if key != self.search_applied {
            self.run_search();
        }
        let frag = strip_search_prefix(&self.search_query).to_owned();
        ui.vertical(|ui| {
            let edit_resp = ui.add(
                egui::TextEdit::singleline(&mut self.search_query)
                    .hint_text("Search: f:/s:/c:/d:/a: prefixes, or 0x address…")
                    .desired_width(ui.available_width() * 0.6),
            );
            let edit_focused = edit_resp.has_focus();
            ui.horizontal_wrapped(|ui| {
                for (label, filter) in [
                    ("All", fruitter_session::SearchFilter::All),
                    ("Functions", fruitter_session::SearchFilter::Functions),
                    ("Strings", fruitter_session::SearchFilter::Strings),
                    ("Classes", fruitter_session::SearchFilter::Classes),
                    ("Fields", fruitter_session::SearchFilter::Fields),
                    ("Addresses", fruitter_session::SearchFilter::Addresses),
                ] {
                    if ui
                        .selectable_label(self.search_filter == filter, label)
                        .clicked()
                    {
                        self.search_filter = filter;
                    }
                }
                ui.checkbox(&mut self.search_case_sensitive, "Case sensitive");
            });
            let count = self.search_results.len();
            ui.label(if count >= 2000 {
                "2000+ matches (capped)".to_owned()
            } else {
                format!("{count} matches")
            });

            // Sortable header (plan v13 #5): columns use the exact same
            // widths as the data rows below (70 / 118 / name_w / 160,
            // with the same `│` separators) so headers align with data.
            let mut sort_changed: Option<SearchSort> = None;
            let header_name_w = search_name_col_width(ui.available_width());
            ui.horizontal(|ui| {
                for (label, col, w) in [
                    ("Type", SearchSortCol::Kind, SEARCH_COL_TYPE_W),
                    ("Address / Pool", SearchSortCol::Address, SEARCH_COL_ADDR_W),
                    ("Match / Name / Value", SearchSortCol::Name, header_name_w),
                    ("Detail / Xrefs", SearchSortCol::Detail, SEARCH_COL_DETAIL_W),
                ] {
                    let arrow = if self.search_sort.col == col {
                        if self.search_sort.asc { " ▲" } else { " ▼" }
                    } else {
                        ""
                    };
                    let text = format!("{label}{arrow}");
                    let picked = ui
                        .allocate_ui_with_layout(
                            egui::Vec2::new(w, SEARCH_ROW_H),
                            egui::Layout::left_to_right(egui::Align::Center),
                            |ui| {
                                ui.add_sized(
                                    [w, SEARCH_ROW_H],
                                    egui::Button::new(egui::RichText::new(text).small()),
                                )
                                .clicked()
                            },
                        )
                        .inner;
                    if picked {
                        sort_changed = Some(if self.search_sort.col == col {
                            SearchSort {
                                col,
                                asc: !self.search_sort.asc,
                            }
                        } else {
                            SearchSort { col, asc: true }
                        });
                    }
                    // Mirror the row separators (except after the last col).
                    if col != SearchSortCol::Detail {
                        ui.label("│");
                    }
                }
            });
            if let Some(s) = sort_changed {
                self.search_sort = s;
                sort_search_hits(&mut self.search_results, s);
            }

            let total = self.search_results.len();
            let case_sensitive = self.search_case_sensitive;
            let selected = self.search_sel.min(total.saturating_sub(1));
            let mut clicked_hit: Option<SearchHit> = None;
            let mut clicked_idx: Option<usize> = None;
            let mut double_clicked_hit: Option<SearchHit> = None;
            let actions: Arc<Mutex<Vec<SearchAction>>> = Arc::new(Mutex::new(Vec::new()));
            egui::ScrollArea::vertical()
                .id_salt("search_results")
                .auto_shrink([false, false])
                .max_height(ui.available_height())
                .show_rows(ui, SEARCH_ROW_H, total, |ui, rows| {
                    for idx in rows {
                        let hit = self.search_results[idx].clone();
                        let display = search_hit_display(&hit);
                        let address = search_hit_address(&hit);
                        let row_rect = row_rect_at(ui, SEARCH_ROW_H);
                        let is_sel = idx == selected && total > 0;
                        if is_sel {
                            ui.painter().rect_filled(row_rect, 2.0, theme::SELECTION);
                        } else if pointer_over(ui, row_rect) {
                            ui.painter().rect_filled(row_rect, 2.0, theme::ROW_HOVER);
                        }
                        let prev_clip = ui.clip_rect();
                        ui.set_clip_rect(prev_clip.intersect(row_rect));
                        let total_w = row_rect.width();
                        let name_w = search_name_col_width(total_w);
                        ui.horizontal(|ui| {
                            ui.allocate_ui_with_layout(
                                egui::Vec2::new(SEARCH_COL_TYPE_W, SEARCH_ROW_H),
                                egui::Layout::left_to_right(egui::Align::Center),
                                |ui| {
                                    ui.colored_label(
                                        search_kind_color(hit.kind),
                                        search_kind_label(hit.kind),
                                    );
                                },
                            );
                            ui.label("│");
                            ui.allocate_ui_with_layout(
                                egui::Vec2::new(SEARCH_COL_ADDR_W, SEARCH_ROW_H),
                                egui::Layout::left_to_right(egui::Align::Center),
                                |ui| {
                                    ui.colored_label(theme::ADDR, address.clone());
                                },
                            );
                            ui.label("│");
                            ui.allocate_ui_with_layout(
                                egui::Vec2::new(name_w, SEARCH_ROW_H),
                                egui::Layout::left_to_right(egui::Align::Center),
                                |ui| {
                                    ui.horizontal(|ui| {
                                        for (seg, matched) in
                                            highlight_parts(&display, &frag, case_sensitive)
                                        {
                                            let mut rt = RichText::new(seg).monospace();
                                            if matched {
                                                rt = rt
                                                    .background_color(theme::HIGHLIGHT_TOKEN)
                                                    .color(theme::USER_RENAMED);
                                            }
                                            ui.add(
                                                egui::Label::new(rt)
                                                    .wrap_mode(egui::TextWrapMode::Truncate),
                                            );
                                        }
                                    });
                                },
                            );
                            ui.label("│");
                            ui.allocate_ui_with_layout(
                                egui::Vec2::new(SEARCH_COL_DETAIL_W, SEARCH_ROW_H),
                                egui::Layout::left_to_right(egui::Align::Center),
                                |ui| {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(hit.detail.clone()).color(theme::ADDR),
                                        )
                                        .wrap_mode(egui::TextWrapMode::Truncate),
                                    );
                                },
                            );
                        });
                        ui.set_clip_rect(prev_clip);
                        let hit_resp = ui.interact(
                            row_rect,
                            ui.make_persistent_id(("search_row", idx)),
                            egui::Sense::click(),
                        );
                        let hit_resp = hit_resp.on_hover_cursor(egui::CursorIcon::PointingHand);
                        if hit_resp.double_clicked() {
                            // Plan v14 #1e: double-click jumps AND
                            // brings Tab::Code to front (single click
                            // keeps the table open, see below).
                            double_clicked_hit = Some(hit.clone());
                            self.search_sel = idx;
                        } else if hit_resp.clicked() {
                            clicked_idx = Some(idx);
                            clicked_hit = Some(hit.clone());
                        }
                        {
                            let actions_c = actions.clone();
                            let hit_c = hit.clone();
                            let addr_c = address.clone();
                            let display_c = display.clone();
                            hit_resp.context_menu(move |ui| {
                                if ui.button("Go to Match").clicked() {
                                    actions_c
                                        .lock()
                                        .unwrap()
                                        .push(SearchAction::Goto(hit_c.clone()));
                                    ui.close_menu();
                                }
                                if ui.button("Show Xrefs (X)").clicked() {
                                    actions_c
                                        .lock()
                                        .unwrap()
                                        .push(SearchAction::Xrefs(hit_c.clone()));
                                    ui.close_menu();
                                }
                                let rename_label = match hit_c.kind {
                                    HitKind::Function => Some("Rename Symbol (N)"),
                                    HitKind::Class => Some("Rename Class (N)"),
                                    HitKind::Field => Some("Rename Field (N)"),
                                    _ => None,
                                };
                                if let Some(label) = rename_label
                                    && ui.button(label).clicked()
                                {
                                    actions_c
                                        .lock()
                                        .unwrap()
                                        .push(SearchAction::Rename(hit_c.clone()));
                                    ui.close_menu();
                                }
                                if ui.button("Copy Address").clicked() {
                                    ui.ctx().copy_text(addr_c.clone());
                                    ui.close_menu();
                                }
                                if ui.button("Copy Value / Name").clicked() {
                                    ui.ctx().copy_text(display_c.clone());
                                    ui.close_menu();
                                }
                            });
                        }
                    }
                });
            if let Ok(pending) = actions.lock() {
                for act in pending.iter() {
                    match act {
                        SearchAction::Goto(hit) => {
                            let hit = hit.clone();
                            self.goto_hit(&hit);
                        }
                        SearchAction::Xrefs(hit) => {
                            let hit = hit.clone();
                            self.show_hit_xrefs(&hit);
                        }
                        SearchAction::Rename(hit) => {
                            let hit = hit.clone();
                            self.rename_search_hit(&hit);
                        }
                    }
                }
            }
            if let Some(hit) = clicked_hit {
                if let Some(i) = clicked_idx {
                    self.search_sel = i;
                }
                // Clicking a row jumps but keeps the table open (v12.3 #7).
                self.goto_hit(&hit);
                self.focus_tab(&Tab::Search);
            }
            if let Some(hit) = double_clicked_hit {
                self.goto_hit(&hit);
                self.focus_tab(&Tab::Code);
            }
            // Keyboard navigation when the query field is not being edited.
            if !edit_focused && total > 0 {
                if ui.input(|i| i.key_pressed(egui::Key::ArrowDown)) {
                    self.search_sel = (self.search_sel + 1).min(total - 1);
                } else if ui.input(|i| i.key_pressed(egui::Key::ArrowUp)) {
                    self.search_sel = self.search_sel.saturating_sub(1);
                } else if ui.input(|i| i.key_pressed(egui::Key::Enter))
                    && let Some(hit) = self.search_results.get(self.search_sel).cloned()
                {
                    // Plan v14 #1e: Enter jumps and focuses Code.
                    self.goto_hit(&hit);
                    self.focus_tab(&Tab::Code);
                }
            }
        });
    }

    /// Plan v13 #4: Search Results `Show Xrefs (X)` maps every hit kind
    /// onto its `XrefTarget` — without overwriting `active_func`.
    fn show_hit_xrefs(&mut self, hit: &SearchHit) {
        let target = match hit.kind {
            HitKind::String => Some(XrefTarget::Pool(PoolIdx::new(hit.id as u32))),
            HitKind::Function | HitKind::Address => hit
                .func
                .map(XrefTarget::Func)
                .or(Some(XrefTarget::Func(FuncId::new(hit.id)))),
            HitKind::Selector => Some(XrefTarget::Selector(hit.display.clone())),
            HitKind::Class => Some(XrefTarget::Class(ClassId::new(hit.id))),
            HitKind::Field => Some(XrefTarget::Field(
                parse_class_id(&hit.detail),
                hit.id as u32,
            )),
        };
        match target {
            Some(t) => self.inspect_xrefs(t, true),
            None => {
                self.log(format!("field hit: {} ({})", hit.display, hit.detail));
                self.focus_tab(&Tab::Xrefs);
            }
        }
    }

    fn rename_search_hit(&mut self, hit: &SearchHit) {
        match hit.kind {
            HitKind::Function => {
                if let Some(f) = hit.func {
                    self.open_rename_for_target(RenameTarget::Func(f));
                }
            }
            HitKind::Class => {
                self.open_rename_for_target(RenameTarget::Class(ClassId::new(hit.id)));
            }
            HitKind::Field => {
                if let Some(cid) = parse_class_id(&hit.detail) {
                    self.open_rename_for_target(RenameTarget::Field(cid, hit.id as u32));
                }
            }
            _ => {}
        }
    }
}

enum BookmarkAction {
    Goto(u64, Option<u64>),
    Remove(u64, Option<u64>),
}

enum XrefAction {
    Goto(FuncId, Option<u64>),
    /// Plan v13 #4: drill into another xref target (back via `[←]`).
    Target(XrefTarget),
}

/// Inline row filter for the Xrefs panel (plan v13 #4): empty filter
/// matches everything; otherwise case-insensitive substring.
pub(crate) fn xref_filter_matches(filter_lower: &str, text: &str) -> bool {
    filter_lower.is_empty() || text.to_lowercase().contains(filter_lower)
}

enum ConsoleAction {
    Clear,
    /// Plan v14 #3: build the joined console text only on demand.
    CopyAll,
}

enum SearchAction {
    Goto(SearchHit),
    Xrefs(SearchHit),
    Rename(SearchHit),
}

/// Parse `class {cid} field …` detail text back into a class id.
pub(crate) fn parse_class_id(detail: &str) -> Option<ClassId> {
    let mut parts = detail.split_whitespace();
    if parts.next() == Some("class") {
        parts.next()?.parse::<u64>().ok().map(ClassId::new)
    } else {
        None
    }
}

fn xref_button_menu(
    resp: &egui::Response,
    actions: &Arc<Mutex<Vec<XrefAction>>>,
    func: FuncId,
    addr: u64,
) {
    let actions_c = actions.clone();
    let addr_str = format!("{addr:#x}");
    resp.clone().context_menu(move |ui| {
        if ui.button("Go to Site").clicked() {
            actions_c
                .lock()
                .unwrap()
                .push(XrefAction::Goto(func, Some(addr)));
            ui.close_menu();
        }
        if ui.button("Copy Address").clicked() {
            ui.ctx().copy_text(addr_str.clone());
            ui.close_menu();
        }
    });
}

fn xref_pool_menu(resp: &egui::Response, actions: &Arc<Mutex<Vec<XrefAction>>>, pool: PoolIdx) {
    let actions_c = actions.clone();
    resp.clone().context_menu(move |ui| {
        if ui.button("Show Xrefs").clicked() {
            actions_c
                .lock()
                .unwrap()
                .push(XrefAction::Target(XrefTarget::Pool(pool)));
            ui.close_menu();
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_escapes_controls_and_truncates() {
        assert_eq!(
            sanitize_string_preview("a\nb\rc\td\0e", 100),
            "a\\nb\\rc\\td\\0e"
        );
        assert_eq!(
            sanitize_string_preview("x\u{1}y\u{7f}z", 100),
            "x\\x01y\\x7fz"
        );
        // Vietnamese/Unicode passes through untouched.
        assert_eq!(
            sanitize_string_preview("tiếng Việt ← →", 100),
            "tiếng Việt ← →"
        );
        let cut = sanitize_string_preview("abcdefghij", 4);
        assert!(cut.starts_with("abcd") && cut.ends_with('…'), "{cut}");
        assert_eq!(cut.chars().count(), 5);
        assert_eq!(sanitize_string_preview("short", 90), "short");
    }

    #[test]
    fn flat_parts_prefix_and_ctor_rules() {
        // Class prefix added when missing.
        let (prefix, method) = func_flat_parts("List", "add", false);
        assert_eq!(prefix.as_deref(), Some("List"));
        assert_eq!(method, "add");
        // Dart VM default constructor "ClassName." -> "ClassName.new".
        let (prefix, method) = func_flat_parts("UnsupportedError", "UnsupportedError.", false);
        assert_eq!(prefix.as_deref(), Some("UnsupportedError"));
        assert_eq!(method, "new");
        // Already-prefixed raw names are not doubled.
        let (prefix, method) = func_flat_parts("List", "List.add", false);
        assert_eq!(prefix, None);
        assert_eq!(method, "List.add");
        // User renames stay verbatim.
        let (prefix, method) = func_flat_parts("List", "myOwnName", true);
        assert_eq!(prefix, None);
        assert_eq!(method, "myOwnName");
        let (prefix, method) = func_flat_parts("UnsupportedError", "UnsupportedError.", true);
        assert_eq!(prefix, None);
        assert_eq!(method, "UnsupportedError.");
        // Bare ctor form without class metadata.
        let (_, method) = func_flat_parts("", "ArgumentError.", false);
        assert_eq!(method, "ArgumentError.new");
    }

    #[test]
    fn highlight_finds_every_match() {
        let parts = highlight_parts("List.addAll and add", "add", false);
        let matched: Vec<&str> = parts
            .iter()
            .filter(|(_, m)| *m)
            .map(|(s, _)| s.as_str())
            .collect();
        assert_eq!(matched, vec!["add", "add"]);
        // Case-sensitive misses different case.
        let parts = highlight_parts("AddADD", "add", true);
        assert!(parts.iter().all(|(_, m)| !m), "{parts:?}");
        let parts = highlight_parts("AddADD", "add", false);
        assert_eq!(parts.iter().filter(|(_, m)| *m).count(), 2);
        // Empty query -> single plain segment.
        assert_eq!(
            highlight_parts("abc", "", false),
            vec![("abc".to_owned(), false)]
        );
    }

    #[test]
    fn search_sort_orders_by_columns() {
        let mut hits = vec![
            SearchHit {
                kind: HitKind::String,
                id: 0x10,
                func: None,
                display: "zebra".into(),
                detail: "pool 0x10".into(),
                class_name: String::new(),
            },
            SearchHit {
                kind: HitKind::Function,
                id: 0x2000,
                func: Some(FuncId::new(0x2000)),
                display: "apple".into(),
                detail: "dart:core :: List".into(),
                class_name: "List".into(),
            },
        ];
        sort_search_hits(
            &mut hits,
            SearchSort {
                col: SearchSortCol::Name,
                asc: true,
            },
        );
        assert_eq!(hits[0].display, "apple");
        sort_search_hits(
            &mut hits,
            SearchSort {
                col: SearchSortCol::Name,
                asc: false,
            },
        );
        assert_eq!(hits[0].display, "zebra");
        // Display/address composition helpers.
        let f = &hits[1];
        assert_eq!(search_hit_display(f), "List.apple");
        let s = &hits[0];
        assert_eq!(search_hit_address(s), "pp+0x10");
        let heap = SearchHit {
            kind: HitKind::String,
            id: HEAP_POOL_BASE + 5,
            func: None,
            display: "x".into(),
            detail: String::new(),
            class_name: String::new(),
        };
        assert_eq!(
            search_hit_address(&heap),
            format!("heap:{:#x}", HEAP_POOL_BASE + 5)
        );
    }

    #[test]
    fn search_columns_fit_inside_panel_width() {
        let total = 960.0_f32;
        let name_w = search_name_col_width(total);
        // Fixed columns + 36px overhead for separators/spacing fit inside total.
        assert!(
            SEARCH_COL_TYPE_W + SEARCH_COL_ADDR_W + name_w + SEARCH_COL_DETAIL_W + 36.0 <= total
        );
        // Very narrow panels clamp to the minimum readable name width.
        assert_eq!(search_name_col_width(200.0), 60.0);
    }
}
