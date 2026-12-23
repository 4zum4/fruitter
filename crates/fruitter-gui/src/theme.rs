//! Dark reverse-engineering theme (Plan v12 Phase 2, v12.3 #4/#6):
//! shared palette for addresses, mnemonics, registers, strings,
//! comments and user renames, plus the layered chrome colors
//! (navbar / statusbar / tabbar / toolbar), Unicode font fallbacks
//! for both families, the egui_dock style, and a rectangular
//! progress bar that never collapses into a pill at 0%.

use egui::{
    Color32, FontData, FontDefinitions, FontFamily, Rounding, Sense, Stroke, Vec2, Visuals,
};

pub const PANEL: Color32 = Color32::from_rgb(0x16, 0x1b, 0x22);
pub const ADDR: Color32 = Color32::from_rgb(0x8b, 0x94, 0x9e);
pub const MNEMONIC: Color32 = Color32::from_rgb(0xff, 0x7b, 0x72);
pub const MNEMONIC_BRANCH: Color32 = Color32::from_rgb(0xd2, 0x98, 0x22);
pub const REGISTER: Color32 = Color32::from_rgb(0x79, 0xc8, 0xff);
pub const STRING_LIT: Color32 = Color32::from_rgb(0xa5, 0xd6, 0xa7);
pub const COMMENT: Color32 = Color32::from_rgb(0x6e, 0x76, 0x81);
pub const USER_RENAMED: Color32 = Color32::from_rgb(0x3f, 0xb9, 0x50);
pub const SELECTION: Color32 = Color32::from_rgb(0x1f, 0x3a, 0x5f);
pub const HIGHLIGHT_TOKEN: Color32 = Color32::from_rgb(0x3a, 0x4a, 0x2a);

// Layered chrome (v12.3 #6): navbar reads as a distinct slate-gray
// band, the statusbar sits one step darker, tabs/rows are layered
// between them so each region is tellable apart at a glance.
pub const NAVBAR_BG: Color32 = Color32::from_rgb(0x2b, 0x30, 0x38);
pub const NAVBAR_BORDER: Color32 = Color32::from_rgb(0x44, 0x4c, 0x56);
pub const STATUSBAR_BG: Color32 = Color32::from_rgb(0x23, 0x28, 0x30);
pub const TABBAR_BG: Color32 = Color32::from_rgb(0x21, 0x26, 0x2d);
pub const TOOLBAR_BG: Color32 = Color32::from_rgb(0x1c, 0x21, 0x28);
pub const ROW_HOVER: Color32 = Color32::from_rgb(0x1f, 0x26, 0x30);
pub const ACCENT: Color32 = Color32::from_rgb(0x2f, 0x81, 0xf7);
pub const CLASS_PREFIX: Color32 = Color32::from_rgb(0x79, 0xc8, 0xff);

// CFG edge colors (Phase 4)
pub const EDGE_THEN: Color32 = Color32::from_rgb(0x3f, 0xb9, 0x50);
pub const EDGE_OTHERWISE: Color32 = Color32::from_rgb(0xf8, 0x51, 0x49);
pub const EDGE_FALLTHROUGH: Color32 = Color32::from_rgb(0x58, 0xa6, 0xff);
pub const EDGE_HANDLER: Color32 = Color32::from_rgb(0xd2, 0x99, 0x22);
pub const EDGE_BACK: Color32 = Color32::from_rgb(0xbc, 0x8c, 0xff);

pub fn dark_visuals() -> Visuals {
    let mut visuals = Visuals::dark();
    visuals.panel_fill = PANEL;
    visuals.window_fill = Color32::from_rgb(0x0d, 0x11, 0x17);
    visuals.override_text_color = Some(Color32::from_rgb(0xe6, 0xed, 0xf3));
    visuals.selection.bg_fill = SELECTION;
    visuals
}

pub fn apply_theme(ctx: &egui::Context) {
    ctx.set_visuals(dark_visuals());
    // Plan v14 #5: snappier tooltips when sweeping over HIR spans.
    ctx.style_mut(|style| style.interaction.tooltip_delay = 0.25);

    // Unicode fallback chains for BOTH families (v12.3 #4), deduplicated
    // by file path (plan v14 #3): shared fonts (`segoeui.ttf`,
    // `seguisym.ttf`, the single CJK font) are loaded into
    // `font_data` exactly once and referenced by both families, saving
    // ~35-40 MB RAM on Windows (`msyh.ttc` alone is 19.7 MB).
    let mut fonts = FontDefinitions::default();
    install_font_chains(&mut fonts);
    ctx.set_fonts(fonts);
}

/// First existing path in `candidates`, if any.
fn first_existing(candidates: &[&'static str]) -> Option<&'static str> {
    candidates
        .iter()
        .copied()
        .find(|p| std::path::Path::new(p).exists())
}

/// Load `path` into `fonts.font_data` at most once (keyed by path in
/// `loaded`); returns the shared font key. Both families reference the
/// same key, so the bytes exist exactly once in memory.
fn ensure_font_loaded(
    fonts: &mut FontDefinitions,
    loaded: &mut std::collections::HashMap<String, String>,
    path: &str,
) -> Option<String> {
    if let Some(key) = loaded.get(path) {
        return Some(key.clone());
    }
    let bytes = std::fs::read(path).ok()?;
    let stem = std::path::Path::new(path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("font")
        .to_ascii_lowercase();
    let mut key = format!("fruitter-{stem}");
    let mut n = 1;
    while fonts.font_data.contains_key(&key) {
        n += 1;
        key = format!("fruitter-{stem}-{n}");
    }
    fonts.font_data.insert(
        key.clone(),
        std::sync::Arc::new(FontData::from_owned(bytes)),
    );
    loaded.insert(path.to_owned(), key.clone());
    Some(key)
}

/// Install the deduplicated Proportional + Monospace chains (plan v14
/// #3): one shared `segoeui.ttf`/`seguisym.ttf`, only the FIRST existing
/// CJK font (`msyh.ttc` else `malgun.ttf`), and only the FIRST existing
/// monospace font (`CascadiaMono.ttf` else `consola.ttf`).
pub(crate) fn install_font_chains(fonts: &mut FontDefinitions) {
    let mut loaded: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let segoeui = ensure_font_loaded(fonts, &mut loaded, r"C:\Windows\Fonts\segoeui.ttf");
    let seguisym = ensure_font_loaded(fonts, &mut loaded, r"C:\Windows\Fonts\seguisym.ttf");
    let cjk_path = first_existing(&[
        r"C:\Windows\Fonts\msyh.ttc",
        r"C:\Windows\Fonts\malgun.ttf",
        r"C:\Windows\Fonts\Nirmala.ttf",
    ]);
    let cjk = cjk_path.and_then(|p| ensure_font_loaded(fonts, &mut loaded, p));
    let mono_path = first_existing(&[
        r"C:\Windows\Fonts\CascadiaMono.ttf",
        r"C:\Windows\Fonts\consola.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/usr/share/fonts/truetype/noto/NotoSansMono-Regular.ttf",
        "/System/Library/Fonts/Supplemental/Courier New.ttf",
    ]);
    let mono = mono_path.and_then(|p| ensure_font_loaded(fonts, &mut loaded, p));
    let prop_platform: Vec<String> = [
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
        "/System/Library/Fonts/Supplemental/Arial Unicode.ttf",
    ]
    .iter()
    .filter_map(|p| ensure_font_loaded(fonts, &mut loaded, p))
    .collect();

    let mut prop: Vec<String> = Vec::new();
    for k in [segoeui.clone(), seguisym.clone(), cjk.clone()]
        .into_iter()
        .flatten()
    {
        prop.push(k);
    }
    prop.extend(prop_platform);
    let mut mono_chain: Vec<String> = Vec::new();
    if let Some(k) = mono.clone() {
        mono_chain.push(k);
    }
    for k in [segoeui, seguisym, cjk].into_iter().flatten() {
        mono_chain.push(k);
    }
    for (family, names) in [
        (FontFamily::Proportional, prop),
        (FontFamily::Monospace, mono_chain),
    ] {
        let entry = fonts.families.entry(family).or_default();
        for (i, name) in names.into_iter().enumerate() {
            entry.insert(i, name);
        }
    }
}

/// egui_dock chrome (v12.3 #6): gray tab bar, clear panel separators,
/// accent-tinted active tab.
pub fn dock_style(ctx: &egui::Context) -> egui_dock::Style {
    let mut style = egui_dock::Style::from_egui(&ctx.style());
    style.tab_bar.bg_fill = TABBAR_BG;
    style.tab_bar.hline_color = NAVBAR_BORDER;
    style.separator.color_idle = NAVBAR_BORDER;
    style.separator.color_hovered = ACCENT;
    style.separator.color_dragged = ACCENT;
    style.separator.width = 2.0;
    style.tab.active.bg_fill = PANEL;
    style.tab.active.outline_color = ACCENT;
    style.tab.focused.bg_fill = PANEL;
    style.tab.focused.outline_color = ACCENT;
    style.tab.hovered.bg_fill = ROW_HOVER;
    style.tab.inactive.bg_fill = TABBAR_BG;
    style.tab.tab_body.bg_fill = PANEL;
    style.tab.tab_body.stroke = Stroke::new(1.0_f32, NAVBAR_BORDER);
    style.main_surface_border_stroke = Stroke::new(1.0_f32, NAVBAR_BORDER);
    style
}

/// Rectangular progress bar (v12.3 #6): `egui::ProgressBar` rounds by
/// height/2, collapsing to a dot at 0%. This widget always renders a
/// full `width x 16` track rectangle with a square fill and centered
/// percentage text.
pub fn rect_progress_bar(
    ui: &mut egui::Ui,
    progress: f32,
    width: f32,
    label: Option<&str>,
) -> egui::Response {
    let progress = progress.clamp(0.0, 1.0);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width.max(1.0), 16.0), Sense::hover());
    let painter = ui.painter_at(rect);
    let rounding = Rounding::same(1.5);
    painter.rect_filled(rect, rounding, Color32::from_rgb(0x16, 0x1b, 0x22));
    painter.rect_stroke(
        rect,
        rounding,
        Stroke::new(1.0_f32, Color32::from_rgb(0x48, 0x4f, 0x58)),
    );
    let fill_w = (rect.width() - 2.0) * progress;
    if fill_w > 0.5 {
        let fill_rect = egui::Rect::from_min_size(
            rect.min + Vec2::new(1.0, 1.0),
            Vec2::new(fill_w, rect.height() - 2.0),
        );
        painter.rect_filled(fill_rect, Rounding::same(1.0), ACCENT);
    }
    let text = label
        .map(str::to_owned)
        .unwrap_or_else(|| format!("{:.0}%", progress * 100.0));
    painter.text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        text,
        egui::FontId::monospace(10.0),
        Color32::from_rgb(0xe6, 0xed, 0xf3),
    );
    resp
}

/// Dart AOT fixed-register tints (v12.2 #6): `x27`/`pp` (object pool),
/// `x26`/`thr` (thread), `x22`/`null`, `x28`/`heap`, plus `sp`/`fp`/`lr`.
pub const DART_PP: Color32 = Color32::from_rgb(0xf0, 0x88, 0x3e);
pub const DART_THR: Color32 = Color32::from_rgb(0xbc, 0x8c, 0xff);
pub const DART_NULL: Color32 = Color32::from_rgb(0xf8, 0x51, 0x49);
pub const DART_HEAP: Color32 = Color32::from_rgb(0x39, 0xc5, 0xcf);

/// Tint for a Dart fixed register token, `None` for ordinary tokens.
pub fn dart_register_color(token: &str) -> Option<Color32> {
    match token {
        "x27" | "w27" | "pp" => Some(DART_PP),
        "x26" | "w26" | "thr" => Some(DART_THR),
        "x22" | "w22" | "null" => Some(DART_NULL),
        "x28" | "w28" | "heap" => Some(DART_HEAP),
        "x15" | "sp" | "fp" | "x29" | "lr" | "x30" => Some(REGISTER),
        _ => None,
    }
}

/// Syntax tint for an ASM mnemonic.
pub fn mnemonic_color(mnemonic: &str) -> Color32 {
    let m = mnemonic.to_ascii_lowercase();
    if m.starts_with('b')
        || m == "cbz"
        || m == "cbnz"
        || m == "tbz"
        || m == "tbnz"
        || m == "ret"
        || m == "br"
        || m == "blr"
    {
        MNEMONIC_BRANCH
    } else if m.starts_with('l') || m.starts_with('s') {
        MNEMONIC
    } else {
        Color32::from_rgb(0xd2, 0xa8, 0xff)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Plan v14 #3: each font file is loaded at most once into
    /// `font_data` — no two entries share the same file bytes via
    /// distinct allocations (shared keys are `Arc`-identical).
    #[test]
    fn font_dedup_loads_each_file_once() {
        let mut fonts = FontDefinitions::default();
        install_font_chains(&mut fonts);
        let mut ptrs: Vec<*const FontData> = fonts
            .font_data
            .values()
            .map(std::sync::Arc::as_ptr)
            .collect();
        let total = ptrs.len();
        ptrs.sort_by_key(|p| *p as usize);
        ptrs.dedup();
        assert_eq!(
            ptrs.len(),
            total,
            "duplicate FontData allocations after dedup: {total} entries, {} unique",
            ptrs.len()
        );
        // At most the shared set (segoeui/seguisym + 1 CJK + 1 mono +
        // platform extras that exist) may be added beyond defaults:
        // crucially `msyh.ttc` and `malgun.ttf` are never both present.
        let keys: Vec<&String> = fonts.font_data.keys().collect();
        assert!(
            !(keys.iter().any(|k| k.contains("msyh")) && keys.iter().any(|k| k.contains("malgun"))),
            "both CJK fonts loaded: {keys:?}"
        );
        assert!(
            !(keys.iter().any(|k| k.contains("cascadia"))
                && keys.iter().any(|k| k.contains("consola"))),
            "both mono fonts loaded: {keys:?}"
        );
    }
}
