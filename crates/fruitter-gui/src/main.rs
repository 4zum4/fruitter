//! Fruitter desktop GUI entry point (Plan v12).
//!
//! Long-lived-process hygiene (Playbook §2): a panic hook dumps a crash
//! log with a backtrace; the app additionally auto-saves the overlay to
//! an `.autosave.json` sibling periodically while dirty, so renames are
//! never lost to a crash. Event-driven repaint only — no poll loop.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod code;
mod panels;
mod theme;

use std::io::Write as _;

fn install_panic_hook() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let backtrace = std::backtrace::Backtrace::force_capture();
        let mut msg = String::new();
        msg.push_str("=== fruitter-gui panic ===\n");
        msg.push_str(&format!("{info}\n"));
        msg.push_str(&format!(
            "thread: {:?}\n\n{backtrace}\n",
            std::thread::current().id()
        ));
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open("fruitter-gui-crash.log")
        {
            let _ = f.write_all(msg.as_bytes());
        }
        eprintln!("{msg}");
        default_hook(info);
    }));
}

fn main() -> eframe::Result<()> {
    install_panic_hook();
    // Default CLI args support: `fruitter-gui [path]` opens an ELF/Blutter
    // dir/project directly.
    let initial = std::env::args().nth(1).map(std::path::PathBuf::from);
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Fruitter — Flutter AOT RE")
            .with_inner_size([1280.0, 740.0])
            .with_min_inner_size([960.0, 580.0]),
        ..Default::default()
    };
    eframe::run_native(
        "Fruitter",
        options,
        Box::new(move |cc| Ok(Box::new(app::FruitterApp::new(cc, initial)))),
    )
}
