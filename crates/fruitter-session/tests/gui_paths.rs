//! Phase 3/4 interactive-path verification at the session layer — the
//! exact calls the GUI panels make on click/double-click/rename:
//! compile view -> ASM<->HIR sync both ways -> graph layout -> rename a
//! callee and observe propagation into the caller's re-emitted HIR ->
//! undo/redo. Runs on the plan's named fixture addresses.

use fruitter_core::ids::FuncId;
use fruitter_core::mir::MirOp;
use fruitter_session::{LoadRequest, SessionState};
use std::path::{Path, PathBuf};
use std::time::Instant;

fn fixture(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel)
}

fn check_fixture(rel: &str, addr: u64, label: &str) {
    let path = fixture(rel);
    if !path.exists() {
        eprintln!("skip {label}: fixture absent");
        return;
    }
    let mut s = SessionState::new();
    s.open_blocking(LoadRequest::Elf(path)).unwrap();

    // Resolve the plan address (function start or mid-function) the same
    // way the Jump dialog does.
    let func = s
        .search_index()
        .func_at_addr(addr)
        .unwrap_or_else(|| panic!("{label}: no function contains {addr:#x}"));
    let containing = s.func_info(func).unwrap();
    assert!(
        addr >= containing.addr && addr < containing.addr + containing.size,
        "{label}: addr {addr:#x} outside func {:#x}..{:#x}",
        containing.addr,
        containing.addr + containing.size
    );

    // Compile exactly like the Code tab does on selection.
    let t0 = Instant::now();
    let view = s.view(func).unwrap();
    let compile_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert!(
        !view.asm_lines.is_empty(),
        "{label}: ASM panel would be empty"
    );
    assert!(
        !view.hir_doc.lines.is_empty(),
        "{label}: HIR panel would be empty"
    );
    eprintln!(
        "[gui-paths] {label}: func {:#x} asm={} hir_lines={} blocks={} compile={compile_ms:.1}ms",
        func.get(),
        view.asm_lines.len(),
        view.hir_doc.lines.len(),
        view.mir.blocks.len()
    );

    // ASM -> HIR sync: a meaningful share of ASM addresses must map to
    // HIR lines (the click path in gui/src/code.rs `sync_from_addr`).
    let asm_mapped = view
        .asm_lines
        .iter()
        .filter(|l| view.sync_map.addr_to_hir_lines.contains_key(&l.addr))
        .count();
    assert!(asm_mapped > 0, "{label}: no ASM->HIR sync mappings");
    // HIR -> ASM sync (click path in `sync_from_hir_line`).
    let hir_mapped = view.sync_map.hir_line_to_addrs.len();
    assert!(hir_mapped > 0, "{label}: no HIR->ASM sync mappings");
    eprintln!(
        "[gui-paths] {label}: asm_mapped={asm_mapped}/{} hir_mapped_lines={hir_mapped}",
        view.asm_lines.len()
    );

    // Graph layout (Space toggle target in Graph+HIR mode).
    match s.graph_layout(func, false) {
        Ok(layout) => {
            assert!(!layout.nodes.is_empty());
            assert!(!layout.edges.is_empty(), "{label}: graph has no edges");
            // 0-overlap invariant of the rendered canvas nodes.
            for (i, a) in layout.nodes.iter().enumerate() {
                for b in layout.nodes.iter().skip(i + 1) {
                    let overlap =
                        a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h;
                    assert!(
                        !overlap,
                        "{label}: graph nodes {:?} {:?} overlap",
                        a.block, b.block
                    );
                }
            }
            eprintln!(
                "[gui-paths] {label}: graph nodes={} edges={}",
                layout.nodes.len(),
                layout.edges.len()
            );
        }
        Err(e) => {
            // Acceptable only for genuinely huge functions (Scale Guard).
            assert!(
                view.mir.blocks.len() > fruitter_session::MAX_GRAPH_BLOCKS,
                "{label}: graph_layout failed for a small function: {e}"
            );
            eprintln!(
                "[gui-paths] {label}: graph scale-guarded ({} blocks)",
                view.mir.blocks.len()
            );
        }
    }

    // Live rename propagation: rename a direct callee, the caller's
    // freshly obtained view (clicking away and back in the GUI) must show
    // the new name at the call site; undo/redo must toggle it. Some
    // callees render via selector text instead of a direct call site in
    // this function, so probe a few distinct targets; fall back to
    // renaming the function itself (header propagation) if none render.
    let mut callees: Vec<FuncId> = Vec::new();
    for ins in &view.mir.instructions {
        if let MirOp::CallStatic {
            target: Some(t), ..
        } = &ins.op
            && !callees.contains(t)
        {
            callees.push(*t);
        }
    }
    let mut propagated = false;
    for callee in callees.iter().take(4) {
        s.rename_func(*callee, "guiProbeRenamed").unwrap();
        let text = s.view(func).unwrap().hir_doc.to_text();
        if text.contains("guiProbeRenamed") {
            propagated = true;
            assert!(s.undo());
            assert!(
                !s.view(func)
                    .unwrap()
                    .hir_doc
                    .to_text()
                    .contains("guiProbeRenamed"),
                "{label}: undo did not retract rename"
            );
            assert!(s.redo());
            assert!(
                s.view(func)
                    .unwrap()
                    .hir_doc
                    .to_text()
                    .contains("guiProbeRenamed"),
                "{label}: redo did not reapply rename"
            );
            eprintln!(
                "[gui-paths] {label}: rename callee {:#x} propagates at call site + undo/redo ok",
                callee.get()
            );
            break;
        }
        assert!(s.undo(), "{label}: undo after non-propagating probe");
    }
    if !propagated {
        s.rename_func(func, "guiProbeSelf").unwrap();
        let text = s.view(func).unwrap().hir_doc.to_text();
        assert!(
            text.contains("guiProbeSelf {"),
            "{label}: self rename did not reach header:\n{text}"
        );
        assert!(s.undo());
        assert!(
            !s.view(func)
                .unwrap()
                .hir_doc
                .to_text()
                .contains("guiProbeSelf {")
        );
        assert!(s.redo());
        assert!(
            s.view(func)
                .unwrap()
                .hir_doc
                .to_text()
                .contains("guiProbeSelf {")
        );
        eprintln!("[gui-paths] {label}: rename self propagates to header + undo/redo ok");
    }
    let _ = FuncId::new(0);
}

#[test]
fn phase34_paths_stress_compass_immich() {
    check_fixture(
        "testdata/build_stress/obf2/lib/arm64-v8a/libapp.so",
        0x20baf4,
        "stress",
    );
    check_fixture(
        "testdata/oss/compass_app/obf2/lib/arm64-v8a/libapp.so",
        0x3bdd78,
        "compass",
    );
    check_fixture(
        "testdata/oss/immich/obf2/lib/arm64-v8a/libapp.so",
        0x13c1ff0,
        "immich",
    );
}
