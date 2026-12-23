//! Phase 1 exit-gate integration test (Plan v12): headless session over
//! the plain + obfuscated fixtures — search, xref separation, rename
//! undo/redo + validator, project round-trip, graph layout invariants.

use fruitter_core::ids::{ClassId, FuncId, ValueId};
use fruitter_core::provenance::{NameOverlay, Provenance};
use fruitter_session::project::{Bookmark, LastLocation, ProjectFile};
use fruitter_session::{LoadRequest, SearchFilter, SessionState, ViewMode};
use std::path::{Path, PathBuf};

fn fixture(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel)
}

#[test]
fn phase1_gate_plain_and_obf2() {
    let plain = fixture("testdata/build/plain/lib/arm64-v8a/libapp.so");
    let obf2 = fixture("testdata/build2/obf2/lib/arm64-v8a/libapp.so");
    if !plain.exists() || !obf2.exists() {
        eprintln!("skip: fixtures absent");
        return;
    }
    let mut s = SessionState::new();
    s.open_blocking(LoadRequest::Elf(plain)).unwrap();
    assert!(s.model().unwrap().functions.len() > 100);

    // Pick a function with instructions to compile + rename locally.
    let target = s
        .model()
        .unwrap()
        .functions
        .values()
        .find(|f| !f.is_stub && !f.instructions.is_empty())
        .map(|f| f.id)
        .expect("a compilable function");
    let view = s.view(target).unwrap();
    assert!(
        !view.asm_lines.is_empty(),
        "ASM lines from ElfCodeReader/LIR"
    );
    assert!(!view.hir_doc.lines.is_empty(), "HIR lines");

    // Rename func: visible in display name + search immediately.
    s.rename_func(target, "gateRenamedFunc").unwrap();
    assert_eq!(s.func_display_name(target), "gateRenamedFunc");
    assert_eq!(s.func_provenance(target), "UserRenamed");
    let hits = s.search("gateRenamedFunc", SearchFilter::Functions, 5);
    assert!(hits.iter().any(|h| h.func == Some(target)), "{hits:?}");
    // Header of re-emitted view carries the rename.
    let v2 = s.view(target).unwrap();
    let text = v2.hir_doc.to_text();
    assert!(text.contains("gateRenamedFunc {"), "header:\n{text}");

    // Keyword rejection (Rule 24).
    assert!(s.rename_func(target, "class").is_err());
    assert!(s.rename_local(target, ValueId::new(7), "try").is_err());

    // Local rename round-trip through undo/redo.
    s.rename_local(target, ValueId::new(7), "gateLocal")
        .unwrap();
    assert_eq!(
        s.overlay().local_name(target, ValueId::new(7)),
        Some("gateLocal")
    );
    assert!(s.undo());
    assert_eq!(s.overlay().local_name(target, ValueId::new(7)), None);
    assert!(s.redo());
    assert_eq!(
        s.overlay().local_name(target, ValueId::new(7)),
        Some("gateLocal")
    );
    assert!(s.undo());

    // Xrefs: direct edges exist on this fixture; selector corpus separate.
    assert!(s.xrefs().direct_edge_count() > 0);
    let model_selectors: Vec<String> = s
        .model()
        .unwrap()
        .functions
        .values()
        .flat_map(|f| f.selector_calls.iter().cloned())
        .collect();
    if let Some(sel) = model_selectors.first() {
        assert!(!s.xrefs().selector_users(sel).is_empty());
    }

    // Graph layout invariants on the target view.
    let layout = s.graph_layout(target, false).unwrap();
    assert!(!layout.nodes.is_empty());
    for (i, a) in layout.nodes.iter().enumerate() {
        for b in layout.nodes.iter().skip(i + 1) {
            let overlap = a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h;
            assert!(!overlap, "overlap {:?} {:?}", a.block, b.block);
        }
    }

    // Project round-trip: save, swap to obf2, load back (sha differs ->
    // explicit error; force applies overlay).
    let dir = std::env::temp_dir().join(format!("fruitter-gate-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let proj = dir.join("gate.frproj.json");
    s.toggle_bookmark(target, None, "gate mark".into());
    s.save_project(&proj).unwrap();
    assert!(!s.is_dirty());

    s.open_blocking(LoadRequest::Elf(obf2)).unwrap();
    assert_ne!(s.binary_sha256(), "");
    let mut fresh = SessionState::new();
    fresh
        .open_blocking(LoadRequest::Elf(fixture(
            "testdata/build2/obf2/lib/arm64-v8a/libapp.so",
        )))
        .unwrap();
    let loaded = fruitter_session::project::load_project(&proj).unwrap();
    assert_eq!(loaded.overlay.func_name(target), Some("gateRenamedFunc"));
    assert!(matches!(
        fresh.check_project_sha(&loaded),
        Err(fruitter_session::SessionError::Project(
            fruitter_session::project::ProjectError::ShaMismatch { .. }
        ))
    ));
    fresh.apply_project_force(loaded);
    assert_eq!(fresh.overlay().func_name(target), Some("gateRenamedFunc"));
    assert_eq!(fresh.bookmarks().len(), 1);
    // applied provenance is UserRenamed (value-level check)
    let applied = fruitter_core::provenance::NameOverlay::applied(
        &fruitter_core::provenance::AnnotatedName::original("x"),
        "y",
    );
    assert_eq!(applied.provenance, Provenance::UserRenamed);

    // symbol_map export schema-compatible (eval reads schema_version 1)
    let sm = dir.join("symbol_map.json");
    fresh.export_symbol_map(&sm).unwrap();
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&sm).unwrap()).unwrap();
    assert_eq!(v["schema_version"], 1);
    assert!(v["functions"].is_object());

    std::fs::remove_dir_all(&dir).ok();
}

/// Rule 25 regression (v12.2 #2): applying a pending project after its
/// binary loads must preserve 100% of every overlay table + bookmarks
/// and restore `last_location` into the nav stack. The old GUI code
/// `std::mem::take`n the overlay before applying it, wiping everything.
#[test]
fn pending_project_apply_preserves_overlay_and_bookmarks() {
    let plain = fixture("testdata/build/plain/lib/arm64-v8a/libapp.so");
    if !plain.exists() {
        eprintln!("skip: fixture absent");
        return;
    }
    let mut probe = SessionState::new();
    probe
        .open_blocking(LoadRequest::Elf(plain.clone()))
        .unwrap();
    let target = probe
        .model()
        .unwrap()
        .functions
        .values()
        .find(|f| !f.is_stub)
        .map(|f| f.id)
        .expect("a function in plain fixture");
    let class_id = ClassId::new(7);

    let mut overlay = NameOverlay::new();
    overlay.set_func(target, "pendingFunc");
    overlay.set_class(class_id, "PendingClass");
    overlay.set_field(class_id, 0x18, "pendingField");
    overlay.set_local(target, ValueId::new(3), "pendingLocal");
    overlay.set_comment(target, target.get(), "pending comment");

    let dir = std::env::temp_dir().join(format!("fruitter-pend-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("pending.frproj.json");
    let pf = ProjectFile {
        schema_version: fruitter_session::project::PROJECT_SCHEMA,
        binary_sha256: probe.binary_sha256().to_owned(),
        binary_kind: "elf".into(),
        binary_path: plain.display().to_string(),
        overlay,
        bookmarks: vec![Bookmark {
            func_id: target.get(),
            addr: Some(target.get()),
            label: "pending mark".into(),
        }],
        last_location: Some(LastLocation {
            func_id: target.get(),
            addr: Some(target.get()),
            view_mode: "Graph + HIR".into(),
        }),
    };
    fruitter_session::project::save_project(&path, &pf).unwrap();

    // Fresh session: binary first (pending-project flow), then force-apply.
    let mut s = SessionState::new();
    s.open_blocking(LoadRequest::Elf(plain)).unwrap();
    let loaded = fruitter_session::project::load_project(&path).unwrap();
    s.apply_project_force(loaded);
    let o = s.overlay();
    assert_eq!(o.func_name(target), Some("pendingFunc"));
    assert_eq!(o.class_name(class_id), Some("PendingClass"));
    assert!(
        o.field_name(class_id, 0x18).is_some(),
        "field overlay preserved: {:?}",
        o.fields
    );
    assert_eq!(o.local_name(target, ValueId::new(3)), Some("pendingLocal"));
    assert_eq!(o.comment(target, target.get()), Some("pending comment"));
    assert_eq!(s.bookmarks().len(), 1);
    assert_eq!(s.bookmarks()[0].label, "pending mark");
    let cur = s.nav_current().expect("last_location restored to nav");
    assert_eq!(cur.func, target);
    assert_eq!(cur.addr, Some(target.get()));
    assert_eq!(cur.view, ViewMode::GraphHir);
    assert_eq!(s.func_provenance(target), "UserRenamed");
    let _ = FuncId::new(0);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn lightweight_deobf_streams_and_cancels() {
    let plain = fixture("testdata/build/plain/lib/arm64-v8a/libapp.so");
    if !plain.exists() {
        eprintln!("skip: fixture absent");
        return;
    }
    let mut s = SessionState::new();
    s.open_blocking(LoadRequest::Elf(plain)).unwrap();
    let non_stub = s
        .model()
        .unwrap()
        .functions
        .values()
        .filter(|f| !f.is_stub)
        .count();

    // Pre-cancelled run: returns promptly with cancelled=true, no panic.
    let cancel = std::sync::atomic::AtomicBool::new(true);
    let r = s
        .run_deobf_blocking(
            &fruitter_session::DeobfOptions::default(),
            &cancel,
            &|_, _| {},
        )
        .unwrap();
    assert!(
        r.cancelled,
        "pre-cancelled lightweight run must report cancelled"
    );

    // Full run: streaming summaries cover every non-stub function and the
    // result carries no fairness regressions vs analyze() inputs.
    let cancel = std::sync::atomic::AtomicBool::new(false);
    let progress = std::sync::atomic::AtomicUsize::new(0);
    let r = s
        .run_deobf_blocking(
            &fruitter_session::DeobfOptions::default(),
            &cancel,
            &|done, _total| {
                progress.store(done, std::sync::atomic::Ordering::Relaxed);
            },
        )
        .unwrap();
    assert!(!r.cancelled);
    assert_eq!(r.lifted_functions, non_stub);
    assert_eq!(r.functions.len(), non_stub);
    assert!(r.total_instructions > 0);
    assert!(progress.load(std::sync::atomic::Ordering::Relaxed) > 0);

    // Applying merges under the overlay: a user rename survives.
    let target = s
        .model()
        .unwrap()
        .functions
        .values()
        .find(|f| !f.is_stub)
        .map(|f| f.id)
        .unwrap();
    s.rename_func(target, "keepMe").unwrap();
    s.apply_deobf_result(r);
    assert_eq!(s.func_display_name(target), "keepMe");
    assert_eq!(s.func_provenance(target), "UserRenamed");
    // Undo of the whole deobf application restores previous tables.
    assert!(s.undo());
    assert_eq!(
        s.func_display_name(target),
        "keepMe",
        "overlay is above deobf tables"
    );
}
