//! Phase S gate (sampled): Dart 3.6.2 memory dump functions lift with
//! clean SSA/MIR/HIR verification. A full analyze sweep over all
//! ~155k dump functions exceeds reasonable test time, so this samples
//! ~400 functions evenly across the address range (including giant
//! scale-guarded ones) and verifies each. Full-sweep numbers are in
//! docs/empirical_baseline_v8.md.

use fruitter_frontend::{SnapshotFrontend, native_elf::NativeElfStubFrontend};
use fruitter_lifter::ArchLifter;
use std::path::Path;

#[test]
fn dump362_sample_lifts_clean() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let dump = root.join("libapp.so.dump.so");
    if !dump.exists() {
        eprintln!("skip: libapp.so.dump.so absent");
        return;
    }
    let model = NativeElfStubFrontend.parse(&dump).expect("dump parse");
    assert_eq!(model.dart_version.as_deref(), Some("3.6.2"));
    assert_eq!(
        model
            .warnings
            .iter()
            .filter(|w| w.contains("bad refs, 0") || w.contains("0 bad refs"))
            .count(),
        1,
        "expected bad_refs==0 warning in {:?}",
        model.warnings
    );
    let mut funcs: Vec<_> = model.functions.values().filter(|f| !f.is_stub).collect();
    funcs.sort_by_key(|f| f.addr);
    let stride = (funcs.len() / 400).max(1);
    let sample: Vec<_> = funcs.iter().step_by(stride).take(400).collect();
    assert!(sample.len() >= 100, "sample too small: {}", sample.len());
    let lifter = fruitter_lifter::arm64();
    let mut checked = 0usize;
    for f in &sample {
        let lifted = lifter.lift(&model, f);
        let ssa_errors = fruitter_core::verify_ssa(&lifted.cfg, &lifted.ssa);
        assert!(
            ssa_errors.is_empty(),
            "{:#x}: ssa errors {:?}",
            f.addr,
            &ssa_errors[..ssa_errors.len().min(3)]
        );
        let mir_errors = fruitter_core::verify_mir(&lifted.mir);
        assert!(
            mir_errors.is_empty(),
            "{:#x}: mir errors {:?}",
            f.addr,
            &mir_errors[..mir_errors.len().min(3)]
        );
        let (text, _, emitted) = fruitter_emit::structurer::emit_hir_function_ex(
            &lifted.mir,
            Some(&model),
            None,
            Some(f),
            None,
        );
        let hir_errors = fruitter_emit::hir_verify::verify_hir_output(&lifted.mir, &emitted, &text);
        assert!(
            hir_errors.is_empty(),
            "{:#x}: hir errors {:?}",
            f.addr,
            &hir_errors[..hir_errors.len().min(3)]
        );
        checked += 1;
    }
    eprintln!("dump362 sample checked={checked}");
}
