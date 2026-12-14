//! Phase M: closed-loop purely-Rust pipeline (no Blutter anywhere):
//! `siggen --elf` (plain App1) -> `sigmerge` -> `analyze --elf` (App2 obf2)
//! -> `eval` against the Dart obfuscation map. Skipped when fixtures absent.

use std::path::Path;
use std::process::Command;

fn run(args: &[&std::ffi::OsStr]) {
    let status = Command::new(env!("CARGO_BIN_EXE_fruitter"))
        .args(args)
        .status()
        .unwrap();
    assert!(status.success(), "fruitter {args:?} failed: {status}");
}

#[test]
fn pure_rust_closed_loop_siggen_analyze_eval() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let plain = root.join("testdata/build/plain/lib/arm64-v8a/libapp.so");
    let obf2 = root.join("testdata/build2/obf2/lib/arm64-v8a/libapp.so");
    let obf_map = root.join("testdata/out2/obfuscation_map.json");
    if !plain.exists() || !obf2.exists() || !obf_map.exists() {
        eprintln!("skip: native fixtures absent");
        return;
    }
    let dir = std::env::temp_dir().join(format!("fruitter-pureloop-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sigs = dir.join("native_sigs.json");
    let corpus = dir.join("native_corpus.json");
    let out = dir.join("out");
    let eval_out = dir.join("eval.json");

    run(&[
        std::ffi::OsStr::new("siggen"),
        std::ffi::OsStr::new("--elf"),
        plain.as_os_str(),
        std::ffi::OsStr::new("--out"),
        sigs.as_os_str(),
        std::ffi::OsStr::new("--dart-version"),
        std::ffi::OsStr::new("3.11.0"),
        std::ffi::OsStr::new("--arch"),
        std::ffi::OsStr::new("android-arm64"),
    ]);
    run(&[
        std::ffi::OsStr::new("sigmerge"),
        std::ffi::OsStr::new("--in"),
        sigs.as_os_str(),
        std::ffi::OsStr::new("--out"),
        corpus.as_os_str(),
    ]);
    run(&[
        std::ffi::OsStr::new("analyze"),
        std::ffi::OsStr::new("--elf"),
        obf2.as_os_str(),
        std::ffi::OsStr::new("--sig-db"),
        corpus.as_os_str(),
        std::ffi::OsStr::new("--out"),
        out.as_os_str(),
        std::ffi::OsStr::new("--emit"),
        std::ffi::OsStr::new("map"),
    ]);
    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(out.join("report.json")).unwrap()).unwrap();
    assert_eq!(
        report["hir_verify_errors"].as_array().unwrap().len(),
        0,
        "hir errors: {:?}",
        report["hir_verify_errors"]
    );
    assert_eq!(
        report["verify_errors"].as_array().unwrap().len(),
        0,
        "verify errors: {:?}",
        report["verify_errors"]
    );
    run(&[
        std::ffi::OsStr::new("eval"),
        std::ffi::OsStr::new("--obf-map"),
        out.join("symbol_map.json").as_os_str(),
        std::ffi::OsStr::new("--ground-truth"),
        plain.as_os_str(),
        std::ffi::OsStr::new("--obfuscation-map"),
        obf_map.as_os_str(),
        std::ffi::OsStr::new("--out"),
        eval_out.as_os_str(),
    ]);
    let eval: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&eval_out).unwrap()).unwrap();
    let precision = eval["precision"].as_f64().unwrap();
    let renamed = eval["renamed"].as_u64().unwrap();
    assert!(renamed > 0, "pure-Rust loop renamed nothing: {eval}");
    // v8 Phase R gate: >= 350 evaluated renames at precision >= 0.98 on
    // the pure-Rust (--elf siggen + sigmerge) pipeline.
    assert!(
        renamed >= 350,
        "pure-Rust loop renamed {renamed} < 350 (v8 Phase R gate): {eval}"
    );
    assert!(
        precision >= 0.98,
        "pure-Rust loop precision {precision} < 0.98 (renamed={renamed}): {eval}"
    );
    std::fs::remove_dir_all(&dir).ok();
}
