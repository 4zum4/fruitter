//! End-to-end pipeline test on a synthetic obfuscated/plain pair:
//! siggen -> analyze -> eval must recover every original name.

use std::path::{Path, PathBuf};
use std::process::Command;

fn temp_dir() -> PathBuf {
    temp_dir_named("main")
}

fn temp_dir_named(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("fruitter-pipeline-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn run_status(args: &[&Path]) -> std::process::ExitStatus {
    Command::new(env!("CARGO_BIN_EXE_fruitter"))
        .args(args)
        .status()
        .unwrap()
}

fn run(args: &[&Path]) {
    let status = Command::new(env!("CARGO_BIN_EXE_fruitter"))
        .args(args)
        .status()
        .unwrap();
    assert!(status.success(), "command failed: {args:?}");
}

#[test]
fn synthetic_paired_pipeline_recovers_all_names() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let plain = root.join("testdata/synthetic_plain");
    let obf = root.join("testdata/synthetic_blutter");
    let tmp = temp_dir();
    let sigs = tmp.join("sigs.json");
    let out = tmp.join("out");

    run(&[
        Path::new("siggen"),
        Path::new("--blutter"),
        &plain,
        Path::new("--out"),
        &sigs,
    ]);
    run(&[
        Path::new("analyze"),
        Path::new("--blutter"),
        &obf,
        Path::new("--sig-db"),
        &sigs,
        Path::new("--out"),
        &out,
        Path::new("--emit"),
        Path::new("map"),
    ]);
    let eval_path = out.join("eval.json");
    run(&[
        Path::new("eval"),
        Path::new("--obf-map"),
        &out.join("symbol_map.json"),
        Path::new("--ground-truth"),
        &plain,
        Path::new("--out"),
        &eval_path,
    ]);

    let value: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&eval_path).unwrap()).unwrap();
    let f1 = value["f1"].as_f64().unwrap();
    let pairs = value["pairs"].as_u64().unwrap();
    let obfuscated = value["obfuscated"].as_u64().unwrap();
    assert_eq!(pairs, 4);
    assert_eq!(obfuscated, 4);
    assert!(f1 > 0.99, "F1 too low: {f1}");
    assert_eq!(value["precision"].as_f64().unwrap(), 1.0);
    assert_eq!(value["recall"].as_f64().unwrap(), 1.0);

    std::fs::remove_dir_all(&tmp).ok();
}

#[test]
fn signature_db_version_lock_is_enforced() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let plain = root.join("testdata/synthetic_plain");
    let obf = root.join("testdata/synthetic_blutter");
    let tmp = temp_dir_named("siglock");
    let sigs = tmp.join("sigs.json");
    run(&[
        Path::new("siggen"),
        Path::new("--blutter"),
        &plain,
        Path::new("--out"),
        &sigs,
    ]);
    // Tamper with the pointer mode recorded in the DB meta.
    let mut value: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&sigs).unwrap()).unwrap();
    value["meta"]["pointer_mode"] = serde_json::Value::String("Uncompressed64".to_owned());
    std::fs::write(&sigs, serde_json::to_string(&value).unwrap()).unwrap();

    // Without the override flag, analyze must reject the DB and fail.
    let out = tmp.join("out-locked");
    let status = run_status(&[
        Path::new("analyze"),
        Path::new("--blutter"),
        &obf,
        Path::new("--sig-db"),
        &sigs,
        Path::new("--out"),
        &out,
        Path::new("--emit"),
        Path::new("map"),
    ]);
    assert!(
        !status.success(),
        "analyze must hard-reject an incompatible SignatureDb without --allow-sig-version-mismatch"
    );

    // With the flag, analyze proceeds (scores penalized 0.80x in Pass 2).
    let out2 = tmp.join("out-allowed");
    let status = run_status(&[
        Path::new("analyze"),
        Path::new("--blutter"),
        &obf,
        Path::new("--sig-db"),
        &sigs,
        Path::new("--allow-sig-version-mismatch"),
        Path::new("--out"),
        &out2,
        Path::new("--emit"),
        Path::new("map"),
    ]);
    assert!(
        status.success(),
        "analyze must proceed with --allow-sig-version-mismatch"
    );

    std::fs::remove_dir_all(&tmp).ok();
}
