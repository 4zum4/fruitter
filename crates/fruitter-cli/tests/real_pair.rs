//! Honest 3-tier evaluation on the real obfuscated Flutter apps (Phase B/C):
//! 1. `cross_app_sdk_corpus_eval` — sig DB from App 1 plain applied to App 2
//!    obf (and vice versa), `paired=false`. No same-app ground truth leaks.
//! 2. `zero_sig_app_semantic_recovery` — no `--sig-db`, no `--symbols`.
//! 3. `real_data_determinism` — SHA-256 of every output file, 1 vs 8 threads.
//!
//! Skipped when the generated data is absent.

use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn run_fruitter(args: &[&Path], rayon_threads: &str) {
    let status = Command::new(env!("CARGO_BIN_EXE_fruitter"))
        .args(args)
        .env("RAYON_NUM_THREADS", rayon_threads)
        .status()
        .unwrap();
    assert!(status.success(), "fruitter failed: {args:?}");
}

fn temp_dir(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("fruitter-real-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn hash_tree(root: &Path) -> BTreeMap<String, String> {
    fn walk(dir: &Path, base: &Path, out: &mut BTreeMap<String, String>) {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        entries.sort_by_key(|e| e.path());
        for e in entries {
            let path = e.path();
            if path.is_dir() {
                walk(&path, base, out);
            } else {
                let bytes = std::fs::read(&path).unwrap();
                let digest = Sha256::digest(&bytes);
                let rel = path
                    .strip_prefix(base)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                out.insert(rel, format!("{digest:x}"));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

struct AppCase {
    blutter_subdir: &'static str,
    out_subdir: &'static str,
    channel: &'static str,
    endpoint: &'static str,
}

const APP1: AppCase = AppCase {
    blutter_subdir: "testdata/blutter",
    out_subdir: "testdata/out",
    channel: "com.fruitter.test/bridge",
    endpoint: "https://api.fruitter.test/v1/profile",
};
const APP2: AppCase = AppCase {
    blutter_subdir: "testdata/blutter2",
    out_subdir: "testdata/out2",
    channel: "com.fruitter.second/inventory",
    endpoint: "https://warehouse.fruitter.test/api/v2/items",
};

fn analyze(
    case: &AppCase,
    tag: &str,
    sig_db: Option<&Path>,
    emit: &str,
    threads: &str,
) -> (PathBuf, serde_json::Value) {
    let root = root();
    let obf = root.join(case.blutter_subdir).join("obf2");
    let out = temp_dir(&format!(
        "{}-{tag}-{threads}",
        case.out_subdir.replace('/', "-")
    ));
    let mut args: Vec<&Path> = vec![
        Path::new("analyze"),
        Path::new("--blutter"),
        &obf,
        Path::new("--out"),
        &out,
        Path::new("--emit"),
        Path::new(emit),
    ];
    if let Some(sig) = sig_db {
        args.push(Path::new("--sig-db"));
        args.push(sig);
    }
    run_fruitter(&args, threads);
    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(out.join("report.json")).unwrap()).unwrap();
    (out, report)
}

fn eval_precision(case: &AppCase, out: &Path) -> serde_json::Value {
    let root = root();
    let plain = root.join(case.blutter_subdir).join("plain");
    let oracle = root.join(case.out_subdir).join("obfuscation_map.json");
    let eval_path = out.join("eval.json");
    run_fruitter(
        &[
            Path::new("eval"),
            Path::new("--obf-map"),
            &out.join("symbol_map.json"),
            Path::new("--ground-truth"),
            &plain,
            Path::new("--obfuscation-map"),
            &oracle,
            Path::new("--out"),
            &eval_path,
        ],
        "1",
    );
    serde_json::from_str(&std::fs::read_to_string(&eval_path).unwrap()).unwrap()
}

fn assert_clean_report(report: &serde_json::Value) {
    let effective = report["effective_unsolved_ratio"].as_f64().unwrap();
    assert!(
        effective < 0.10,
        "effective_unsolved_ratio regressed above 10%: {effective}"
    );
    assert_eq!(
        report["ssa_verify_errors"].as_array().unwrap().len(),
        0,
        "SSA verify errors: {:?}",
        report["ssa_verify_errors"]
            .as_array()
            .unwrap()
            .iter()
            .take(5)
            .collect::<Vec<_>>()
    );
    assert_eq!(report["verify_errors"].as_array().unwrap().len(), 0);
    assert_eq!(
        report["hir_verify_errors"].as_array().unwrap().len(),
        0,
        "HIR verify errors: {:?}",
        report["hir_verify_errors"]
            .as_array()
            .unwrap()
            .iter()
            .take(5)
            .collect::<Vec<_>>()
    );
    assert!(report["ssa_functions"].as_u64().unwrap() > 0);
}

fn cross_sig_copy(src: &Path, tag: &str) -> PathBuf {
    // Force paired=false: a genuine cross-app SDK corpus DB.
    let mut value: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(src).unwrap()).unwrap();
    value["paired"] = serde_json::Value::Bool(false);
    let dst = temp_dir(&format!("crosssig-{tag}")).join("sigs.json");
    std::fs::write(&dst, serde_json::to_string(&value).unwrap()).unwrap();
    dst
}

#[test]
fn cross_app_sdk_corpus_eval() {
    let root = root();
    if !root.join("testdata/blutter/obf2/pp.txt").exists()
        || !root.join("testdata/blutter2/obf2/pp.txt").exists()
        || !root.join("testdata/out/sigs.json").exists()
    {
        eprintln!("skip: run scripts/run_pipeline.ps1 to generate real-pair data");
        return;
    }
    // App 1 sigs -> App 2 obf.
    let sigs1 = cross_sig_copy(&root.join("testdata/out/sigs.json"), "app1");
    let (out2, report2) = analyze(&APP2, "cross2", Some(&sigs1), "map", "1");
    assert_clean_report(&report2);
    let eval2 = eval_precision(&APP2, &out2);
    let precision2 = eval2["precision"].as_f64().unwrap();
    assert!(
        precision2 >= 0.95,
        "cross-app (app1_sigs -> app2) precision regressed: {precision2} (recall={})",
        eval2["recall"]
    );

    // App 2 sigs -> App 1 obf.
    let sigs2 = cross_sig_copy(&root.join("testdata/out2/sigs.json"), "app2");
    let (out1, report1) = analyze(&APP1, "cross1", Some(&sigs2), "map", "1");
    assert_clean_report(&report1);
    let eval1 = eval_precision(&APP1, &out1);
    let precision1 = eval1["precision"].as_f64().unwrap();
    assert!(
        precision1 >= 0.95,
        "cross-app (app2_sigs -> app1) precision regressed: {precision1} (recall={})",
        eval1["recall"]
    );

    std::fs::remove_dir_all(&out1).ok();
    std::fs::remove_dir_all(&out2).ok();
}

#[test]
fn zero_sig_app_semantic_recovery() {
    let root = root();
    if !root.join("testdata/blutter/obf2/pp.txt").exists()
        || !root.join("testdata/blutter2/obf2/pp.txt").exists()
    {
        eprintln!("skip: run scripts/run_pipeline.ps1 to generate real-pair data");
        return;
    }
    let mut app1_report: Option<serde_json::Value> = None;
    for case in [&APP1, &APP2] {
        let (out, report) = analyze(case, "zero", None, "map", "1");
        assert_clean_report(&report);
        if case.out_subdir == APP1.out_subdir {
            app1_report = Some(report.clone());
        }
        // Pool-level anchors must be recovered with no sig DB / symbols.
        let anchors = report["anchors"].as_array().unwrap();
        let values: Vec<&str> = anchors.iter().filter_map(|a| a["value"].as_str()).collect();
        assert!(
            values.contains(&case.channel),
            "zero-sig channel anchor missing for {}: {values:?}",
            case.out_subdir
        );
        assert!(
            values.contains(&case.endpoint),
            "zero-sig endpoint anchor missing for {}: {values:?}",
            case.out_subdir
        );
        std::fs::remove_dir_all(&out).ok();
    }

    // App 1's dump contains bodies for the sample functions, so the def-use
    // selector pass must fire there. (App 2's obfuscated dump has no bodies
    // for its own sample functions — strings survive only in pp.txt — so
    // per-function votes are structurally impossible on that data; this is
    // a measured data limitation, recorded in docs/empirical_baseline.md.)
    let report = app1_report.expect("App 1 zero-sig report");
    let per_pass = &report["per_pass"];
    assert!(
        per_pass["p4_selector_json"].as_u64().unwrap() > 0,
        "zero-sig selector/JSON recovery regressed on App 1: {per_pass}"
    );
    assert!(
        per_pass["p4_anchors"].as_u64().unwrap() > 0,
        "zero-sig anchor votes regressed on App 1: {per_pass}"
    );

    // App 2's *plain* dump contains its sample bodies (measured: 4 asm
    // references to App2 strings vs 0 in obf2), so both p4 passes must
    // fire there in zero-sig mode. The obf2 limitation above is a
    // Blutter dump property, not a Fruitter selector defect.
    let plain2 = root.join("testdata/blutter2/plain");
    if plain2.join("pp.txt").exists() {
        let out_plain = temp_dir("app2-plain-zero");
        run_fruitter(
            &[
                Path::new("analyze"),
                Path::new("--blutter"),
                &plain2,
                Path::new("--out"),
                &out_plain,
                Path::new("--emit"),
                Path::new("map"),
            ],
            "1",
        );
        let report_plain: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(out_plain.join("report.json")).unwrap())
                .unwrap();
        let pp = &report_plain["per_pass"];
        assert!(
            pp["p4_selector_json"].as_u64().unwrap() > 0,
            "zero-sig selector votes missing on App 2 plain dump: {pp}"
        );
        assert!(
            pp["p4_anchors"].as_u64().unwrap() > 0,
            "zero-sig anchor votes missing on App 2 plain dump: {pp}"
        );
        std::fs::remove_dir_all(&out_plain).ok();
    }
}

#[test]
fn stress_app_adversarial_gates() {
    let root = root();
    let stress_obf = root.join("testdata/blutter_stress/obf2");
    if !stress_obf.join("pp.txt").exists() {
        eprintln!("skip: run scripts/build_stress_app.ps1 to generate stress data");
        return;
    }
    let case = AppCase {
        blutter_subdir: "testdata/blutter_stress",
        out_subdir: "testdata/out_stress",
        channel: "",
        endpoint: "",
    };
    let (out, report) = analyze(&case, "stress", None, "map", "1");
    let effective = report["effective_unsolved_ratio"].as_f64().unwrap();
    assert!(
        effective < 0.05,
        "stress effective_unsolved_ratio regressed: {effective}"
    );
    assert_clean_report(&report);
    let structured = report["structured_region_ratio"].as_f64().unwrap();
    assert!(
        structured >= 0.70,
        "stress structured_region_ratio regressed: {structured}"
    );
    let per_pass = &report["per_pass"];
    assert!(
        per_pass["p4_selector_json"].as_u64().unwrap() > 0,
        "stress selector/JSON recovery regressed: {per_pass}"
    );
    // Negative: the 1-key custom operator [] must not produce a rename to
    // its single key's camelCase field name on any function.
    let symbol_map: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(out.join("symbol_map.json")).unwrap())
            .unwrap();
    if let Some(funcs) = symbol_map["functions"].as_object() {
        for entry in funcs.values() {
            assert_ne!(
                entry["resolved_name"].as_str(),
                Some("onlyKey"),
                "false positive on 1-key custom operator []: {entry}"
            );
        }
    }
    std::fs::remove_dir_all(&out).ok();
}

#[test]
fn real_data_determinism() {
    let root = root();
    if !root.join("testdata/blutter/obf2/pp.txt").exists() {
        eprintln!("skip: run scripts/run_pipeline.ps1 to generate real-pair data");
        return;
    }
    let (out1, _) = analyze(&APP1, "det", None, "map,linear,structured", "1");
    let (out8, _) = analyze(&APP1, "det", None, "map,linear,structured", "8");
    let a = hash_tree(&out1);
    let b = hash_tree(&out8);
    assert_eq!(a.keys().collect::<Vec<_>>(), b.keys().collect::<Vec<_>>());
    for (k, v) in &a {
        assert_eq!(
            *v,
            b.get(k).cloned().unwrap_or_default(),
            "file differs between 1 and 8 rayon threads on real data: {k}"
        );
    }
    assert!(a.contains_key("linear/app/main.dart") || a.values().next().is_some());
    std::fs::remove_dir_all(&out1).ok();
    std::fs::remove_dir_all(&out8).ok();
}
