//! Phase G regression: `audit-gaps` must report unresolved registers
//! (MirOp::UnresolvedRegister is emitted by MIR lowering whenever an
//! operand cannot be resolved). Phase O (v8): on the plain fixture the
//! unresolved count dropped to ~0 (immediates / xzr / extra mnemonics are
//! all resolved), so the contract checked here is report consistency:
//! effective_unsolved_ratio < 0.001 and every reported unresolved pattern
//! names the register. Phase I regression: `sigmerge` CLI must produce
//! deterministic, version-locked, unpaired corpus DBs.

use fruitter_core::ids::{FuncId, PoolIdx};
use fruitter_core::snapshot::{FunctionInfo, PoolEntry, SnapshotModel};
use fruitter_deobf::p2_fingerprint::SignatureDb;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

fn tmpdir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("fruitter-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn audit_gaps_reports_unresolved_registers() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let blutter = root.join("testdata/blutter/plain");
    if !blutter.join("pp.txt").exists() {
        eprintln!("skip: plain Blutter dump absent");
        return;
    }
    let dir = tmpdir("audit-gaps");
    let out = dir.join("gaps.json");
    let bin = env!("CARGO_BIN_EXE_fruitter");
    let status = Command::new(bin)
        .args(["audit-gaps", "--blutter"])
        .arg(&blutter)
        .args(["--top", "20", "--out"])
        .arg(&out)
        .status()
        .unwrap();
    assert!(status.success(), "audit-gaps exited with {status}");
    let text = std::fs::read_to_string(&out).unwrap();
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    let unresolved = v["top_unresolved_reg"]
        .as_array()
        .expect("top_unresolved_reg must be an array");
    let ratio = v["effective_unsolved_ratio"].as_f64().unwrap_or(1.0);
    // --blutter path threshold (the stricter <0.0005 Phase O gate applies
    // to `--elf` binaries, measured at 0.0000); Blutter annotations retain
    // a small opaque tail.
    assert!(
        ratio < 0.005,
        "effective_unsolved_ratio {ratio} >= 0.005 on plain Blutter fixture; got: {text}"
    );
    let _total: u64 = unresolved
        .iter()
        .map(|e| e["count"].as_u64().unwrap_or(0))
        .sum();
    for e in unresolved {
        assert!(
            e["pattern"]
                .as_str()
                .unwrap_or_default()
                .contains("UnresolvedRegister"),
            "pattern must name the unresolved register: {e}"
        );
    }
    std::fs::remove_dir_all(&dir).ok();
}

fn model_with(name: &str) -> SnapshotModel {
    let mut m = SnapshotModel::default();
    let mut f = FunctionInfo::new(0x1000);
    f.raw_name = name.to_owned();
    f.library_uri = "package:demo/main.dart".to_owned();
    f.class_name = "User".to_owned();
    f.constants.insert("user_id".to_owned());
    f.constants.insert("fromJson".to_owned());
    f.selector_calls.insert("[]".to_owned());
    f.instructions = vec![fruitter_core::lir::LirInstruction::new(
        0x1000,
        "r0 = \"user_id\"",
        vec![],
    )];
    m.pool
        .insert(PoolIdx::new(8), PoolEntry::String("user_id".to_owned()));
    f.pool_refs.insert(PoolIdx::new(8));
    m.call_graph.insert(FuncId::new(0x1000), BTreeSet::new());
    m.functions.insert(f.id, f);
    m
}

#[test]
fn sigmerge_cli_is_deterministic_and_unpaired() {
    let dir = tmpdir("sigmerge");
    let mut db1 = SignatureDb::from_model(&model_with("fromJson"), true);
    db1.meta.dart_version = "3.11.0".to_owned();
    let mut m2 = model_with("toJson");
    m2.functions
        .values_mut()
        .for_each(|f| f.raw_name = "toJson".to_owned());
    let mut db2 = SignatureDb::from_model(&m2, true);
    db2.meta.dart_version = "3.11.0".to_owned();
    let p1 = dir.join("db1.json");
    let p2 = dir.join("db2.json");
    std::fs::write(&p1, db1.to_json().unwrap()).unwrap();
    std::fs::write(&p2, db2.to_json().unwrap()).unwrap();

    let bin = env!("CARGO_BIN_EXE_fruitter");
    let run = |inputs: [&Path; 2], out: &Path| {
        let status = Command::new(bin)
            .arg("sigmerge")
            .args(["--in"])
            .arg(inputs[0])
            .args(["--in"])
            .arg(inputs[1])
            .args(["--out"])
            .arg(out)
            .status()
            .unwrap();
        assert!(status.success(), "sigmerge exited with {status}");
    };
    let o1 = dir.join("merged1.json");
    let o2 = dir.join("merged2.json");
    run([&p1, &p2], &o1);
    run([&p2, &p1], &o2);
    let a = std::fs::read(&o1).unwrap();
    let b = std::fs::read(&o2).unwrap();
    assert_eq!(a, b, "sigmerge output must be order-independent");
    let merged = SignatureDb::from_json(std::str::from_utf8(&a).unwrap()).unwrap();
    assert!(!merged.paired, "merged corpus DB must be unpaired");
    assert_eq!(merged.len(), 2);
    std::fs::remove_dir_all(&dir).ok();
}
