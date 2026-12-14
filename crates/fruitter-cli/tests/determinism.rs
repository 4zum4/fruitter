//! Byte-for-byte determinism regression: 1 rayon thread vs 8 threads.

use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

fn temp_dir(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("fruitter-det-{}-{name}", std::process::id()));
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

fn analyze(threads: &str, out: &Path) {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/synthetic_blutter");
    let status = Command::new(env!("CARGO_BIN_EXE_fruitter"))
        .arg("analyze")
        .arg("--blutter")
        .arg(&fixture)
        .arg("--out")
        .arg(out)
        .arg("--emit")
        .arg("map,linear")
        .env("RAYON_NUM_THREADS", threads)
        .status()
        .unwrap();
    assert!(status.success(), "analyze failed with {threads} threads");
}

#[test]
fn one_thread_and_eight_threads_produce_identical_bytes() {
    let out1 = temp_dir("one");
    let out8 = temp_dir("eight");
    analyze("1", &out1);
    analyze("8", &out8);
    let a = hash_tree(&out1);
    let b = hash_tree(&out8);
    assert_eq!(a.keys().collect::<Vec<_>>(), b.keys().collect::<Vec<_>>());
    for (k, v) in &a {
        assert_eq!(
            v,
            b.get(k).unwrap_or(&"<missing>".to_owned()),
            "file differs: {k}"
        );
    }
    assert!(a.contains_key("symbol_map.json"));
    assert!(a.contains_key("report.json"));
    std::fs::remove_dir_all(&out1).ok();
    std::fs::remove_dir_all(&out8).ok();
}
