//! Long-running Phase 6 performance measurement on the 155k-function
//! dump (`libapp.so.dump.so` in the repo root). Ignored by default:
//!   cargo test -p fruitter-session --test perf155 -- --ignored --nocapture
//! Prints timings/RSS/INTERN sizes for load, search, compile, rename,
//! graph layout and binary-swap pruning. Numbers are environment-specific;
//! the Phase 6 targets are: open 40k funcs ~5-10s (frontend parse shared
//! with CLI dominates), compile 1 func <30ms, rename+re-emit <5ms,
//! search <15ms over 155k.

use fruitter_core::mir::MirOp;
use fruitter_session::{LoadRequest, SearchFilter, SessionState};
use std::path::Path;
use std::time::Instant;

fn root() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[cfg(windows)]
fn peak_rss_mb() -> f64 {
    #[repr(C)]
    struct Counters {
        cb: u32,
        page_faults: u32,
        peak_ws: usize,
        ws: usize,
        quota_peak_paged: usize,
        quota_paged: usize,
        quota_peak_nonpaged: usize,
        quota_nonpaged: usize,
        pagefile: usize,
        peak_pagefile: usize,
    }
    #[link(name = "psapi")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut std::ffi::c_void;
        fn GetProcessMemoryInfo(
            process: *mut std::ffi::c_void,
            counters: *mut Counters,
            cb: u32,
        ) -> i32;
    }
    let mut c = Counters {
        cb: std::mem::size_of::<Counters>() as u32,
        page_faults: 0,
        peak_ws: 0,
        ws: 0,
        quota_peak_paged: 0,
        quota_paged: 0,
        quota_peak_nonpaged: 0,
        quota_nonpaged: 0,
        pagefile: 0,
        peak_pagefile: 0,
    };
    let ok = unsafe { GetProcessMemoryInfo(GetCurrentProcess(), &mut c, c.cb) };
    if ok != 0 {
        (c.peak_ws as f64) / (1024.0 * 1024.0)
    } else {
        0.0
    }
}

#[cfg(not(windows))]
fn peak_rss_mb() -> f64 {
    0.0
}

#[test]
#[ignore = "long-running perf measurement over the 155k-function dump"]
fn perf_on_155k_dump() {
    let dump = root().join("libapp.so.dump.so");
    if !dump.exists() {
        eprintln!("skip: libapp.so.dump.so absent");
        return;
    }
    let mut s = SessionState::new();
    let t0 = Instant::now();
    s.open_blocking(LoadRequest::Elf(dump)).unwrap();
    let load_s = t0.elapsed().as_secs_f64();
    let funcs = s.model().unwrap().functions.len();
    let intern_after_load = fruitter_core::lir::intern_table_len();
    eprintln!(
        "[perf155] open+indexes: {load_s:.2}s funcs={funcs} intern={intern_after_load} peakRSS={:.0}MB",
        peak_rss_mb()
    );
    assert!(funcs > 100_000, "expected the 155k dump, got {funcs}");

    // Search timings over the full corpus (function substring, pool
    // string substring, mid-function address).
    let probe_func = s
        .model()
        .unwrap()
        .functions
        .values()
        .find(|f| f.raw_name.len() >= 8 && !f.is_stub)
        .unwrap();
    let probe_name = probe_func.raw_name.clone();
    let probe_addr = probe_func.addr;
    let pool_probe = s
        .model()
        .unwrap()
        .pool
        .values()
        .find_map(|e| match e {
            fruitter_core::snapshot::PoolEntry::String(v) if v.len() >= 8 => Some(v.clone()),
            _ => None,
        })
        .unwrap_or_default();

    let time_search = |label: &str, q: &str, filter: SearchFilter| {
        let reps = 7;
        let t = Instant::now();
        let mut total_hits = 0usize;
        for _ in 0..reps {
            total_hits += s.search(q, filter, 60).len();
        }
        let avg_ms = t.elapsed().as_secs_f64() * 1000.0 / reps as f64;
        eprintln!(
            "[perf155] search {label} ({q:?}): {avg_ms:.2}ms avg hits={}",
            total_hits / reps
        );
        avg_ms
    };
    let q1 = &probe_name[..probe_name.len().min(6)];
    let a1 = time_search("function-substring", q1, SearchFilter::Functions);
    let q2 = &pool_probe[..pool_probe.len().min(6)];
    let a2 = time_search("string-substring", q2, SearchFilter::Strings);
    let a3 = time_search(
        "address-mid-func",
        &format!("{:#x}", probe_addr + 8),
        SearchFilter::Addresses,
    );
    // Worst cases: rare substrings with no early-exit hits (full scan).
    let a4 = time_search("function-rare", "zzqqxxyynomatch", SearchFilter::Functions);
    let a5 = time_search("string-rare", "zzqqxxyynomatch", SearchFilter::Strings);
    assert!(
        a1 < 500.0 && a2 < 500.0 && a3 < 500.0 && a4 < 500.0 && a5 < 500.0,
        "search regressed badly"
    );

    // Compile one fresh function + graph layout.
    let target = probe_func.id;
    let t = Instant::now();
    let view = s.view(target).unwrap();
    let compile_ms = t.elapsed().as_secs_f64() * 1000.0;
    eprintln!(
        "[perf155] compile func {:#x}: {compile_ms:.1}ms (lift {:.1}ms hir {:.1}ms) blocks={}",
        target.get(),
        view.lift_ms,
        view.hir_ms,
        view.mir.blocks.len()
    );
    let t = Instant::now();
    let layout = s.graph_layout(target, false);
    let layout_ms = t.elapsed().as_secs_f64() * 1000.0;
    eprintln!(
        "[perf155] graph_layout: {layout_ms:.1}ms ok={}",
        layout.is_ok()
    );

    // Rename a callee: includes re-emit of the caller's cached view.
    if let Some(callee) = view.mir.instructions.iter().find_map(|ins| match &ins.op {
        MirOp::CallStatic {
            target: Some(t), ..
        } => Some(*t),
        _ => None,
    }) {
        let t = Instant::now();
        s.rename_func(callee, "perfProbeRenamed").unwrap();
        eprintln!(
            "[perf155] rename+reemit: {:.1}ms",
            t.elapsed().as_secs_f64() * 1000.0
        );
        assert!(s.undo());
    }

    // Binary swap: old model drops on the pool thread, then INTERN prunes.
    let plain = root().join("testdata/build/plain/lib/arm64-v8a/libapp.so");
    if plain.exists() {
        let intern_before = fruitter_core::lir::intern_table_len();
        let t = Instant::now();
        s.open_blocking(LoadRequest::Elf(plain)).unwrap();
        // set_loaded drops the old model asynchronously on the pool, then
        // prunes INTERN there; poll until the shrink is observable.
        let mut intern_after = fruitter_core::lir::intern_table_len();
        while intern_after >= intern_before && t.elapsed() < std::time::Duration::from_secs(120) {
            std::thread::sleep(std::time::Duration::from_secs(2));
            intern_after = fruitter_core::lir::intern_table_len();
        }
        eprintln!(
            "[perf155] swap-to-plain+prune: {:.2}s intern {intern_before} -> {intern_after} peakRSS={:.0}MB",
            t.elapsed().as_secs_f64(),
            peak_rss_mb()
        );
        assert!(
            intern_after < intern_before,
            "INTERN must shrink after swapping away from the 155k dump"
        );
    }
}
