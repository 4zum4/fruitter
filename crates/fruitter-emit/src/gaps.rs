//! Phase G telemetry: normalized Top-N gap patterns for OpaqueAsm,
//! UnresolvedRegister and HIR goto fallbacks. All aggregation is BTree-based
//! and sorted by (-count, pattern) for deterministic output.

use fruitter_core::ids::FuncId;
use fruitter_core::mir::MirOp;
use fruitter_core::snapshot::{FunctionInfo, SnapshotModel};
use fruitter_lifter::{ArchLifter, arm64};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GapEntry {
    pub pattern: String,
    pub count: usize,
    pub sample_addrs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GapReport {
    pub total_functions: usize,
    pub total_instructions: usize,
    pub effective_unsolved_ratio: f64,
    pub structured_region_ratio: f64,
    pub top_opaque: Vec<GapEntry>,
    pub top_unresolved_reg: Vec<GapEntry>,
    pub top_goto_fallbacks: Vec<GapEntry>,
    /// Phase W streaming verification (`--verify`): error counts over all
    /// functions (0 when verification was not requested).
    #[serde(default)]
    pub ssa_verify_errors: usize,
    #[serde(default)]
    pub verify_errors: usize,
    #[serde(default)]
    pub hir_verify_errors: usize,
    #[serde(default)]
    pub verify_samples: Vec<String>,
}

const KEEP_WORDS: &[&str] = &[
    "mov",
    "movz",
    "movk",
    "ldr",
    "ldur",
    "ldrh",
    "ldrb",
    "str",
    "stur",
    "strh",
    "strb",
    "stp",
    "ldp",
    "add",
    "sub",
    "cmp",
    "b",
    "bl",
    "blr",
    "ret",
    "tbz",
    "tbnz",
    "cbz",
    "cbnz",
    "fcmp",
    "fmul",
    "fadd",
    "fsub",
    "fdiv",
    "and",
    "orr",
    "eor",
    "lsl",
    "lsr",
    "asr",
    "ubfx",
    "sbfx",
    "sbfiz",
    "ubfiz",
    "bfi",
    "extr",
    "neg",
    "mvn",
    "mul",
    "sdiv",
    "udiv",
    "scvtf",
    "ucvtf",
    "fcvt",
    "fcvtzs",
    "fcvtzu",
    "fneg",
    "fabs",
    "fsqrt",
    "fnmul",
    "madd",
    "msub",
    "bic",
    "orn",
    "eon",
    "csel",
    "ccmp",
    "dmb",
    "brk",
    "nop",
    "true",
    "false",
    "null",
    "this",
    "final",
    "return",
    "goto",
    "if",
    "else",
    "while",
    "phi",
    "slot",
    "field",
    "param",
    "stub",
    "pool",
    "static",
    "global",
    "late",
    "init",
    "cmp_",
    "decompress",
    "classId",
    "dispatch",
    "smiTag",
    "smiUntag",
    "box",
    "unbox",
    "boxDouble",
    "unboxDouble",
    "call",
    "new",
];

fn is_word_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Normalize a raw disasm/annotation string into a grouping pattern:
/// hex addresses -> `0xHEX`, registers (`x12`/`w3`/`r7`) -> `rN`, standalone
/// decimals -> `IMM`, short obfuscated identifiers -> `SYM`.
pub fn normalize_gap_pattern(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut n = 0usize;
    while n < chars.len() {
        let c = chars[n];
        let boundary_before = n == 0 || !is_word_char(chars[n - 1]);
        // Hex literal 0x...
        if boundary_before && c == '0' && n + 1 < chars.len() && chars[n + 1] == 'x' {
            let mut j = n + 2;
            while j < chars.len() && chars[j].is_ascii_hexdigit() {
                j += 1;
            }
            if j > n + 2 {
                out.push_str("0xHEX");
                n = j;
                continue;
            }
        }
        // Identifier or register or number starting here.
        if boundary_before && (c.is_ascii_alphabetic() || c == '_' || c.is_ascii_digit()) {
            let start = n;
            while n < chars.len() && is_word_char(chars[n]) {
                n += 1;
            }
            let word: String = chars[start..n].iter().collect();
            let boundary_after = n >= chars.len() || !is_word_char(chars[n]);
            out.push_str(&normalize_word(&word, start == 0, boundary_after));
            continue;
        }
        out.push(c);
        n += 1;
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn normalize_word(word: &str, _first: bool, _boundary_after: bool) -> String {
    // Register: optional x/w/r prefix + digits (whole word).
    let reg_digits = word
        .strip_prefix(['x', 'w', 'r'])
        .filter(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()));
    if let Some(_digits) = reg_digits {
        return "rN".to_owned();
    }
    // Standalone decimal.
    if !word.is_empty() && word.chars().all(|c| c.is_ascii_digit()) {
        return "IMM".to_owned();
    }
    // FP/SIMD registers d0..d31 / q0..q31 / s0..s31 / v0..v31.
    let fp_digits = word
        .strip_prefix(['d', 'q', 's', 'v'])
        .filter(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()));
    if fp_digits.is_some() {
        return "rN".to_owned();
    }
    // Short obfuscated identifier -> SYM (keep real keywords/mnemonics).
    let alpha_start = word
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
    if alpha_start
        && word.len() <= 4
        && !KEEP_WORDS.contains(&word)
        && word.chars().any(|c| c.is_ascii_alphabetic())
    {
        return "SYM".to_owned();
    }
    word.to_owned()
}

type GapAgg = BTreeMap<String, (usize, BTreeSet<u64>)>;

fn record(agg: &mut GapAgg, pattern: String, addr: u64) {
    let entry = agg.entry(pattern).or_default();
    entry.0 += 1;
    entry.1.insert(addr);
}

fn rank(agg: &GapAgg, top: usize) -> Vec<GapEntry> {
    let mut entries: Vec<GapEntry> = agg
        .iter()
        .map(|(pattern, (count, addrs))| GapEntry {
            pattern: pattern.clone(),
            count: *count,
            sample_addrs: addrs.iter().take(5).map(|a| format!("0x{a:x}")).collect(),
        })
        .collect();
    entries.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| a.pattern.cmp(&b.pattern))
    });
    entries.truncate(top);
    entries
}

/// Build the gap report for a parsed model (lifts every function once).
/// With `verify`, additionally runs SSA/MIR/HIR verification per function
/// in streaming fashion (MIR dropped after each function; Phase W).
pub fn build_gap_report(model: SnapshotModel, top: usize) -> GapReport {
    build_gap_report_with_verify(model, top, false)
}

/// Streaming variant takes the model by value: per-function instructions
/// are taken out chunk by chunk and dropped after processing, so peak
/// RSS stays near the retained-metadata floor instead of model + all
/// lifted MIRs (Phase W: <4.5GB on the 155k-function dump).
pub fn build_gap_report_with_verify(
    mut model: SnapshotModel,
    top: usize,
    verify: bool,
) -> GapReport {
    let lifter = arm64();
    let mut opaque_agg: GapAgg = BTreeMap::new();
    let mut unresolved_agg: GapAgg = BTreeMap::new();
    let mut goto_agg: GapAgg = BTreeMap::new();
    let mut total_instructions = 0usize;
    let mut opaque_total = 0usize;
    let mut unresolved_total = 0usize;
    let mut structured = 0usize;
    let mut total_for_ratio = 0usize;
    let mut ssa_err_total = 0usize;
    let mut mir_err_total = 0usize;
    let mut hir_err_total = 0usize;
    let mut verify_samples: Vec<String> = Vec::new();

    let mut addrs: Vec<u64> = model
        .functions
        .values()
        .filter(|f| !f.is_stub)
        .map(|f| f.addr)
        .collect();
    addrs.sort_unstable();
    // Profiling and (env-gated, off by default): FRUITTER_AUDIT_LIMIT=N
    // samples N evenly-spaced functions instead of all of them.
    let slow_timing = std::env::var_os("FRUITTER_SLOW").is_some();
    if let Some(limit) = std::env::var_os("FRUITTER_AUDIT_LIMIT")
        .and_then(|v| v.to_string_lossy().parse::<usize>().ok())
        && limit > 0
        && addrs.len() > limit
    {
        let stride = addrs.len() / limit;
        addrs = addrs.into_iter().step_by(stride).take(limit).collect();
    }
    let total_functions = addrs.len();
    let mut slow_all: Vec<(u64, u64)> = Vec::new();

    // Streaming extraction (Phase W): move instructions out of the model
    // into per-function work items (metadata cloned lite, instructions
    // moved). Workers swap instructions into the lite copy to lift, then
    // drop them in parallel after processing — no chunk barrier and no
    // sequential main-thread drop of ~16M instructions (both cost minutes
    // on the 155k-function dump).
    struct WorkItem {
        meta: FunctionInfo,
        insns: Vec<fruitter_core::lir::LirInstruction>,
    }
    let mut items: Vec<WorkItem> = Vec::with_capacity(addrs.len());
    // Move (not clone) each FunctionInfo out of the model: metadata is
    // then held exactly once during the audit instead of duplicated as
    // lite copies alongside the model's entries (Phase W RSS). The
    // per-function lift/structurer paths only consult model.pool and
    // model.field_catalog, never model.functions.
    let count_variants = std::env::var_os("FRUITTER_AUDIT_TIMING").is_some();
    let (mut n_arith, mut n_asm, mut n_insn) = (0usize, 0usize, 0usize);
    for addr in &addrs {
        let Some(mut f) = model.functions.remove(&FuncId::new(*addr)) else {
            continue;
        };
        if count_variants {
            for ins in &f.instructions {
                n_insn += 1;
                if matches!(ins.op, fruitter_core::lir::LirOp::Arithmetic { .. }) {
                    n_arith += 1;
                }
                if !ins.asm_lines().is_empty() {
                    n_asm += 1;
                }
            }
        }
        let insns = std::mem::take(&mut f.instructions);
        items.push(WorkItem { meta: f, insns });
    }
    if count_variants {
        eprintln!(
            "[audit-timing] variants: insns={n_insn} arithmetic={n_arith} asm_nonempty={n_asm}"
        );
    }
    // NOTE: separate env from FRUITTER_TIMING — that one enables
    // per-function lifter eprintlns, which would flood stderr here.
    let timing = std::env::var_os("FRUITTER_AUDIT_TIMING").is_some();
    let t_extract = std::time::Instant::now();
    if timing {
        eprintln!("[audit-timing] extraction done, items={}", items.len());
    }
    // Parallel lift+emit per function; aggregation folds back in addr
    // order, so counts and sample lists are identical to sequential.
    {
        use rayon::prelude::*;
        struct One {
            total: usize,
            opaque: usize,
            unresolved: usize,
            opaque_recs: Vec<String>,
            unresolved_recs: Vec<String>,
            structured: usize,
            ratio_total: usize,
            goto_recs: Vec<String>,
            ssa_errors: usize,
            verify_errors: usize,
            hir_errors: usize,
            verify_samples: Vec<String>,
            dur_ms: u64,
        }
        // Cap worker count on huge models (Phase W RSS): concurrent
        // giant-function lifts are the transient peak driver.
        let big_model = items.len() > 50_000;
        // Dedicated drop thread (Phase W): freeing ~16M instructions on
        // workers hammers shared interned-string refcounts across cores;
        // a single drop thread serializes the frees (uncontended) and
        // overlaps them with compute instead of stalling workers.
        let (drop_tx, drop_handle) = if big_model {
            let (tx, rx) = std::sync::mpsc::channel::<Vec<fruitter_core::lir::LirInstruction>>();
            let handle = std::thread::spawn(move || {
                while let Ok(done) = rx.recv() {
                    drop(done);
                }
            });
            (
                Some(std::sync::Arc::new(std::sync::Mutex::new(tx))),
                Some(handle),
            )
        } else {
            (None, None)
        };
        let mut compute_parts = || {
            items
                .par_iter_mut()
                .map(|item| {
                    let t_fn = std::time::Instant::now();
                    // Swap this function's instructions into the lite
                    // FunctionInfo for lift/structurer, which read
                    // `f.instructions`; they are dropped below on this
                    // worker thread once processed.
                    std::mem::swap(&mut item.meta.instructions, &mut item.insns);
                    let f = &item.meta;
                    let lifted = lifter.lift(&model, f);
                    // Pipeline parity (Plan v10 Phase Z.1): SSA is verified
                    // on the raw lifted program, then the MIR runs through
                    // the same `p1_abi_normalize` as `analyze`/`inspect`
                    // before MIR verification, HIR emission and HIR
                    // verification — one normalized MIR per path.
                    let mut ssa_errs = Vec::new();
                    if verify {
                        ssa_errs = fruitter_core::verify_ssa(&lifted.cfg, &lifted.ssa);
                    }
                    let mut mir = lifted.mir;
                    let mut one = One {
                        total: mir.instructions.len(),
                        opaque: mir.opaque_count,
                        unresolved: mir.unresolved_reg_count,
                        opaque_recs: Vec::new(),
                        unresolved_recs: Vec::new(),
                        structured: 0,
                        ratio_total: 0,
                        goto_recs: Vec::new(),
                        ssa_errors: 0,
                        verify_errors: 0,
                        hir_errors: 0,
                        verify_samples: Vec::new(),
                        dur_ms: 0,
                    };
                    if verify {
                        one.ssa_errors = ssa_errs.len();
                        for e in ssa_errs.iter().take(2) {
                            one.verify_samples
                                .push(format!("{:x}: ssa: {}", f.addr, e.message));
                        }
                    }
                    for ins in &mir.instructions {
                        match &ins.op {
                            MirOp::OpaqueAsm { reason, disasm, .. } => {
                                let raw = format!("{reason} :: {disasm}");
                                one.opaque_recs.push(normalize_gap_pattern(&raw));
                            }
                            MirOp::UnresolvedRegister(reg) => {
                                one.unresolved_recs.push(normalize_gap_pattern(&format!(
                                    "UnresolvedRegister({reg})"
                                )));
                            }
                            _ => {}
                        }
                    }
                    fruitter_deobf::p1_abi_normalize::normalize(&mut mir);
                    if verify {
                        let mir_errs = fruitter_core::verify_mir(&mir);
                        one.verify_errors = mir_errs.len();
                        for e in mir_errs.iter().take(2) {
                            one.verify_samples
                                .push(format!("{:x}: mir: {}", f.addr, e.message));
                        }
                    }
                    let (hir_text, stats, emitted) = crate::structurer::emit_hir_function_ex(
                        &mir,
                        Some(&model),
                        None,
                        Some(f),
                        None,
                    );
                    if verify {
                        let hir_errs =
                            crate::hir_verify::verify_hir_output(&mir, &emitted, &hir_text);
                        one.hir_errors = hir_errs.len();
                        for e in hir_errs.iter().take(2) {
                            one.verify_samples
                                .push(format!("{:x}: hir: {:?}", f.addr, e.kind));
                        }
                    }
                    one.structured = stats.structured_instructions;
                    one.ratio_total = stats.total_instructions;
                    let mut last_construct = String::new();
                    for line in hir_text.lines() {
                        let t = line.trim();
                        if t.starts_with("if (") || t.starts_with("while (") {
                            last_construct = t.to_owned();
                        }
                        if t.starts_with("goto L_") {
                            let raw = if last_construct.is_empty() {
                                t.to_owned()
                            } else {
                                format!("{last_construct} -> {t}")
                            };
                            let pat = normalize_gap_pattern(&raw)
                                .replace("L_HEX", "L_BLK")
                                .replace("L_0xHEX", "L_BLK");
                            one.goto_recs.push(pat);
                        }
                    }
                    if slow_timing {
                        one.dur_ms = t_fn.elapsed().as_millis() as u64;
                    }
                    // Free this function's instructions: hand to the
                    // dedicated drop thread on huge models, else drop
                    // inline on this worker.
                    let done = std::mem::take(&mut item.meta.instructions);
                    match &drop_tx {
                        Some(tx) => {
                            let _ = tx.lock().unwrap().send(done);
                        }
                        None => drop(done),
                    }
                    one
                })
                .collect::<Vec<One>>()
        };
        let audit_threads = std::env::var_os("FRUITTER_AUDIT_THREADS")
            .and_then(|v| v.to_string_lossy().parse::<usize>().ok())
            .filter(|&n| n > 0);
        // Default 4 workers on huge models: measured on the 155k-function
        // dump, 8 workers run ~25s faster but push peak RSS ~0.9GB higher
        // (transient arena commits), breaching the <4.5GB gate; 4 workers
        // meet both gates (Phase W).
        let parts: Vec<One> = if big_model || audit_threads.is_some() {
            let threads = audit_threads.unwrap_or(4);
            match rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .stack_size(64 * 1024 * 1024)
                .build()
            {
                Ok(pool) => pool.install(compute_parts),
                Err(_) => compute_parts(),
            }
        } else {
            compute_parts()
        };
        if timing {
            eprintln!("[audit-timing] compute done in {:?}", t_extract.elapsed());
        }
        // Close the drop channel (last Sender is inside drop_tx) and want
        // for the drop thread to drain any remaining instruction vecs.
        drop(drop_tx);
        if let Some(h) = drop_handle {
            let _ = h.join();
        }
        if timing {
            eprintln!(
                "[audit-timing] drop drained, total {:?}",
                t_extract.elapsed()
            );
        }
        if slow_timing {
            slow_all.extend(
                items
                    .iter()
                    .zip(parts.iter())
                    .map(|(f, o)| (f.meta.addr, o.dur_ms)),
            );
        }
        for (f, one) in items.iter().zip(parts) {
            let f_addr = f.meta.addr;
            total_instructions += one.total;
            opaque_total += one.opaque;
            unresolved_total += one.unresolved;
            structured += one.structured;
            total_for_ratio += one.ratio_total;
            for pat in one.opaque_recs {
                record(&mut opaque_agg, pat, f_addr);
            }
            for pat in one.unresolved_recs {
                record(&mut unresolved_agg, pat, f_addr);
            }
            for pat in one.goto_recs {
                record(&mut goto_agg, pat, f_addr);
            }
            ssa_err_total += one.ssa_errors;
            mir_err_total += one.verify_errors;
            hir_err_total += one.hir_errors;
            if verify_samples.len() < 50 {
                for s in one.verify_samples {
                    if verify_samples.len() < 50 {
                        verify_samples.push(s);
                    }
                }
            }
        }
    }
    // items' instructions were dropped on workers above

    if slow_timing {
        slow_all.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let top: Vec<String> = slow_all
            .iter()
            .take(20)
            .map(|(a, ms)| format!("{a:#x}:{ms}ms"))
            .collect();
        eprintln!("[slow] top functions: {}", top.join(" "));
    }
    if std::env::var_os("FRUITTER_STRUCT_DEBUG").is_some() {
        eprintln!(
            "[structurer] {}",
            crate::structurer::debug_counter_summary()
        );
    }
    // NOTE: no `mem::forget(model)` here — library code must not leak.
    // Instructions were already freed chunk by chunk above; the retained
    // metadata drops normally. Exit-speed skip-drop shortcuts belong to
    // the CLI layer (which owns the process lifecycle), not this fn.
    GapReport {
        total_functions,
        total_instructions,
        effective_unsolved_ratio: if total_instructions == 0 {
            0.0
        } else {
            (opaque_total + unresolved_total) as f64 / total_instructions as f64
        },
        structured_region_ratio: if total_for_ratio == 0 {
            0.0
        } else {
            structured as f64 / total_for_ratio as f64
        },
        top_opaque: rank(&opaque_agg, top),
        top_unresolved_reg: rank(&unresolved_agg, top),
        top_goto_fallbacks: rank(&goto_agg, top),
        ssa_verify_errors: ssa_err_total,
        verify_errors: mir_err_total,
        hir_verify_errors: hir_err_total,
        verify_samples,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalization_collapses_addresses_regs_and_immediates() {
        let a = normalize_gap_pattern("r8 = String");
        let b = normalize_gap_pattern("r0 = String");
        assert_eq!(a, b);
        let c = normalize_gap_pattern("ldr x16, [PP, #0x2bf0]  ; THR::top");
        assert!(c.contains("0xHEX"), "{c}");
        assert!(c.contains("rN"), "{c}");
        let d = normalize_gap_pattern("cmp w0, #0xbc");
        assert!(d.contains("0xHEX"), "{d}");
        let e = normalize_gap_pattern("add x3, x3, #1");
        assert!(e.contains("IMM"), "{e}");
        assert_eq!(
            normalize_gap_pattern("r2 = _zUb"),
            normalize_gap_pattern("r0 = _zUb")
        );
    }

    #[test]
    fn ranking_is_count_desc_then_pattern() {
        let mut agg: GapAgg = BTreeMap::new();
        record(&mut agg, "b-pattern".to_owned(), 0x20);
        record(&mut agg, "b-pattern".to_owned(), 0x10);
        record(&mut agg, "a-pattern".to_owned(), 0x30);
        record(&mut agg, "a-pattern".to_owned(), 0x40);
        record(&mut agg, "c-pattern".to_owned(), 0x50);
        let ranked = rank(&agg, 20);
        assert_eq!(ranked[0].pattern, "a-pattern");
        assert_eq!(ranked[1].pattern, "b-pattern");
        assert_eq!(ranked[0].count, 2);
        assert_eq!(ranked[0].sample_addrs, vec!["0x30", "0x40"]);
        assert_eq!(ranked[2].pattern, "c-pattern");
    }
}
