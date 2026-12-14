//! Structured HIR emitter (Phase E): real `if/else` + `while` structuring
//! over block-structured MIR, with labelled `goto` only for irregular
//! regions (see `structurer.rs`).

use crate::linear_dart::emit_function;
use crate::report::EmitError;
use fruitter_core::ids::FuncId;
use fruitter_core::snapshot::SnapshotModel;
use fruitter_deobf::DeobfResult;
use rayon::prelude::*;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Single HIR emission pass over all MIRs (context-free, matching the
/// former `verify_all_mirs` + `structured_counts` emissions): fills
/// `hir_verify_errors` (Rule 7, sorted) and the structured/total counts
/// consumed by the report. Deterministic regardless of thread count:
/// per-function work is independent and errors are sorted at the end.
pub fn populate_hir_counts(result: &mut DeobfResult, model: &SnapshotModel) {
    // NOTE: the FunctionInfo/model/fields MUST be passed through — with
    // `f=None` the emitter never opens `try {` braces, so Rule 13b in
    // `verify_hir_output` could never fire on the analyze path (a second
    // fake-green path next to the comment-stripping bug in hir_verify).
    let entries: Vec<(&String, &fruitter_core::mir::MirFunction)> = result.mirs.iter().collect();
    let parts: Vec<(usize, usize, Vec<String>)> = entries
        .par_iter()
        .map(|(_key, mir)| {
            let f = model.functions.get(&FuncId::new(mir.addr));
            let (text, stats, emitted) = crate::structurer::emit_hir_function_ex(
                mir,
                Some(model),
                Some(&result.fields),
                f,
                None,
            );
            let errs = crate::hir_verify::verify_hir_output(mir, &emitted, &text)
                .iter()
                .map(|e| format!("{:x}: {:?} {}", e.addr, e.kind, e.detail))
                .collect();
            (
                stats.structured_instructions,
                stats.total_instructions,
                errs,
            )
        })
        .collect();
    let mut structured = 0usize;
    let mut total = 0usize;
    let mut errors: Vec<String> = Vec::new();
    for (s, t, errs) in parts {
        structured += s;
        total += t;
        errors.extend(errs);
    }
    errors.sort();
    result.hir_structured_instructions = structured;
    result.hir_total_instructions = total;
    result.hir_verify_errors = errors;
}

pub fn write_structured(
    out_dir: &Path,
    model: &SnapshotModel,
    result: &DeobfResult,
) -> Result<Vec<PathBuf>, EmitError> {
    let mut groups: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    for f in model.functions.values().filter(|f| !f.is_stub) {
        groups
            .entry(f.library_uri.clone())
            .or_default()
            .push(f.addr);
    }
    for v in groups.values_mut() {
        v.sort();
    }
    // Emit every function's HIR once, in parallel; file assembly below
    // walks the same sorted order, so output bytes are unchanged.
    let jobs: Vec<(u64, String)> = {
        let mut all: Vec<u64> = groups.values().flatten().copied().collect();
        all.sort_unstable();
        all.dedup();
        all.par_iter()
            .map(|addr| {
                let f = &model.functions[&FuncId::new(*addr)];
                let resolved = result.functions.get(&format!("{addr:08x}"));
                let key = format!("{addr:08x}");
                let text = if let Some(mir) = result.mirs.get(&key) {
                    let (hir_text, _) = crate::structurer::emit_hir_function(
                        mir,
                        Some(model),
                        Some(&result.fields),
                        Some(f),
                        resolved,
                    );
                    hir_text
                } else {
                    emit_function(f, resolved)
                };
                (*addr, text)
            })
            .collect()
    };
    let text_by_addr: BTreeMap<u64, String> = jobs.into_iter().collect();
    // Rule 18 (zero-loss emission): assign collision-free file names to all
    // URIs up front (basename collisions across packages and case-only
    // differences both collide on Windows/macOS filesystems otherwise).
    let file_names =
        crate::naming::assign_file_names(groups.keys().map(|u| (u.as_str(), "")), true);
    let dir = out_dir.join("hir");
    std::fs::create_dir_all(&dir)?;
    let mut written = Vec::new();
    for (uri, addrs) in &groups {
        let mut text = format!("// Fruitter structured pseudo-Dart\n// library: {uri}\n\n");
        for addr in addrs {
            if let Some(hir_text) = text_by_addr.get(addr) {
                text.push_str(hir_text);
            }
            text.push('\n');
        }
        let file = &file_names[uri];
        let path = dir.join(file);
        std::fs::write(&path, text)?;
        written.push(path);
    }
    // uri -> emitted file lookup for downstream tooling.
    std::fs::write(
        dir.join("manifest.json"),
        serde_json::to_string_pretty(&file_names)?,
    )?;
    written.sort();
    Ok(written)
}
