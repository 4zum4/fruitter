use clap::{Parser, Subcommand};

// mimalloc (Phase W memory): thread-local allocation caches avoid the
// default heap lock contention/fragmentation when many workers allocate
// while a drop thread frees ~16M instructions on huge snapshots.
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;
use fruitter_core::ids::FuncId;
use fruitter_core::snapshot::SnapshotModel;
use fruitter_deobf::p2_fingerprint::SignatureDb;
use fruitter_emit::report::SymbolMap;
use fruitter_frontend::blutter_dir;
use fruitter_lifter::{ArchLifter, arm64};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Parser)]
#[command(
    name = "fruitter",
    version,
    about = "Static deobfuscator for Flutter AOT snapshots"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Analyze a Dart AOT libapp.so or Blutter dump directory.
    Analyze {
        #[arg(long, required_unless_present = "elf", conflicts_with = "elf")]
        blutter: Option<PathBuf>,
        /// Native libapp.so (Dart 3.11.0 / 3.6.2 AOT snapshot) instead of a Blutter dump.
        #[arg(long)]
        elf: Option<PathBuf>,
        #[arg(long)]
        jadart: Option<PathBuf>,
        #[arg(long)]
        sig_db: Option<PathBuf>,
        /// Optional Dart `--save-obfuscation-map` JSON used as a secondary frontend.
        #[arg(long)]
        symbols: Option<PathBuf>,
        #[arg(long)]
        out: PathBuf,
        /// Comma-separated emitters: map,linear,structured
        #[arg(long, default_value = "map,linear")]
        emit: String,
        #[arg(long, default_value_t = 0.75)]
        min_score: f32,
        /// Allow a SignatureDb whose Dart version / pointer mode differs;
        /// Pass-2 scores are penalized by 0.80x.
        #[arg(long)]
        allow_sig_version_mismatch: bool,
        #[arg(long, default_value_t = 3)]
        min_json_keys: usize,
    },
    /// Inspect one function at a chosen stage.
    Inspect {
        #[arg(long, required_unless_present = "elf", conflicts_with = "elf")]
        blutter: Option<PathBuf>,
        #[arg(long)]
        elf: Option<PathBuf>,
        #[arg(long)]
        func: String,
        #[arg(long, default_value = "lir")]
        stage: String,
    },
    /// Generate a signature DB from an unobfuscated Blutter output or native libapp.so.
    Siggen {
        #[arg(long, required_unless_present = "elf", conflicts_with = "elf")]
        blutter: Option<PathBuf>,
        /// Native libapp.so (Dart 3.11.0 / 3.6.2 AOT snapshot) instead of a Blutter dump.
        #[arg(long)]
        elf: Option<PathBuf>,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value_t)]
        dart_version: String,
        #[arg(long, default_value_t)]
        snapshot_hash: String,
        #[arg(long, default_value = "android-arm64")]
        arch: String,
    },
    /// Telemetry: normalized Top-N lifting/structuring gaps for a dump.
    AuditGaps {
        #[arg(long, required_unless_present = "elf", conflicts_with = "elf")]
        blutter: Option<PathBuf>,
        #[arg(long)]
        elf: Option<PathBuf>,
        #[arg(long, default_value_t = 20)]
        top: usize,
        /// Streaming SSA/MIR/HIR verification over all functions (Phase W).
        #[arg(long, default_value_t = false)]
        verify: bool,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Merge SignatureDb files into one version-locked corpus DB.
    Sigmerge {
        /// Input DB(s); repeat the flag per file.
        #[arg(long = "in", required = true)]
        inputs: Vec<PathBuf>,
        #[arg(long)]
        out: PathBuf,
        /// Keep only dart:/package: (non-app) signatures.
        #[arg(long, default_value_t = true)]
        packages_only: bool,
        /// Package names to exclude from the corpus (repeat per package).
        #[arg(long = "exclude-package")]
        exclude_packages: Vec<String>,
    },
    /// Compare a symbol map against a real unobfuscated build of the same app.
    Eval {
        #[arg(long)]
        obf_map: PathBuf,
        #[arg(long)]
        ground_truth: PathBuf,
        /// Dart obfuscation map: pairs functions by their obfuscated raw name.
        #[arg(long)]
        obfuscation_map: Option<PathBuf>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

fn parse_func_ref(s: &str) -> Option<FuncId> {
    let trimmed = s.trim();
    if let Some(hex) = trimmed.strip_prefix("0x") {
        u64::from_str_radix(hex, 16).ok().map(FuncId::new)
    } else {
        trimmed.parse::<u64>().ok().map(FuncId::new)
    }
}

fn find_function<'a>(
    model: &'a SnapshotModel,
    name_or_addr: &str,
) -> Option<&'a fruitter_core::snapshot::FunctionInfo> {
    if let Some(id) = parse_func_ref(name_or_addr)
        && let Some(f) = model.functions.get(&id)
    {
        return Some(f);
    }
    let lower = name_or_addr.to_ascii_lowercase();
    let mut candidates: Vec<_> = model
        .functions
        .values()
        .filter(|f| f.raw_name.to_ascii_lowercase().contains(&lower))
        .collect();
    candidates.sort_by_key(|f| f.addr);
    candidates.into_iter().next()
}

fn load_primary(blutter: Option<&Path>, elf: Option<&Path>) -> Result<SnapshotModel, String> {
    match (blutter, elf) {
        (Some(p), None) => blutter_dir(p).map_err(|e| e.to_string()),
        (None, Some(p)) => fruitter_frontend::detect(p)
            .map_err(|e| e.to_string())?
            .parse(p)
            .map_err(|e| e.to_string()),
        (Some(_), Some(_)) => Err("--blutter and --elf are mutually exclusive".to_owned()),
        (None, None) => Err("one of --blutter or --elf is required".to_owned()),
    }
}

#[allow(clippy::too_many_arguments)]
fn cmd_analyze(
    blutter: Option<&Path>,
    elf: Option<&Path>,
    jadart: Option<&Path>,
    sig_db: Option<&Path>,
    symbols: Option<&Path>,
    out: &Path,
    emit: &str,
    min_score: f32,
    allow_sig_version_mismatch: bool,
    min_json_keys: usize,
) -> Result<(), String> {
    let mut model = load_primary(blutter, elf)?;
    if let Some(dir) = jadart {
        let secondary = fruitter_frontend::detect(dir)
            .map_err(|e| e.to_string())?
            .parse(dir)
            .map_err(|e| e.to_string())?;
        let (merged, warnings) =
            fruitter_frontend::merger::HybridReconciler::reconcile(&model, &secondary);
        model = merged;
        model
            .warnings
            .extend(warnings.iter().map(|w| format!("reconcile: {}", w.reason)));
    }
    let db = match sig_db {
        Some(path) => {
            let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
            Some(SignatureDb::from_json(&text).map_err(|e| e.to_string())?)
        }
        None => None,
    };
    let mut penalize_mismatch = false;
    if let Some(db) = &db
        && let Some(reason) = db.incompatibility(&model)
    {
        if allow_sig_version_mismatch {
            eprintln!(
                "[analyze] warning: signature DB version mismatch ({reason}); \
                 continuing with 0.80x Pass-2 score penalty"
            );
            penalize_mismatch = true;
        } else {
            return Err(format!(
                "signature DB incompatible with input ({reason}); \
                 pass --allow-sig-version-mismatch to apply it with a 0.80x penalty"
            ));
        }
    }
    let mut result = fruitter_deobf::analyze_with_options(
        &model,
        db.as_ref(),
        min_score,
        min_json_keys,
        penalize_mismatch,
    );
    if let Some(path) = symbols {
        let map = fruitter_frontend::flutter_obf_map::ObfuscationMap::from_file(path)
            .map_err(|e| e.to_string())?;
        let mut merged = 0usize;
        for annotated in result.functions.values_mut() {
            if let Some(original) = map.by_obfuscated.get(&annotated.raw_name) {
                annotated.resolved_name = original.clone();
                annotated.provenance = fruitter_core::provenance::Provenance::MergedFrontend {
                    source: "flutter-obfuscation-map".to_owned(),
                };
                annotated.score_millis = 1000;
                annotated.is_obfuscated = *original != annotated.raw_name;
                merged += 1;
            }
        }
        result.provenance_counts.clear();
        for a in result.functions.values() {
            if a.resolved_name != a.raw_name {
                *result
                    .provenance_counts
                    .entry(format!("{:?}", a.provenance))
                    .or_default() += 1;
            }
        }
        result.warnings.push(format!(
            "merged {merged} names from Flutter obfuscation map"
        ));
        println!("[analyze] merged symbols: {merged}");
    }
    // Phase F/N: one parallel HIR emission pass populates both the
    // Rule-7 verification errors and the structured/total counts used
    // by the report (previously emitted up to 3x per function).
    fruitter_emit::hir::populate_hir_counts(&mut result, &model);
    if !result.hir_verify_errors.is_empty() {
        eprintln!(
            "[analyze] warning: {} HIR verify errors (first: {})",
            result.hir_verify_errors.len(),
            result.hir_verify_errors[0]
        );
    }
    std::fs::create_dir_all(out).map_err(|e| e.to_string())?;
    fruitter_emit::write_symbol_map(out, &model, &result).map_err(|e| e.to_string())?;
    fruitter_emit::write_report(out, &result).map_err(|e| e.to_string())?;
    let wanted: Vec<&str> = emit.split(',').map(str::trim).collect();
    if wanted.contains(&"linear") {
        let files = fruitter_emit::write_linear(out, &model, &result).map_err(|e| e.to_string())?;
        println!("[analyze] linear files: {}", files.len());
    }
    if wanted.contains(&"structured") {
        let files =
            fruitter_emit::write_structured(out, &model, &result).map_err(|e| e.to_string())?;
        println!("[analyze] structured files: {}", files.len());
    }
    println!(
        "[analyze] functions={} opaque={:.4} votes={} renamed={} verify_errors={}",
        result.lifted_functions,
        result.opaque_ratio,
        result.pass_votes,
        result.provenance_counts.values().sum::<usize>(),
        result.verify_errors.len()
    );
    println!("[analyze] output: {}", out.display());
    // Skip the multi-GB model + retained-MIR drop cost at exit (Phase W):
    // all outputs are already written and flushed above.
    {
        use std::io::Write as _;
        let _ = std::io::stdout().flush();
    }
    std::mem::forget(model);
    std::mem::forget(result);
    Ok(())
}

fn cmd_audit_gaps(
    blutter: Option<&Path>,
    elf: Option<&Path>,
    top: usize,
    verify: bool,
    out: Option<&Path>,
) -> Result<(), String> {
    let model = load_primary(blutter, elf)?;
    let report = fruitter_emit::gaps::build_gap_report_with_verify(model, top, verify);
    println!(
        "[audit-gaps] functions={} instructions={} effective_unsolved={:.4} structured={:.3}",
        report.total_functions,
        report.total_instructions,
        report.effective_unsolved_ratio,
        report.structured_region_ratio
    );
    if verify {
        println!(
            "[audit-gaps] verify: ssa_errors={} verify_errors={} hir_errors={}",
            report.ssa_verify_errors, report.verify_errors, report.hir_verify_errors
        );
        for s in &report.verify_samples {
            println!("  {s}");
        }
    }
    let print_top = |title: &str, entries: &[fruitter_emit::gaps::GapEntry]| {
        println!("[audit-gaps] {title} (top {}):", entries.len());
        for e in entries {
            println!(
                "  {:>6}  {}  {}",
                e.count,
                e.pattern,
                e.sample_addrs.join(",")
            );
        }
    };
    print_top("OpaqueAsm", &report.top_opaque);
    print_top("UnresolvedRegister", &report.top_unresolved_reg);
    print_top("goto fallbacks", &report.top_goto_fallbacks);
    if let Some(path) = out {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        std::fs::write(
            path,
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        println!("[audit-gaps] output: {}", path.display());
    }
    {
        use std::io::Write as _;
        let _ = std::io::stdout().flush();
    }
    Ok(())
}

fn cmd_sigmerge(
    inputs: &[PathBuf],
    out: &Path,
    packages_only: bool,
    exclude_packages: &[String],
) -> Result<(), String> {
    let mut dbs = Vec::new();
    for path in inputs {
        let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
        dbs.push(SignatureDb::from_json(&text).map_err(|e| e.to_string())?);
    }
    let refs: Vec<&SignatureDb> = dbs.iter().collect();
    let merged = SignatureDb::merge(&refs, packages_only, exclude_packages)
        .map_err(|e| format!("sigmerge rejected: {e}"))?;
    if let Some(parent) = out.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    std::fs::write(out, merged.to_json().map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    println!(
        "[sigmerge] signatures={} -> {}",
        merged.len(),
        out.display()
    );
    Ok(())
}

fn cmd_inspect(
    blutter: Option<&Path>,
    elf: Option<&Path>,
    func: &str,
    stage: &str,
) -> Result<(), String> {
    let model = load_primary(blutter, elf)?;
    let f = find_function(&model, func).ok_or_else(|| format!("function not found: {func}"))?;
    match stage {
        "lir" => {
            println!(
                "// {} @ 0x{:x} ({})",
                f.qualified_name(),
                f.addr,
                f.instructions.len()
            );
            for ins in &f.instructions {
                println!(
                    "0x{:08x} {:?}\n    {}\n    asm: {:?}",
                    ins.addr,
                    ins.op,
                    ins.text,
                    ins.asm_lines().to_vec()
                );
            }
        }
        "mir" => {
            let lifted = arm64().lift(&model, f);
            for ins in &lifted.mir.instructions {
                println!(
                    "{:>3} @0x{:08x} def={:?} {:?} ty={:?}",
                    ins.id,
                    ins.addr.unwrap_or(0),
                    ins.def,
                    ins.op,
                    ins.ty
                );
            }
            for (bid, block) in &lifted.mir.blocks {
                println!(
                    "block {} term={:?} phis={} instrs={}",
                    bid.get(),
                    block.terminator,
                    block.phis.len(),
                    block.instructions.len()
                );
            }
            println!(
                "opaque={} ratio={:.4}",
                lifted.opaque_count,
                lifted.opaque_ratio()
            );
        }
        "linear" => {
            let mut lifted = arm64().lift(&model, f);
            // Phase U exit gate: inspect must run the same ABI
            // normalization as `analyze` (mem2reg promotion, inline-alloc
            // collapse, copy propagation), not emit raw lifted MIR.
            fruitter_deobf::p1_abi_normalize::normalize(&mut lifted.mir);
            print!(
                "{}",
                fruitter_emit::linear_dart::emit_mir_function(
                    &lifted.mir,
                    Some(f),
                    Some(&model),
                    None,
                    None,
                )
            );
        }
        "hir" => {
            let mut lifted = arm64().lift(&model, f);
            fruitter_deobf::p1_abi_normalize::normalize(&mut lifted.mir);
            let (text, _) = fruitter_emit::structurer::emit_hir_function(
                &lifted.mir,
                Some(&model),
                None,
                Some(f),
                None,
            );
            print!("{text}");
        }
        other => return Err(format!("unknown stage: {other}")),
    }
    // Avoid paying the multi-GB model drop cost on exit (dump-scale
    // snapshots take minutes to free); output is already flushed.
    use std::io::Write as _;
    let _ = std::io::stdout().flush();
    std::mem::forget(model);
    Ok(())
}

fn cmd_siggen(
    blutter: Option<&Path>,
    elf: Option<&Path>,
    out: &Path,
    dart_version: &str,
    snapshot_hash: &str,
    arch: &str,
) -> Result<(), String> {
    let model = load_primary(blutter, elf)?;
    let db = SignatureDb::from_model_with_meta(
        &model,
        true,
        dart_version.to_owned(),
        snapshot_hash.to_owned(),
        arch.to_owned(),
    );
    let json = db.to_json().map_err(|e| e.to_string())?;
    if let Some(parent) = out.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    std::fs::write(out, json).map_err(|e| e.to_string())?;
    println!("[siggen] signatures={} -> {}", db.len(), out.display());
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricGroup {
    pub provenance: String,
    pub correct: usize,
    pub attempted: usize,
    pub precision: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvalResult {
    pub pairs: usize,
    pub obfuscated: usize,
    pub renamed: usize,
    pub correct: usize,
    pub false_positive: usize,
    pub precision: f64,
    pub recall: f64,
    pub f1: f64,
    pub accuracy: f64,
    pub mean_pair_confidence: f64,
    pub by_provenance: BTreeMap<String, MetricGroup>,
    pub mismatches: Vec<String>,
}

fn ratio(num: usize, den: usize) -> f64 {
    if den == 0 {
        0.0
    } else {
        num as f64 / den as f64
    }
}

fn eval_by_symbols(
    map: &SymbolMap,
    obf_symbols: &fruitter_frontend::flutter_obf_map::ObfuscationMap,
) -> EvalResult {
    let mut pairs = 0usize;
    let mut correct = 0usize;
    let mut renamed = 0usize;
    let mut by_provenance: BTreeMap<String, MetricGroup> = BTreeMap::new();
    let mut mismatches = Vec::new();

    for entry in map.functions.values() {
        let Some(expected) = obf_symbols.by_obfuscated.get(&entry.raw_name) else {
            continue;
        };
        // Identity entries in the obfuscation map are not obfuscated names.
        if *expected == entry.raw_name {
            continue;
        }
        pairs += 1;
        let attempted = entry.resolved_name != entry.raw_name;
        let hit = attempted && entry.resolved_name == *expected;
        let group = by_provenance
            .entry(entry.provenance.clone())
            .or_insert_with(|| MetricGroup {
                provenance: entry.provenance.clone(),
                correct: 0,
                attempted: 0,
                precision: 0.0,
            });
        if attempted {
            renamed += 1;
            group.attempted += 1;
        }
        if hit {
            correct += 1;
            group.correct += 1;
        } else if mismatches.len() < 100 {
            mismatches.push(format!(
                "@{}: predicted={} expected={}",
                entry.addr, entry.resolved_name, expected
            ));
        }
    }
    for g in by_provenance.values_mut() {
        g.precision = ratio(g.correct, g.attempted);
    }
    let precision = ratio(correct, renamed);
    let recall = ratio(correct, pairs);
    EvalResult {
        pairs,
        obfuscated: pairs,
        renamed,
        correct,
        false_positive: renamed.saturating_sub(correct),
        precision,
        recall,
        f1: if precision + recall == 0.0 {
            0.0
        } else {
            2.0 * precision * recall / (precision + recall)
        },
        accuracy: ratio(correct, pairs),
        mean_pair_confidence: 0.0,
        by_provenance,
        mismatches,
    }
}

fn cmd_eval(
    obf_map: &Path,
    ground_truth: &Path,
    obf_symbols: Option<&Path>,
    out: Option<&Path>,
) -> Result<(), String> {
    let text = std::fs::read_to_string(obf_map).map_err(|e| e.to_string())?;
    let map: SymbolMap = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    if let Some(symbols_path) = obf_symbols {
        let symbols = fruitter_frontend::flutter_obf_map::ObfuscationMap::from_file(symbols_path)
            .map_err(|e| e.to_string())?;
        let result = eval_by_symbols(&map, &symbols);
        let out_path = out
            .map(PathBuf::from)
            .unwrap_or_else(|| obf_map.parent().unwrap_or(Path::new(".")).join("eval.json"));
        if let Some(parent) = out_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        std::fs::write(
            &out_path,
            serde_json::to_string_pretty(&result).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        println!(
            "[eval] pairs={} obfuscated={} renamed={} correct={} P={:.4} R={:.4} F1={:.4}",
            result.pairs,
            result.obfuscated,
            result.renamed,
            result.correct,
            result.precision,
            result.recall,
            result.f1
        );
        println!("[eval] output: {}", out_path.display());
        return Ok(());
    }
    // Ground truth may be a Blutter dump directory or a native libapp.so
    // (detected via fruitter_frontend::detect on file paths).
    let plain = if ground_truth.is_file() {
        fruitter_frontend::detect(ground_truth)
            .map_err(|e| e.to_string())?
            .parse(ground_truth)
            .map_err(|e| e.to_string())?
    } else {
        blutter_dir(ground_truth).map_err(|e| e.to_string())?
    };

    let mut plain_groups: BTreeMap<String, Vec<&fruitter_core::snapshot::FunctionInfo>> =
        BTreeMap::new();
    for f in plain.functions.values().filter(|f| !f.is_stub) {
        plain_groups
            .entry(f.library_uri.clone())
            .or_default()
            .push(f);
    }
    let mut pred_groups: BTreeMap<String, Vec<&fruitter_emit::report::SymbolEntry>> =
        BTreeMap::new();
    for entry in map.functions.values() {
        pred_groups
            .entry(entry.uri.clone())
            .or_default()
            .push(entry);
    }
    for v in plain_groups.values_mut() {
        v.sort_by_key(|f| f.addr);
    }
    for v in pred_groups.values_mut() {
        v.sort_by_key(|e| u64::from_str_radix(&e.addr, 16).unwrap_or(0));
    }

    let mut pairs = 0usize;
    let mut obfuscated = 0usize;
    let mut renamed = 0usize;
    let mut correct = 0usize;
    let mut accuracy_hints = 0usize;
    let mut by_provenance: BTreeMap<String, MetricGroup> = BTreeMap::new();
    let mut mismatches = Vec::new();

    for (uri, plain_funcs) in &plain_groups {
        let Some(preds) = pred_groups.get(uri) else {
            continue;
        };
        for (pf, pe) in plain_funcs.iter().zip(preds.iter()) {
            pairs += 1;
            if pe.resolved_name == pf.raw_name {
                accuracy_hints += 1;
            }
            if !pe.is_obfuscated {
                continue;
            }
            obfuscated += 1;
            let attempted = pe.resolved_name != pe.raw_name;
            let hit = attempted && pe.resolved_name == pf.raw_name;
            let group = by_provenance
                .entry(pe.provenance.clone())
                .or_insert_with(|| MetricGroup {
                    provenance: pe.provenance.clone(),
                    correct: 0,
                    attempted: 0,
                    precision: 0.0,
                });
            if attempted {
                renamed += 1;
                group.attempted += 1;
            }
            if hit {
                correct += 1;
                group.correct += 1;
            } else if mismatches.len() < 100 {
                mismatches.push(format!(
                    "{} @{}: predicted={} expected={}",
                    uri, pe.addr, pe.resolved_name, pf.raw_name
                ));
            }
        }
    }
    for g in by_provenance.values_mut() {
        g.precision = ratio(g.correct, g.attempted);
    }
    let precision = ratio(correct, renamed);
    let recall = ratio(correct, obfuscated);
    let f1 = if precision + recall == 0.0 {
        0.0
    } else {
        2.0 * precision * recall / (precision + recall)
    };
    let result = EvalResult {
        pairs,
        obfuscated,
        renamed,
        correct,
        false_positive: renamed.saturating_sub(correct),
        precision,
        recall,
        f1,
        accuracy: ratio(accuracy_hints, pairs),
        mean_pair_confidence: 0.0,
        by_provenance,
        mismatches,
    };

    let out_path = out
        .map(PathBuf::from)
        .unwrap_or_else(|| obf_map.parent().unwrap_or(Path::new(".")).join("eval.json"));
    if let Some(parent) = out_path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    std::fs::write(
        &out_path,
        serde_json::to_string_pretty(&result).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    println!(
        "[eval] pairs={} obfuscated={} renamed={} correct={} P={:.4} R={:.4} F1={:.4} accuracy={:.4}",
        result.pairs,
        result.obfuscated,
        result.renamed,
        result.correct,
        result.precision,
        result.recall,
        result.f1,
        result.accuracy
    );
    println!("[eval] output: {}", out_path.display());
    Ok(())
}

fn main() {
    // Run on a large-stack thread: structured emission recurses with
    // region nesting depth (generated code can nest thousands deep,
    // e.g. in libapp.so.dump.so), and SSA renaming recurses over the
    // dominator tree. Default 8MB main / 2MB rayon stacks overflow on
    // such functions. Virtual reservation only; pages commit on use.
    let _ = rayon::ThreadPoolBuilder::new()
        .stack_size(64 * 1024 * 1024)
        .build_global();
    let child = std::thread::Builder::new()
        .stack_size(512 * 1024 * 1024)
        .spawn(real_main);
    match child {
        Ok(handle) => {
            if handle.join().is_err() {
                eprintln!("fruitter: worker thread panicked");
                std::process::exit(2);
            }
        }
        Err(_) => real_main(),
    }
}

fn real_main() {
    let cli = Cli::parse();
    let outcome = match cli.command {
        Command::Analyze {
            blutter,
            elf,
            jadart,
            sig_db,
            symbols,
            out,
            emit,
            min_score,
            allow_sig_version_mismatch,
            min_json_keys,
        } => cmd_analyze(
            blutter.as_deref(),
            elf.as_deref(),
            jadart.as_deref(),
            sig_db.as_deref(),
            symbols.as_deref(),
            &out,
            &emit,
            min_score,
            allow_sig_version_mismatch,
            min_json_keys,
        ),
        Command::Inspect {
            blutter,
            elf,
            func,
            stage,
        } => cmd_inspect(blutter.as_deref(), elf.as_deref(), &func, &stage),
        Command::AuditGaps {
            blutter,
            elf,
            top,
            verify,
            out,
        } => cmd_audit_gaps(
            blutter.as_deref(),
            elf.as_deref(),
            top,
            verify,
            out.as_deref(),
        ),
        Command::Sigmerge {
            inputs,
            out,
            packages_only,
            exclude_packages,
        } => cmd_sigmerge(&inputs, &out, packages_only, &exclude_packages),
        Command::Siggen {
            blutter,
            elf,
            out,
            dart_version,
            snapshot_hash,
            arch,
        } => cmd_siggen(
            blutter.as_deref(),
            elf.as_deref(),
            &out,
            &dart_version,
            &snapshot_hash,
            &arch,
        ),
        Command::Eval {
            obf_map,
            ground_truth,
            obfuscation_map,
            out,
        } => cmd_eval(
            &obf_map,
            &ground_truth,
            obfuscation_map.as_deref(),
            out.as_deref(),
        ),
    };
    if let Err(e) = outcome {
        eprintln!("fruitter: error: {e}");
        std::process::exit(2);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fruitter_emit::report::build_symbol_map;

    #[test]
    fn parses_addresses() {
        assert_eq!(parse_func_ref("0x1000"), Some(FuncId::new(0x1000)));
        assert_eq!(parse_func_ref("4096"), Some(FuncId::new(4096)));
        assert_eq!(parse_func_ref("fromJson"), None);
    }

    #[test]
    fn ratios_are_total() {
        assert_eq!(ratio(0, 0), 0.0);
        assert_eq!(ratio(1, 2), 0.5);
    }

    #[test]
    fn symbol_map_roundtrip() {
        let map = SymbolMap {
            schema_version: 1,
            generator: "fruitter".into(),
            pointer_mode: "Compressed32".into(),
            functions: BTreeMap::new(),
            fields: BTreeMap::new(),
        };
        let json = serde_json::to_string(&map).unwrap();
        let back: SymbolMap = serde_json::from_str(&json).unwrap();
        assert_eq!(back, map);
        let _ = build_symbol_map;
    }
}
