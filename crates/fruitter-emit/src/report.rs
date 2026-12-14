//! `symbol_map.json` and `report.json` emitters.

use fruitter_core::ids::FuncId;
use fruitter_core::provenance::{AnnotatedName, Hint};
use fruitter_core::snapshot::SnapshotModel;
use fruitter_deobf::DeobfResult;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, thiserror::Error)]
pub enum EmitError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SymbolEntry {
    pub addr: String,
    pub raw_name: String,
    pub resolved_name: String,
    pub uri: String,
    pub class_name: String,
    pub source_file: String,
    pub is_obfuscated: bool,
    pub provenance: String,
    pub score: f32,
    pub hints: Vec<Hint>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SymbolMap {
    pub schema_version: u32,
    pub generator: String,
    pub pointer_mode: String,
    pub functions: BTreeMap<String, SymbolEntry>,
    pub fields: BTreeMap<String, AnnotatedName>,
}

pub fn build_symbol_map(model: &SnapshotModel, result: &DeobfResult) -> SymbolMap {
    let mut functions = BTreeMap::new();
    for (key, annotated) in &result.functions {
        let addr = u64::from_str_radix(key, 16).unwrap_or(0);
        let f = model.functions.get(&FuncId::new(addr));
        functions.insert(
            key.clone(),
            SymbolEntry {
                addr: key.clone(),
                raw_name: annotated.raw_name.clone(),
                resolved_name: annotated.resolved_name.clone(),
                uri: f.map(|x| x.library_uri.clone()).unwrap_or_default(),
                class_name: f.map(|x| x.class_name.clone()).unwrap_or_default(),
                source_file: f.map(|x| x.source_file.clone()).unwrap_or_default(),
                is_obfuscated: annotated.is_obfuscated,
                provenance: format!("{:?}", annotated.provenance),
                score: annotated.score_millis as f32 / 1000.0,
                hints: annotated.hints.clone(),
            },
        );
    }
    SymbolMap {
        schema_version: 1,
        generator: "fruitter".to_owned(),
        pointer_mode: format!("{:?}", model.pointer_mode),
        functions,
        fields: result.fields.clone(),
    }
}

pub fn write_symbol_map(
    out_dir: &Path,
    model: &SnapshotModel,
    result: &DeobfResult,
) -> Result<PathBuf, EmitError> {
    std::fs::create_dir_all(out_dir)?;
    let path = out_dir.join("symbol_map.json");
    std::fs::write(
        &path,
        serde_json::to_string_pretty(&build_symbol_map(model, result))?,
    )?;
    Ok(path)
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub schema_version: u32,
    pub generator: String,
    pub opaque_ratio: f64,
    pub opaque_instructions: usize,
    pub total_instructions: usize,
    pub normalized_instructions: usize,
    pub lifted_functions: usize,
    pub pass_votes: usize,
    pub per_pass: BTreeMap<String, usize>,
    pub provenance_counts: BTreeMap<String, usize>,
    pub type_conflicts: usize,
    pub verify_errors: Vec<String>,
    pub min_confidence: f32,
    pub ssa_functions: usize,
    pub ssa_phi_nodes: usize,
    pub ssa_verify_errors: Vec<String>,
    pub anchors: Vec<fruitter_deobf::AnchorFinding>,
    pub warnings: Vec<String>,
    pub unresolved_reg_ratio: f64,
    pub unresolved_instructions: usize,
    pub effective_unsolved_ratio: f64,
    pub call_graph_resolution_rate: f64,
    pub resolved_call_sites: usize,
    pub dynamic_call_sites: usize,
    pub field_types: BTreeMap<String, fruitter_core::types::DartType>,
    pub structured_region_ratio: f64,
    #[serde(default)]
    pub hir_verify_errors: Vec<String>,
}

pub fn build_report(result: &DeobfResult) -> Report {
    // Reuse the single HIR emission pass when the CLI populated it;
    // fall back to computing counts here for other callers.
    let (structured, total) = if result.hir_total_instructions > 0 {
        (
            result.hir_structured_instructions,
            result.hir_total_instructions,
        )
    } else {
        crate::structurer::structured_counts(&result.mirs)
    };
    Report {
        schema_version: 1,
        generator: "fruitter".to_owned(),
        opaque_ratio: result.opaque_ratio,
        opaque_instructions: result.opaque_instructions,
        total_instructions: result.total_instructions,
        normalized_instructions: result.normalized_instructions,
        lifted_functions: result.lifted_functions,
        pass_votes: result.pass_votes,
        per_pass: result.per_pass.clone(),
        provenance_counts: result.provenance_counts.clone(),
        type_conflicts: result.type_conflicts.len(),
        verify_errors: result.verify_errors.clone(),
        min_confidence: result.min_confidence,
        ssa_functions: result.ssa_functions,
        ssa_phi_nodes: result.ssa_phi_nodes,
        ssa_verify_errors: result.ssa_verify_errors.clone(),
        anchors: result.anchors.clone(),
        warnings: result.warnings.clone(),
        unresolved_reg_ratio: result.unresolved_reg_ratio,
        unresolved_instructions: result.unresolved_instructions,
        effective_unsolved_ratio: result.effective_unsolved_ratio,
        call_graph_resolution_rate: result.call_graph_resolution_rate,
        resolved_call_sites: result.resolved_call_sites,
        dynamic_call_sites: result.dynamic_call_sites,
        field_types: result.field_types.clone(),
        structured_region_ratio: if total == 0 {
            0.0
        } else {
            structured as f64 / total as f64
        },
        hir_verify_errors: result.hir_verify_errors.clone(),
    }
}

pub fn write_report(out_dir: &Path, result: &DeobfResult) -> Result<PathBuf, EmitError> {
    std::fs::create_dir_all(out_dir)?;
    let path = out_dir.join("report.json");
    std::fs::write(&path, serde_json::to_string_pretty(&build_report(result))?)?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symbol_map_is_sorted() {
        let mut result = DeobfResult::default();
        result.functions.insert(
            "00002000".to_owned(),
            AnnotatedName {
                raw_name: "a".into(),
                resolved_name: "fromJson".into(),
                is_obfuscated: true,
                provenance: fruitter_core::provenance::Provenance::PairedGroundTruth {
                    uri: "package:x/main.dart".into(),
                },
                score_millis: 950,
                hints: vec![],
            },
        );
        let model = SnapshotModel::default();
        let json = serde_json::to_string(&build_symbol_map(&model, &result)).unwrap();
        assert!(json.contains("fromJson"));
        assert!(json.contains("schema_version"));
    }
}
