//! `.frproj.json` project persistence + exporters (Plan v12 Phase 1/5).
//! Saves are atomic (tmp -> bak -> rename) so a crash mid-save never
//! corrupts the previous project file (Debug Playbook #9).

use fruitter_core::ids::FuncId;
use fruitter_core::provenance::{AnnotatedName, NameOverlay};
use fruitter_core::snapshot::SnapshotModel;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const PROJECT_SCHEMA: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bookmark {
    pub func_id: u64,
    pub addr: Option<u64>,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastLocation {
    pub func_id: u64,
    pub addr: Option<u64>,
    pub view_mode: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProjectFile {
    pub schema_version: u32,
    pub binary_sha256: String,
    pub binary_kind: String,
    pub binary_path: String,
    pub overlay: NameOverlay,
    #[serde(default)]
    pub bookmarks: Vec<Bookmark>,
    #[serde(default)]
    pub last_location: Option<LastLocation>,
}

impl ProjectFile {
    pub fn new(
        binary_sha256: String,
        binary_kind: String,
        binary_path: String,
        overlay: NameOverlay,
    ) -> Self {
        Self {
            schema_version: PROJECT_SCHEMA,
            binary_sha256,
            binary_kind,
            binary_path,
            overlay,
            bookmarks: Vec::new(),
            last_location: None,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ProjectError {
    #[error("project I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("project JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsupported project schema {0} (expected {PROJECT_SCHEMA})")]
    Schema(u32),
    #[error("binary sha256 mismatch: project has {project}, opened binary has {opened}")]
    ShaMismatch { project: String, opened: String },
}

fn ensure_parent_dir(path: &Path) -> Result<(), std::io::Error> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    Ok(())
}

/// Atomic save: write `<path>.tmp`, copy current to `<path>.bak`, rename.
pub fn save_project(path: &Path, project: &ProjectFile) -> Result<(), ProjectError> {
    ensure_parent_dir(path)?;
    let json = serde_json::to_string_pretty(project)?;
    let tmp = tmp_path(path);
    std::fs::write(&tmp, json)?;
    if path.exists() {
        let bak = bak_path(path);
        std::fs::copy(path, &bak)?;
    }
    rename_over(&tmp, path)?;
    Ok(())
}

pub fn load_project(path: &Path) -> Result<ProjectFile, ProjectError> {
    let text = std::fs::read_to_string(path)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let project: ProjectFile = serde_json::from_str(text)?;
    if project.schema_version != PROJECT_SCHEMA {
        return Err(ProjectError::Schema(project.schema_version));
    }
    Ok(project)
}

fn tmp_path(p: &Path) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(".tmp");
    PathBuf::from(s)
}
fn bak_path(p: &Path) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(".bak");
    PathBuf::from(s)
}

fn rename_over(tmp: &Path, dst: &Path) -> Result<(), std::io::Error> {
    match std::fs::rename(tmp, dst) {
        Ok(()) => Ok(()),
        Err(_) => {
            // Windows: rename refuses to replace; move the old file aside
            // (already copied to .bak) and retry once.
            if dst.exists() {
                std::fs::remove_file(dst)?;
            }
            std::fs::rename(tmp, dst)
        }
    }
}

/// SHA-256 of a binary file (ELF) or, for a Blutter dir, of `pp.txt`.
pub fn binary_sha256(path: &Path) -> Result<String, ProjectError> {
    use sha2::{Digest, Sha256};
    let target = if path.is_dir() {
        let pp = path.join("pp.txt");
        if pp.exists() {
            pp
        } else {
            return Ok(String::new());
        }
    } else {
        path.to_path_buf()
    };
    let mut file = std::fs::File::open(&target)?;
    let mut hasher = Sha256::new();
    std::io::copy(&mut file, &mut hasher)?;
    Ok(format!("{:x}", hasher.finalize()))
}

/// Apply overlay renames to a resolved-name table copy (model-free path).
pub fn apply_overlay_to_resolved(
    resolved: &BTreeMap<FuncId, AnnotatedName>,
    overlay: &NameOverlay,
) -> BTreeMap<FuncId, AnnotatedName> {
    let mut out = resolved.clone();
    for (id, name) in &overlay.funcs {
        let base = out
            .entry(*id)
            .or_insert_with(|| AnnotatedName::original(name));
        *base = NameOverlay::applied(base, name);
    }
    out
}

/// Apply overlay renames using `model` so sparse `resolved` tables still
/// preserve genuine snapshot `raw_name`s (and optionally emit every
/// non-stub function for `symbol_map.json`).
fn apply_overlay_with_model(
    model: &SnapshotModel,
    resolved: &BTreeMap<FuncId, AnnotatedName>,
    overlay: &NameOverlay,
    include_all_model_funcs: bool,
) -> BTreeMap<FuncId, AnnotatedName> {
    let mut out = if include_all_model_funcs {
        let mut seeded = BTreeMap::new();
        for f in model.functions.values().filter(|f| !f.is_stub) {
            let entry = resolved
                .get(&f.id)
                .cloned()
                .unwrap_or_else(|| AnnotatedName::original(&f.raw_name));
            seeded.insert(f.id, entry);
        }
        for (id, a) in resolved {
            seeded.entry(*id).or_insert_with(|| a.clone());
        }
        seeded
    } else {
        resolved.clone()
    };
    for (id, name) in &overlay.funcs {
        let raw_name = model
            .functions
            .get(id)
            .map(|f| f.raw_name.as_str())
            .unwrap_or("");
        let base = out
            .entry(*id)
            .or_insert_with(|| AnnotatedName::original(raw_name));
        *base = NameOverlay::applied(base, name);
    }
    out
}

/// Export `symbol_map.json` in the exact `fruitter eval` schema
/// (via the emit layer's `build_symbol_map`), overlay applied.
pub fn export_symbol_map(
    path: &Path,
    model: &SnapshotModel,
    resolved: &BTreeMap<FuncId, AnnotatedName>,
    fields: &BTreeMap<String, AnnotatedName>,
    overlay: &NameOverlay,
) -> Result<PathBuf, ProjectError> {
    let effective = apply_overlay_with_model(model, resolved, overlay, true);
    let result = fruitter_deobf::DeobfResult {
        functions: effective
            .into_iter()
            .map(|(id, a)| (format!("{:08x}", id.get()), a))
            .collect(),
        fields: fields.clone(),
        ..Default::default()
    };
    let map = fruitter_emit::report::build_symbol_map(model, &result);
    ensure_parent_dir(path)?;
    std::fs::write(path, serde_json::to_string_pretty(&map)?)?;
    Ok(path.to_path_buf())
}

fn py_str(s: &str) -> String {
    format!("{:?}", s)
}

/// IDA Pro Python script applying renamed functions + user comments.
/// Address-less entries (classes/fields) are emitted as comments for the
/// analyst, since IDA names only exist at addresses.
pub fn export_ida_script(
    path: &Path,
    model: &SnapshotModel,
    resolved: &BTreeMap<FuncId, AnnotatedName>,
    overlay: &NameOverlay,
) -> Result<PathBuf, ProjectError> {
    let effective = apply_overlay_with_model(model, resolved, overlay, false);
    let mut out = String::new();
    out.push_str("# Fruitter rename script\n");
    out.push_str("# Run inside IDA Pro: File > Script file...\n");
    out.push_str("import idaapi\n\n");
    let mut renamed = 0usize;
    for (id, a) in &effective {
        if a.resolved_name != a.raw_name || overlay.funcs.contains_key(id) {
            out.push_str(&format!(
                "idaapi.set_name({:#x}, {}, idaapi.SN_NOWARN)\n",
                id.get(),
                py_str(&a.resolved_name)
            ));
            renamed += 1;
        }
    }
    for ((fid, addr), comment) in &overlay.comments {
        out.push_str(&format!(
            "idaapi.set_cmt({:#x}, {}, 0)  # func {:#x}\n",
            addr,
            py_str(comment),
            fid.get()
        ));
    }
    for (cid, name) in &overlay.classes {
        out.push_str(&format!("# class {} -> {}\n", cid.get(), name));
    }
    out.push_str(&format!(
        "\nprint('fruitter: applied {} renames')\n",
        renamed
    ));
    ensure_parent_dir(path)?;
    std::fs::write(path, out)?;
    Ok(path.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fruitter_core::ids::ClassId;
    use fruitter_core::provenance::AnnotatedName;

    #[test]
    fn project_roundtrip_and_bak() {
        let dir = std::env::temp_dir().join(format!("fruitter-proj-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("test.frproj.json");
        let mut overlay = NameOverlay::new();
        overlay.set_func(FuncId::new(0x1000), "login");
        overlay.set_class(ClassId::new(3), "Auth");
        let p1 = ProjectFile::new(
            "abc".into(),
            "elf".into(),
            "/x/libapp.so".into(),
            overlay.clone(),
        );
        save_project(&path, &p1).unwrap();
        let loaded = load_project(&path).unwrap();
        assert_eq!(loaded, p1);
        // Second save leaves a .bak of the first.
        let p2 = ProjectFile::new(
            "abc".into(),
            "elf".into(),
            "/x/libapp.so".into(),
            NameOverlay::new(),
        );
        save_project(&path, &p2).unwrap();
        assert!(bak_path(&path).exists());
        assert_eq!(load_project(&path).unwrap().overlay.funcs.len(), 0);
        let bak: ProjectFile =
            serde_json::from_str(&std::fs::read_to_string(bak_path(&path)).unwrap()).unwrap();
        assert_eq!(bak.overlay.func_name(FuncId::new(0x1000)), Some("login"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn ida_and_symbol_exports_carry_overlay() {
        let mut model = SnapshotModel::default();
        let mut f = fruitter_core::snapshot::FunctionInfo::new(0x1000);
        f.raw_name = "orig".into();
        model.functions.insert(f.id, f);
        let mut resolved = BTreeMap::new();
        resolved.insert(FuncId::new(0x1000), AnnotatedName::original("orig"));
        let mut overlay = NameOverlay::new();
        overlay.set_func(FuncId::new(0x1000), "login");
        overlay.set_comment(FuncId::new(0x1000), 0x1004, "entry");
        let dir = std::env::temp_dir().join(format!("fruitter-exp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let idapath =
            export_ida_script(&dir.join("ida_script.py"), &model, &resolved, &overlay).unwrap();
        let py = std::fs::read_to_string(&idapath).unwrap();
        assert!(py.contains("set_name(0x1000, \"login\""), "{py}");
        assert!(py.contains("set_cmt(0x1004, \"entry\""), "{py}");
        let smpath = export_symbol_map(
            &dir.join("symbol_map.json"),
            &model,
            &resolved,
            &BTreeMap::new(),
            &overlay,
        )
        .unwrap();
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&smpath).unwrap()).unwrap();
        assert_eq!(v["functions"]["00001000"]["resolved_name"], "login");
        assert_eq!(v["functions"]["00001000"]["provenance"], "UserRenamed");
        assert_eq!(v["schema_version"], 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn sparse_resolved_exports_include_user_renames_and_all_funcs() {
        let mut model = SnapshotModel::default();
        let mut f1 = fruitter_core::snapshot::FunctionInfo::new(0x1000);
        f1.raw_name = "sub_1000".into();
        let mut f2 = fruitter_core::snapshot::FunctionInfo::new(0x2000);
        f2.raw_name = "helper".into();
        let mut stub = fruitter_core::snapshot::FunctionInfo::new(0x3000);
        stub.raw_name = "vm_stub".into();
        stub.is_stub = true;
        model.functions.insert(f1.id, f1);
        model.functions.insert(f2.id, f2);
        model.functions.insert(stub.id, stub);

        // Sparse resolved map: empty (mirrors opening an ELF before Auto-Deobf).
        let resolved: BTreeMap<FuncId, AnnotatedName> = BTreeMap::new();
        let mut overlay = NameOverlay::new();
        overlay.set_func(FuncId::new(0x1000), "login");

        let dir = std::env::temp_dir().join(format!("fruitter-sparse-exp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        let idapath =
            export_ida_script(&dir.join("ida_script.py"), &model, &resolved, &overlay).unwrap();
        let py = std::fs::read_to_string(&idapath).unwrap();
        assert!(
            py.contains("idaapi.set_name(0x1000, \"login\", idaapi.SN_NOWARN)"),
            "{py}"
        );
        assert!(py.contains("applied 1 renames"), "{py}");

        let smpath = export_symbol_map(
            &dir.join("symbol_map.json"),
            &model,
            &resolved,
            &BTreeMap::new(),
            &overlay,
        )
        .unwrap();
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&smpath).unwrap()).unwrap();
        assert_eq!(v["functions"].as_object().unwrap().len(), 2, "{v}");
        assert_eq!(v["functions"]["00001000"]["raw_name"], "sub_1000");
        assert_eq!(v["functions"]["00001000"]["resolved_name"], "login");
        assert_eq!(v["functions"]["00001000"]["provenance"], "UserRenamed");
        assert_eq!(v["functions"]["00002000"]["raw_name"], "helper");
        assert_eq!(v["functions"]["00002000"]["resolved_name"], "helper");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn load_project_strips_utf8_bom() {
        let dir = std::env::temp_dir().join(format!("fruitter-bom-proj-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("bom.frproj.json");
        let p = ProjectFile::new(
            "deadbeef".to_owned(),
            "elf".to_owned(),
            "libapp.so".to_owned(),
            NameOverlay::new(),
        );
        let json = format!("\u{feff}{}", serde_json::to_string_pretty(&p).unwrap());
        std::fs::write(&path, json).unwrap();
        let loaded = load_project(&path).expect("BOM-prefixed project JSON must load");
        assert_eq!(loaded.binary_kind, "elf");
        assert_eq!(loaded.binary_sha256, "deadbeef");
        std::fs::remove_dir_all(&dir).ok();
    }
}
