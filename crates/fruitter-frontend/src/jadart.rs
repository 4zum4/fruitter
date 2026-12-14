//! Minimal Jadart adapter. It consumes an optional `objects.json` produced by
//! Jadart and exposes address/native-name pairs for the hybrid reconciler.

use crate::{FrontendError, SnapshotFrontend};
use fruitter_core::ids::{ClassId, FuncId};
use fruitter_core::snapshot::{ClassInfo, FunctionInfo, SnapshotModel, SnapshotSource};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::path::Path;

#[derive(Debug, Deserialize)]
struct JadartFunction {
    address: u64,
    #[serde(default)]
    name: String,
    #[serde(default)]
    class_name: String,
    #[serde(default)]
    uri: String,
}

#[derive(Debug, Deserialize)]
struct JadartClass {
    id: u64,
    #[serde(default)]
    name: String,
    #[serde(default)]
    uri: String,
}

#[derive(Debug, Deserialize)]
struct JadartObjects {
    #[serde(default)]
    functions: Vec<JadartFunction>,
    #[serde(default)]
    classes: Vec<JadartClass>,
}

pub struct JadartFrontend;

impl SnapshotFrontend for JadartFrontend {
    fn name(&self) -> &'static str {
        "jadart"
    }

    fn parse(&self, dir: &Path) -> Result<SnapshotModel, FrontendError> {
        let path = dir.join("objects.json");
        let text = std::fs::read_to_string(&path)?;
        let raw: JadartObjects = serde_json::from_str(&text)
            .map_err(|e| FrontendError::Invalid(format!("bad objects.json: {e}")))?;
        let mut model = SnapshotModel {
            source: SnapshotSource::Jadart,
            ..Default::default()
        };
        for c in raw.classes {
            let id = ClassId::new(c.id);
            model.classes.insert(
                id,
                ClassInfo {
                    id,
                    name: c.name,
                    library_uri: c.uri,
                    super_name: None,
                    interfaces: Vec::new(),
                    mixins: Vec::new(),
                    size: None,
                    source_file: String::new(),
                    fields: BTreeSet::new(),
                    function_ids: BTreeSet::new(),
                },
            );
        }
        for f in raw.functions {
            let mut info = FunctionInfo::new(f.address);
            info.raw_name = f.name;
            info.class_name = f.class_name;
            info.library_uri = f.uri;
            info.is_stub = false;
            model.functions.insert(FuncId::new(f.address), info);
        }
        Ok(model)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_objects_json() {
        let dir = std::env::temp_dir().join(format!("fruitter-jadart-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("objects.json"),
            r#"{"functions":[{"address":4096,"name":"fromJson","class_name":"User","uri":"package:app/main.dart"}],"classes":[{"id":7,"name":"User","uri":"package:app/main.dart"}]}"#,
        )
        .unwrap();
        let model = JadartFrontend.parse(&dir).unwrap();
        assert_eq!(model.functions[&FuncId::new(4096)].raw_name, "fromJson");
        assert_eq!(model.classes[&ClassId::new(7)].name, "User");
        std::fs::remove_dir_all(&dir).ok();
    }
}
