//! Parser for the JSON obfuscation map emitted by Dart's AOT compiler when
//! `--save-obfuscation-map` is used. The format is a flat array of alternating
//! `[original_name, obfuscated_name, ...]` strings.

use crate::FrontendError;
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ObfuscationMap {
    /// obfuscated identifier -> original identifier
    pub by_obfuscated: BTreeMap<String, String>,
    /// original identifier -> obfuscated identifier
    pub by_original: BTreeMap<String, String>,
}

impl ObfuscationMap {
    pub fn from_json(text: &str) -> Result<Self, FrontendError> {
        let values: Vec<String> = serde_json::from_str(text)
            .map_err(|e| FrontendError::Invalid(format!("bad obfuscation map: {e}")))?;
        let mut out = Self::default();
        let (chunks, remainder) = values.as_chunks::<2>();
        for pair in chunks {
            out.by_original.insert(pair[0].clone(), pair[1].clone());
            out.by_obfuscated.insert(pair[1].clone(), pair[0].clone());
        }
        if !remainder.is_empty() {
            return Err(FrontendError::Invalid(
                "obfuscation map has an odd number of entries".to_owned(),
            ));
        }
        Ok(out)
    }

    pub fn from_file(path: &Path) -> Result<Self, FrontendError> {
        let text = std::fs::read_to_string(path)?;
        Self::from_json(&text)
    }

    pub fn len(&self) -> usize {
        self.by_obfuscated.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_obfuscated.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_alternating_pairs() {
        let m = ObfuscationMap::from_json(r#"["fromJson","aVa","toJson","bWc"]"#).unwrap();
        assert_eq!(m.len(), 2);
        assert_eq!(m.by_obfuscated["aVa"], "fromJson");
        assert_eq!(m.by_original["toJson"], "bWc");
        assert!(ObfuscationMap::from_json(r#"["odd"]"#).is_err());
    }
}
