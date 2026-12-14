//! Dart 3.11.0 snapshot dialect: canonical CID numbering (the decoder
//! dispatch is written against this numbering).

use super::SnapshotDialect;

pub struct Dart311;

impl SnapshotDialect for Dart311 {
    fn digest(&self) -> &'static str {
        "78da37fed6bf1489361a312568249f3f"
    }
    fn dart_version(&self) -> &'static str {
        "3.11.0"
    }
    fn remap_cid(&self, raw: u32) -> u32 {
        raw
    }
    fn root_ref_count(&self) -> u64 {
        // ObjectStore fields list_class_..slow_tts_stub_ inclusive in
        // shipped 3.11.0 kFullAOT snapshots (validated empirically:
        // field tables + dispatch stream end exactly at blob_end).
        242
    }
}
