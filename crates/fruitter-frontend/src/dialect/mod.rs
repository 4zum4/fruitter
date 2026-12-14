//! Multi-version snapshot dialects (Phase S): per-Dart-version stream
//! differences isolated behind one trait so the Dart 3.11 decoder body
//! never branches on version strings again (removes the v7 Rule 11
//! exception). Unknown digests still fail loud in
//! `native_elf::probe_snapshot_headers` before any dialect is selected.

pub mod dart311;
pub mod dart36;

pub use dart36::Dart362;
pub use dart311::Dart311;

/// Per-version snapshot stream dialect.
pub trait SnapshotDialect {
    /// Snapshot version digest (32-char ASCII hex from the blob header).
    fn digest(&self) -> &'static str;
    /// Dart version string (`"3.11.0"`, `"3.6.2"`, ...).
    fn dart_version(&self) -> &'static str;
    /// Map a raw cluster CID to the canonical numbering used by the
    /// decoder dispatch (identity for 3.11).
    fn remap_cid(&self, raw: u32) -> u32;
    /// ObjectStore root refs read by `ProgramDeserializationRoots`
    /// for kFullAOT snapshots (list_class_..slow_tts_stub_ inclusive).
    /// `0` means "not validated for this dialect" (dispatch table
    /// decode is skipped with a recorded error, never guessed).
    fn root_ref_count(&self) -> u64;
}

static DART311: Dart311 = Dart311;
static DART362: Dart362 = Dart362;

/// All registered dialects (deterministic order).
pub fn all_dialects() -> [&'static dyn SnapshotDialect; 2] {
    [&DART311, &DART362]
}

pub fn dialect_for_digest(digest: &str) -> Option<&'static dyn SnapshotDialect> {
    all_dialects().into_iter().find(|d| d.digest() == digest)
}

pub fn dialect_for_version(version: &str) -> Option<&'static dyn SnapshotDialect> {
    all_dialects()
        .into_iter()
        .find(|d| d.dart_version() == version)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_covers_known_digests() {
        assert_eq!(
            dialect_for_digest("78da37fed6bf1489361a312568249f3f").map(|d| d.dart_version()),
            Some("3.11.0")
        );
        assert_eq!(
            dialect_for_digest("f956f595844a2f845a55707faaaa51e4").map(|d| d.dart_version()),
            Some("3.6.2")
        );
        assert!(dialect_for_digest("deadbeef").is_none());
    }

    #[test]
    fn dart362_call_site_trio_remaps_to_canonical() {
        let d = dialect_for_version("3.6.2").unwrap();
        assert_eq!(d.remap_cid(33), 35);
        assert_eq!(d.remap_cid(34), 34);
        assert_eq!(d.remap_cid(35), 35);
        assert_eq!(d.remap_cid(93), 93);
        let d11 = dialect_for_version("3.11.0").unwrap();
        assert_eq!(d11.remap_cid(33), 33);
        assert_eq!(d11.root_ref_count(), 242);
    }
}
