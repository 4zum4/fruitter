//! Fruitter Database (`.frdb`, plan v14 #4): IDA-style binary database
//! that reopens instantly with zero ELF re-parse / zero Capstone.
//!
//! Layout: fixed header + `lz4_flex`-compressed `bincode` payload.
//! ```text
//! magic [8] "FRTRDB01" | schema_version u32 LE | compression u8 |
//! flags u8 | reserved u16 | payload_crc32 u32 LE (of compressed
//! payload) | uncompressed_len u64 LE | compressed payload...
//! ```
//! Saves are atomic (`<path>.tmp` -> `<path>.bak` -> rename), mirroring
//! `.frproj.json` persistence.

use crate::DeobfStats;
use crate::index::SearchIndex;
use crate::project::{Bookmark, LastLocation};
use crate::xrefs::XrefIndex;
use fruitter_core::ids::FuncId;
use fruitter_core::provenance::{AnnotatedName, NameOverlay};
use fruitter_core::snapshot::SnapshotModel;
use fruitter_core::types::DartType;
use fruitter_deobf::AnchorFinding;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const SCHEMA_VERSION: u32 = 1;
pub const MAGIC: &[u8; 8] = b"FRTRDB01";
pub const COMPRESSION_LZ4: u8 = 1;
/// magic(8) + schema(4) + compression(1) + flags(1) + reserved(2)
/// + crc32(4) + uncompressed_len(8)
pub const HEADER_LEN: usize = 28;
/// Sanity ceiling for a corrupt/hostile uncompressed length field.
pub const MAX_UNCOMPRESSED_LEN: u64 = 8 * 1024 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum DatabaseError {
    #[error("database I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("database schema {0} unsupported (expected {SCHEMA_VERSION})")]
    Schema(u32),
    #[error("bad database magic (not a .frdb file)")]
    Magic,
    #[error("database CRC mismatch: header {expected:#010x}, computed {actual:#010x}")]
    Crc { expected: u32, actual: u32 },
    #[error("unsupported database compression {0}")]
    Compression(u8),
    #[error("database uncompressed length {0} exceeds sanity limit {MAX_UNCOMPRESSED_LEN}")]
    TooLarge(u64),
    #[error("database truncated: {0}")]
    Truncated(&'static str),
    #[error("database bincode error: {0}")]
    Bincode(String),
    #[error("database lz4 error: {0}")]
    Lz4(String),
}

/// Fully-owned database payload (deserialize side).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FruitterDatabase {
    pub schema_version: u32,
    pub binary_sha256: String,
    pub binary_kind: String,
    pub binary_path: String,
    pub model: SnapshotModel,
    pub xref_index: XrefIndex,
    pub search_index: SearchIndex,
    pub resolved_funcs: BTreeMap<FuncId, AnnotatedName>,
    pub resolved_fields: BTreeMap<String, AnnotatedName>,
    pub return_types: BTreeMap<FuncId, DartType>,
    pub field_types: BTreeMap<String, DartType>,
    pub type_hints: BTreeMap<String, String>,
    pub anchors: Vec<AnchorFinding>,
    pub deobf_stats: DeobfStats,
    pub overlay: NameOverlay,
    pub bookmarks: Vec<Bookmark>,
    pub last_location: Option<LastLocation>,
}

/// Borrowed payload view (serialize side from a live session, no
/// cloning of the model/indexes). Field order must match
/// [`FruitterDatabase`] — bincode 1 encodes structs positionally.
#[derive(Debug, Serialize)]
pub struct FruitterDatabaseRef<'a> {
    pub schema_version: u32,
    pub binary_sha256: &'a str,
    pub binary_kind: &'a str,
    pub binary_path: String,
    pub model: &'a SnapshotModel,
    pub xref_index: &'a XrefIndex,
    pub search_index: &'a SearchIndex,
    pub resolved_funcs: &'a BTreeMap<FuncId, AnnotatedName>,
    pub resolved_fields: &'a BTreeMap<String, AnnotatedName>,
    pub return_types: &'a BTreeMap<FuncId, DartType>,
    pub field_types: &'a BTreeMap<String, DartType>,
    pub type_hints: &'a BTreeMap<String, String>,
    pub anchors: &'a [AnchorFinding],
    pub deobf_stats: &'a DeobfStats,
    pub overlay: &'a NameOverlay,
    pub bookmarks: &'a [Bookmark],
    pub last_location: Option<LastLocation>,
}

impl<'a> From<&'a FruitterDatabase> for FruitterDatabaseRef<'a> {
    fn from(db: &'a FruitterDatabase) -> Self {
        Self {
            schema_version: db.schema_version,
            binary_sha256: &db.binary_sha256,
            binary_kind: &db.binary_kind,
            binary_path: db.binary_path.clone(),
            model: &db.model,
            xref_index: &db.xref_index,
            search_index: &db.search_index,
            resolved_funcs: &db.resolved_funcs,
            resolved_fields: &db.resolved_fields,
            return_types: &db.return_types,
            field_types: &db.field_types,
            type_hints: &db.type_hints,
            anchors: &db.anchors,
            deobf_stats: &db.deobf_stats,
            overlay: &db.overlay,
            bookmarks: &db.bookmarks,
            last_location: db.last_location.clone(),
        }
    }
}

fn header_bytes(crc32: u32, uncompressed_len: u64) -> [u8; HEADER_LEN] {
    let mut h = [0u8; HEADER_LEN];
    h[0..8].copy_from_slice(MAGIC);
    h[8..12].copy_from_slice(&SCHEMA_VERSION.to_le_bytes());
    h[12] = COMPRESSION_LZ4;
    h[13] = 0; // flags
    // 14..16 reserved
    h[16..20].copy_from_slice(&crc32.to_le_bytes());
    h[20..28].copy_from_slice(&uncompressed_len.to_le_bytes());
    h
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), DatabaseError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = suffixed(path, ".tmp");
    std::fs::write(&tmp, bytes)?;
    if path.exists() {
        std::fs::copy(path, suffixed(path, ".bak"))?;
    }
    rename_over(&tmp, path)?;
    Ok(())
}

fn suffixed(p: &Path, suffix: &str) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

fn rename_over(tmp: &Path, dst: &Path) -> Result<(), std::io::Error> {
    match std::fs::rename(tmp, dst) {
        Ok(()) => Ok(()),
        Err(_) => {
            if dst.exists() {
                std::fs::remove_file(dst)?;
            }
            std::fs::rename(tmp, dst)
        }
    }
}

/// Serialize + compress + atomic-write a borrowed payload view with progress callbacks.
pub fn save_database_ref_with_progress(
    path: &Path,
    db: &FruitterDatabaseRef<'_>,
    progress: &(dyn Fn(usize, usize) + Sync + Send),
) -> Result<(), DatabaseError> {
    if db.schema_version != SCHEMA_VERSION {
        return Err(DatabaseError::Schema(db.schema_version));
    }
    progress(1, 4);
    let raw = bincode::serialize(db).map_err(|e| DatabaseError::Bincode(e.to_string()))?;
    progress(2, 4);
    let uncompressed_len = raw.len() as u64;
    let compressed = lz4_flex::block::compress(&raw);
    let crc = crc32fast::hash(&compressed);
    progress(3, 4);
    let mut out = Vec::with_capacity(HEADER_LEN + compressed.len());
    out.extend_from_slice(&header_bytes(crc, uncompressed_len));
    out.extend_from_slice(&compressed);
    atomic_write(path, &out)?;
    progress(4, 4);
    Ok(())
}

/// Serialize + compress + atomic-write a borrowed payload view.
pub fn save_database_ref(path: &Path, db: &FruitterDatabaseRef<'_>) -> Result<(), DatabaseError> {
    save_database_ref_with_progress(path, db, &|_, _| {})
}

/// Serialize + compress + atomic-write an owned payload.
pub fn save_database(path: &Path, db: &FruitterDatabase) -> Result<(), DatabaseError> {
    save_database_ref(path, &FruitterDatabaseRef::from(db))
}

/// Parse + verify (magic/schema/CRC/length) + decompress + deserialize.
pub fn load_database(path: &Path) -> Result<FruitterDatabase, DatabaseError> {
    let bytes = std::fs::read(path)?;
    if bytes.len() < HEADER_LEN {
        return Err(DatabaseError::Truncated("header"));
    }
    if &bytes[0..8] != MAGIC {
        return Err(DatabaseError::Magic);
    }
    let schema = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    if schema != SCHEMA_VERSION {
        return Err(DatabaseError::Schema(schema));
    }
    let compression = bytes[12];
    if compression != COMPRESSION_LZ4 {
        return Err(DatabaseError::Compression(compression));
    }
    let expected_crc = u32::from_le_bytes(bytes[16..20].try_into().unwrap());
    let uncompressed_len = u64::from_le_bytes(bytes[20..28].try_into().unwrap());
    if uncompressed_len > MAX_UNCOMPRESSED_LEN {
        return Err(DatabaseError::TooLarge(uncompressed_len));
    }
    let payload = &bytes[HEADER_LEN..];
    let actual_crc = crc32fast::hash(payload);
    if actual_crc != expected_crc {
        return Err(DatabaseError::Crc {
            expected: expected_crc,
            actual: actual_crc,
        });
    }
    let raw = lz4_flex::block::decompress(payload, uncompressed_len as usize)
        .map_err(|e| DatabaseError::Lz4(e.to_string()))?;
    if raw.len() as u64 != uncompressed_len {
        return Err(DatabaseError::TooLarge(uncompressed_len));
    }
    let db: FruitterDatabase =
        bincode::deserialize(&raw).map_err(|e| DatabaseError::Bincode(e.to_string()))?;
    if db.schema_version != SCHEMA_VERSION {
        return Err(DatabaseError::Schema(db.schema_version));
    }
    Ok(db)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{LoadRequest, SessionState};
    use fruitter_core::ids::FuncId;
    use fruitter_core::provenance::AnnotatedName;

    fn plain_so() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join("testdata/build/plain/lib/arm64-v8a/libapp.so")
    }

    fn fresh_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "fruitter-frdb-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn frdb_roundtrip_preserves_model_indexes_deobf_and_overlay() {
        let so = plain_so();
        if !so.exists() {
            eprintln!("skip: fixture absent");
            return;
        }
        let dir = fresh_dir("roundtrip");
        // Copy the ELF so we can delete it before reopening the .frdb.
        let elf_copy = dir.join("libapp.so");
        std::fs::copy(&so, &elf_copy).unwrap();

        let mut s = SessionState::new();
        s.open_blocking(LoadRequest::Elf(elf_copy.clone())).unwrap();
        let model = s.model().unwrap().clone();
        let func_count = model.functions.len();
        let pool_count = model.pool.len();
        let first = *model.functions.keys().next().unwrap();
        let second = model.functions.keys().nth(1).copied().unwrap_or(first);
        s.rename_func(first, "frdbRenamedTarget").unwrap();
        s.toggle_bookmark(second, None, "bm".into());
        // Simulate an Auto-Deobf result (sparse: one renamed entry).
        {
            let mut a = AnnotatedName::original(s.func_display_name(second));
            a.resolved_name = "deobfResolved".into();
            a.is_obfuscated = true;
            let mut result = fruitter_deobf::LightweightDeobfResult::default();
            result.functions.insert(format!("{:x}", second.get()), a);
            s.apply_deobf_result(result);
        }
        // Navigate so last_location is recorded.
        s.navigate(crate::NavEntry {
            func: first,
            addr: Some(first.get()),
            view: crate::ViewMode::AsmHir,
        });
        let xref_edges = s.xrefs().direct_edge_count();
        let hit_count = s
            .search("frdbRenamedTarget", crate::SearchFilter::All, 10)
            .len();

        let db_path = dir.join("app.frdb");
        s.save_database(&db_path).unwrap();
        assert!(db_path.exists());
        assert_eq!(s.database_path(), Some(db_path.as_path()));

        // The database must stand alone: delete the original ELF.
        std::fs::remove_file(&elf_copy).unwrap();
        assert!(!elf_copy.exists());

        let mut s2 = SessionState::new();
        s2.open_database_blocking(&db_path).unwrap();
        let m2 = s2.model().unwrap();
        assert_eq!(m2.functions.len(), func_count);
        assert_eq!(m2.pool.len(), pool_count);
        // Overlay / bookmarks / nav survived.
        assert_eq!(
            s2.overlay().func_name(first),
            Some("frdbRenamedTarget"),
            "overlay rename must round-trip"
        );
        assert_eq!(s2.func_display_name(first), "frdbRenamedTarget");
        assert_eq!(s2.bookmarks().len(), 1);
        assert_eq!(s2.nav_current().map(|e| e.func), Some(first));
        // Indexes were preloaded, not rebuilt: edges + search agree.
        assert_eq!(s2.xrefs().direct_edge_count(), xref_edges);
        assert_eq!(s2.search_index().functions(), func_count);
        assert!(
            s2.search("frdb", crate::SearchFilter::Functions, 10)
                .iter()
                .any(|h| h.func == Some(first)),
            "overlay name searchable after frdb load"
        );
        assert!(hit_count >= 1);
        // Auto-Deobf result survived as a sparse entry.
        assert_eq!(
            s2.resolved_funcs()
                .get(&second)
                .map(|a| a.resolved_name.as_str()),
            Some("deobfResolved")
        );
        assert_eq!(s2.func_display_name(second), "deobfResolved");
        // View compilation still works without the ELF (LIR fallback).
        let v = s2.view(first).unwrap();
        assert!(!v.hir_doc.lines.is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn frdb_rejects_corrupt_crc_and_bad_schema() {
        if !plain_so().exists() {
            eprintln!("skip: fixture absent");
            return;
        }
        let dir = fresh_dir("corrupt");
        let mut s = SessionState::new();
        s.open_blocking(LoadRequest::Elf(plain_so())).unwrap();
        let good = dir.join("good.frdb");
        s.save_database(&good).unwrap();
        let bytes = std::fs::read(&good).unwrap();
        assert!(bytes.len() > HEADER_LEN + 4);

        // 1) Flip a payload byte -> CRC32 mismatch (error, no panic).
        let mut bad = bytes.clone();
        let mid = HEADER_LEN + 2;
        bad[mid] ^= 0xff;
        let bad_path = dir.join("corrupt-crc.frdb");
        std::fs::write(&bad_path, &bad).unwrap();
        match load_database(&bad_path) {
            Err(DatabaseError::Crc { .. }) => {}
            other => panic!("expected Crc error, got {other:?}"),
        }
        let mut s2 = SessionState::new();
        assert!(s2.open_database_blocking(&bad_path).is_err());

        // 2) Wrong schema version in header -> Schema error.
        let mut bad_schema = bytes.clone();
        bad_schema[8..12].copy_from_slice(&999u32.to_le_bytes());
        let schema_path = dir.join("bad-schema.frdb");
        std::fs::write(&schema_path, &bad_schema).unwrap();
        match load_database(&schema_path) {
            Err(DatabaseError::Schema(999)) => {}
            other => panic!("expected Schema(999), got {other:?}"),
        }

        // 3) Bad magic and truncated files are clean errors.
        let mut bad_magic = bytes.clone();
        bad_magic[0] = b'X';
        let magic_path = dir.join("bad-magic.frdb");
        std::fs::write(&magic_path, &bad_magic).unwrap();
        assert!(matches!(
            load_database(&magic_path),
            Err(DatabaseError::Magic)
        ));
        let trunc_path = dir.join("trunc.frdb");
        std::fs::write(&trunc_path, &bytes[..10]).unwrap();
        assert!(matches!(
            load_database(&trunc_path),
            Err(DatabaseError::Truncated(_))
        ));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn frdb_header_layout_is_stable() {
        assert_eq!(HEADER_LEN, 28);
        let h = header_bytes(0xdeadbeef, 12345);
        assert_eq!(&h[0..8], MAGIC);
        assert_eq!(u32::from_le_bytes(h[8..12].try_into().unwrap()), 1);
        assert_eq!(h[12], COMPRESSION_LZ4);
        assert_eq!(
            u32::from_le_bytes(h[16..20].try_into().unwrap()),
            0xdeadbeef
        );
        assert_eq!(u64::from_le_bytes(h[20..28].try_into().unwrap()), 12345);
        let _ = FuncId::new(0);
    }

    #[test]
    fn frdb_async_save_fires_wakeups_and_roundtrips() {
        use crate::SaveEvent;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::{Duration, Instant};

        let so = plain_so();
        if !so.exists() {
            eprintln!("skip: fixture absent");
            return;
        }
        let dir = fresh_dir("async-save");
        let mut s = SessionState::new();
        s.open_blocking(LoadRequest::Elf(so)).unwrap();
        let first = *s.model().unwrap().functions.keys().next().unwrap();
        s.rename_func(first, "asyncSavedName").unwrap();
        assert!(s.is_dirty());

        let db_path = dir.join("async.frdb");
        let wakeups = Arc::new(AtomicUsize::new(0));
        let w = wakeups.clone();
        let rx = s.spawn_save_database_async_with_wakeup(
            db_path.clone(),
            Some(Arc::new(move || {
                w.fetch_add(1, Ordering::Relaxed);
            })),
        );

        let deadline = Instant::now() + Duration::from_secs(60);
        let (saved_path, saved_rev) = loop {
            match rx.recv_timeout(Duration::from_secs(5)) {
                Ok(SaveEvent::Progress { .. }) => {}
                Ok(SaveEvent::Saved { path, revision }) => break (path, revision),
                Ok(SaveEvent::Failed(e)) => panic!("async save failed: {e}"),
                Err(_) => assert!(Instant::now() < deadline, "async save timed out"),
            }
        };
        assert_eq!(saved_path, db_path);
        assert!(wakeups.load(Ordering::Relaxed) >= 2);
        s.mark_database_saved(saved_path, saved_rev);
        assert!(!s.is_dirty());
        assert_eq!(s.database_path(), Some(db_path.as_path()));

        let mut s2 = SessionState::new();
        s2.open_database_blocking(&db_path).unwrap();
        assert_eq!(s2.func_display_name(first), "asyncSavedName");
        std::fs::remove_dir_all(&dir).ok();
    }
}
