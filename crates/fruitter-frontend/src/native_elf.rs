//! Native Dart AOT snapshot frontend — v6 spike (see
//! `docs/native_snapshot_spike.md`).
//!
//! This module locates Dart snapshot blobs inside `libapp.so`, parses their
//! headers (magic `0xdcdcf5f5`, payload size, version, 32-char ASCII version
//! digest, NUL-terminated feature string; unknown digests are rejected
//! fail-loud), then fully deserializes the isolate snapshot: allocation
//! cluster walk, fill-section decode of every cluster kind present in
//! Dart 3.11 AOT snapshots, and instructions-table entry resolution
//! against the ELF `_kDartIsolateSnapshotInstructions` dynsym, producing a
//! complete `SnapshotModel`. Unsupported layouts fail loud with cluster
//! index and stream offset instead of guessing.

use crate::{FrontendError, SnapshotFrontend};
use fruitter_core::snapshot::{PointerMode, SnapshotModel, SnapshotSource};
use goblin::elf::Elf;
use std::path::Path;

/// Dart snapshot magic (little-endian u32, empirically at each blob start).
pub const SNAPSHOT_MAGIC: u32 = 0xdcdcf5f5;

/// Known snapshot version digests -> Dart version. Anything not listed here
/// is rejected fail-loud instead of being guessed.
pub const KNOWN_DIGESTS: &[(&str, &str)] = &[
    ("78da37fed6bf1489361a312568249f3f", "3.11.0"),
    ("f956f595844a2f845a55707faaaa51e4", "3.6.2"),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotHeaderInfo {
    /// File offset of the blob header.
    pub offset: u64,
    /// Payload size field from the header (bytes after the fixed fields).
    pub size_field: u32,
    /// Header version field (3 on Dart 3.11 fixtures).
    pub version: u32,
    /// 32-char ASCII version digest.
    pub digest: String,
    /// Dart version resolved through `KNOWN_DIGESTS`.
    pub dart_version: String,
    /// Feature string (e.g. "product ... compressed-pointers").
    pub features: String,
}

fn u32_le(bytes: &[u8], at: usize) -> Option<u32> {
    bytes
        .get(at..at + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Scan `bytes` for snapshot headers and parse each one with bounds checks.
/// Returns Err (fail-loud) when a magic candidate is truncated, its digest
/// is not ASCII/known, or its size field runs past the end of the file.
pub fn probe_snapshot_headers(bytes: &[u8]) -> Result<Vec<SnapshotHeaderInfo>, String> {
    let magic = SNAPSHOT_MAGIC.to_le_bytes();
    let mut out = Vec::new();
    let mut search_from = 0usize;
    while let Some(rel) = bytes[search_from..].windows(4).position(|w| w == magic) {
        let at = search_from + rel;
        search_from = at + 4;
        // Fixed fields: magic(4) size(4) zero(4) version(4) zero(4) digest(32)
        let digest_at = at + 20;
        let features_at = digest_at + 32;
        let Some(size_field) = u32_le(bytes, at + 4) else {
            return Err(format!("snapshot header at {at:#x} truncated (size)"));
        };
        let version = u32_le(bytes, at + 12)
            .ok_or_else(|| format!("snapshot header at {at:#x} truncated (version)"))?;
        let digest_bytes = bytes
            .get(digest_at..features_at)
            .ok_or_else(|| format!("snapshot header at {at:#x} truncated (digest)"))?;
        let digest = std::str::from_utf8(digest_bytes)
            .map_err(|_| format!("snapshot header at {at:#x} has non-ASCII digest"))?
            .to_owned();
        let Some(&(_, dart_version)) = KNOWN_DIGESTS.iter().find(|(d, _)| *d == digest) else {
            return Err(format!(
                "unknown snapshot digest {digest:?} at {at:#x} (not in KNOWN_DIGESTS; refusing to guess)"
            ));
        };
        let feat_end = bytes[features_at..]
            .iter()
            .position(|b| *b == 0)
            .map(|p| features_at + p)
            .ok_or_else(|| format!("snapshot header at {at:#x} has unterminated features"))?;
        let features = String::from_utf8_lossy(&bytes[features_at..feat_end]).into_owned();
        // dwarf_stack_traces_mode (Phase N): the snapshot *stream* format
        // is unchanged — verified empirically on the Dart 3.11
        // `--split-debug-info` fixture (full fill walk, bad_refs == 0):
        // per-function sizes come from the instructions table
        // pc_offsets, which this reader uses, unlike Blutter's reader
        // that expects sizes on Code objects. Names/URIs stripped in
        // DWARF mode stay raw/obfuscated snapshot values (never invented);
        // the feature string remains visible in model warnings.
        if size_field as u64 > bytes.len() as u64 {
            return Err(format!(
                "snapshot header at {at:#x} size field {size_field} exceeds file"
            ));
        }
        out.push(SnapshotHeaderInfo {
            offset: at as u64,
            size_field,
            version,
            digest,
            dart_version: dart_version.to_owned(),
            features,
        });
    }
    if out.is_empty() {
        return Err("no Dart snapshot magic found in ELF".to_owned());
    }
    Ok(out)
}

/// Allocation-section cluster inventory (v6 M2, measured against Dart
/// 3.11 `app_snapshot.cc`/`datastream.h`): walks every cluster header in
/// the isolate snapshot's allocation section, summing objects per class
/// id. The walk is self-validating: total walked objects must equal
/// `num_objects - num_base_objects`, and Code objects (regular + deferred)
/// must equal the preamble's instructions-table length — the same
/// invariants the VM Deserializer asserts. Unsupported cluster kinds fail
/// loud instead of guessing a skip length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterInventory {
    pub num_base_objects: u64,
    pub num_objects: u64,
    pub num_clusters: u64,
    pub instructions_table_len: u64,
    pub clusters_walked: u64,
    pub total_walked: u64,
    /// Objects per class id (BTreeMap for determinism).
    pub by_cid: std::collections::BTreeMap<u32, u64>,
}

impl ClusterInventory {
    pub fn count_for(&self, cid: u32) -> u64 {
        self.by_cid.get(&cid).copied().unwrap_or(0)
    }
}

struct Stream<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Stream<'a> {
    fn byte(&mut self) -> Result<u8, String> {
        let b = *self
            .bytes
            .get(self.pos)
            .ok_or_else(|| "snapshot stream truncated".to_owned())?;
        self.pos += 1;
        Ok(b)
    }
    /// ReadUnsigned: 7-bit groups, terminal byte > 127 contributes (b-128).
    fn unsigned(&mut self) -> Result<u64, String> {
        let mut r: u64 = 0;
        let mut s = 0u32;
        loop {
            let b = self.byte()?;
            if b > 127 {
                return Ok(r | (((b - 128) as u64) << s));
            }
            r |= (b as u64) << s;
            s += 7;
            if s > 63 {
                return Err("unsigned overflow in snapshot stream".to_owned());
            }
        }
    }
    /// Read32/Read64 with kEndByteMarker=192 (tags, i32 alloc fields, i64 Mint values):
    /// same byte consumption, terminal chunk is (b-192).
    fn marked32(&mut self) -> Result<u32, String> {
        let mut r: u32 = 0;
        let mut s = 0u32;
        loop {
            let b = self.byte()?;
            if b > 127 {
                return Ok(r | (((b.wrapping_sub(192)) as u32) << s));
            }
            r |= (b as u32) << s;
            s += 7;
            if s > 35 {
                return Err("marked32 overflow in snapshot stream".to_owned());
            }
        }
    }
    fn marked64(&mut self) -> Result<u64, String> {
        let mut r: u64 = 0;
        let mut s = 0u32;
        loop {
            let b = self.byte()?;
            if b > 127 {
                return Ok(r | (((b.wrapping_sub(192)) as u64) << s));
            }
            r |= (b as u64) << s;
            s += 7;
            if s > 63 {
                return Err("marked64 overflow in snapshot stream".to_owned());
            }
        }
    }
    fn canonical_layout(&mut self, count: u64, canonical: bool) -> Result<(), String> {
        if !canonical {
            return Ok(());
        }
        let _table_length = self.unsigned()?;
        let first = self.unsigned()?;
        let n = count
            .checked_sub(first)
            .ok_or_else(|| "canonical layout first_element > count".to_owned())?;
        for _ in 0..n {
            self.unsigned()?;
        }
        Ok(())
    }
}

/// Fixed-size allocation clusters (count varint only), by class id.
/// Verified against Dart 3.11 `app_snapshot.cc` ReadAlloc bodies.
const FIXED_SIZE_CIDS: &[u32] = &[
    6, 7, 8, 9, 10, 11, 12, 13, 14, 35, 36, 37, 38, 39, 42, 43, 46, 57, 62, 64, 65, 66, 77, 79, 80,
    87, 89, 92,
];
/// Per-object length varint clusters (count + count × varint).
const PER_OBJECT_VARINT_CIDS: &[u32] = &[17, 23, 24, 25, 26, 28, 29, 30, 67, 90, 91];

/// Instance-deserialization cluster CIDs: `kInstanceCid` (45) and every
/// allocated class (`cid >= kNumPredefinedCids` = 175), plus the Dart 3.11
/// `CLASS_LIST_FFI_TYPE_MARKER` classes (FfiInt8..FfiBool = 97..=109, per
/// `class_id.h` numbering: CLASS_LIST occupies 4..=95, FFI list starts at
/// 96 = FfiNativeFunction). `Deserializer::ReadCluster` maps exactly the
/// marker types to `InstanceDeserializationCluster` (`app_snapshot.cc`,
/// `CASE_FFI_CID` over `CLASS_LIST_FFI_TYPE_MARKER`); they were previously
/// reported as "not ported" if a snapshot contained one.
fn is_instance_cid(cid: u32) -> bool {
    cid == 45 || cid >= 175 || (97..=109).contains(&cid)
}

/// One allocation-section cluster with the auxiliary values its Dart 3.11
/// `ReadAlloc` body consumes (Class predefined/allocated split, Instance
/// field-layout words, Code regular count) plus its first ref index.
#[derive(Debug, Clone)]
struct ClusterAlloc {
    cid: u32,
    #[allow(dead_code)]
    canonical: bool,
    count: u64,
    aux: u64,
    aux2: u64,
    start_ref: u64,
}

struct AllocWalk {
    inventory: ClusterInventory,
    /// Per-cluster allocation records, in stream order.
    order: Vec<ClusterAlloc>,
    /// Stream position where the fill section begins.
    fill_start: usize,
    /// Regular (non-deferred) Code objects from the Code cluster.
    #[allow(dead_code)]
    code_regular: u64,
    instruction_table_data_offset: u64,
    /// Mint (i64) values by ref index, captured in the alloc section.
    mints: std::collections::BTreeMap<u64, i64>,
    /// Blob end file offset (header offset + size_field + 4).
    blob_end: usize,
}

fn walk_alloc(bytes: &[u8], blob_index: usize) -> Result<AllocWalk, String> {
    let headers = probe_snapshot_headers(bytes)?;
    let header = headers.get(blob_index).unwrap_or(&headers[0]);
    let stream_at = (header.offset as usize) + 20 + 32 + header.features.len() + 1;
    let mut st = Stream {
        bytes,
        pos: stream_at,
    };
    let num_base_objects = st.unsigned()?;
    let num_objects = st.unsigned()?;
    let num_clusters = st.unsigned()?;
    let instructions_table_len = st.unsigned()?;
    let instruction_table_data_offset = st.unsigned()?;

    let mut by_cid: std::collections::BTreeMap<u32, u64> = std::collections::BTreeMap::new();
    let mut total_walked: u64 = 0;
    let mut order: Vec<ClusterAlloc> = Vec::new();
    let mut code_regular: u64 = 0;
    let mut mints: std::collections::BTreeMap<u64, i64> = std::collections::BTreeMap::new();
    let mut next_ref: u64 = 1 + num_base_objects;
    let blob_end = (header.offset as usize) + (header.size_field as usize) + 4;
    // Phase S: per-version CID remap lives in the SnapshotDialect
    // registry (crate::dialect); the decoder body below is written
    // against canonical (3.11) numbering for every dialect.
    let dialect = crate::dialect::dialect_for_version(&header.dart_version);
    let cid_remap = |raw: u32| -> u32 { dialect.map_or(raw, |d| d.remap_cid(raw)) };
    for ci in 0..num_clusters {
        let tags = st.marked32()?;
        let cid = cid_remap((tags >> 12) & 0xFFFFF);
        let canonical = (tags >> 1) & 1 == 1;
        let start_ref = next_ref;
        let (mut aux, mut aux2): (u64, u64) = (0, 0);
        let count: u64 = match cid {
            93 => {
                // String: per-object encoded (length<<1|cid-94) + canonical
                // layout. The VM snapshot blob (index 0) omits the layout
                // (measured: next cluster aligns only without it).
                let count = st.unsigned()?;
                for _ in 0..count {
                    st.unsigned()?;
                }
                if blob_index != 0 {
                    st.canonical_layout(count, canonical)?;
                }
                count
            }
            61 => {
                // Mint: per-object int64 varint (Read<int64_t>, marker 192,
                // up to 10 bytes — consume with a 64-bit accumulator).
                let count = st.unsigned()?;
                for i in 0..count {
                    let v = st.marked64()?;
                    mints.insert(start_ref + i, v as i64);
                }
                count
            }
            18 => {
                // Code: count + deferred count, each per-code i32 varint.
                let count = st.unsigned()?;
                code_regular = count;
                aux = count;
                for _ in 0..count {
                    st.marked32()?;
                }
                let deferred = st.unsigned()?;
                for _ in 0..deferred {
                    st.marked32()?;
                }
                count + deferred
            }
            47 => {
                // TypeArguments: per-object length varint + canonical layout.
                let count = st.unsigned()?;
                for _ in 0..count {
                    st.unsigned()?;
                }
                st.canonical_layout(count, canonical)?;
                count
            }
            49..=52 => {
                // Type/FunctionType/RecordType/TypeParameter: fixed + layout.
                let count = st.unsigned()?;
                st.canonical_layout(count, canonical)?;
                count
            }
            5 => {
                // Class: predefined (per-class i32 cid) + allocated count.
                let pre = st.unsigned()?;
                aux = pre;
                for _ in 0..pre {
                    st.marked32()?;
                }
                let alloc = st.unsigned()?;
                aux2 = alloc;
                pre + alloc
            }
            _ if is_instance_cid(cid) => {
                // Instance cluster: count + next_field_offset i32 +
                // instance_size i32 (allocated classes, kInstanceCid, or
                // CLASS_LIST_FFI_TYPE_MARKER predefined classes).
                let count = st.unsigned()?;
                aux = st.marked32()? as u64;
                aux2 = st.marked32()? as u64;
                count
            }
            112..=169 => {
                // TypedData family: remainder 0 = internal (per-object
                // length), remainders 1/2/3 = view/external (fixed-size).
                let count = st.unsigned()?;
                if cid < 168 && (cid - 112) % 4 == 0 {
                    for _ in 0..count {
                        st.unsigned()?;
                    }
                }
                count
            }
            1 => {
                // kDeltaEncodedTypedDataCid == kNativePointer: per-object
                // length-in-bytes varint (DeltaEncodedTypedData cluster).
                let count = st.unsigned()?;
                for _ in 0..count {
                    st.unsigned()?;
                }
                count
            }
            _ if FIXED_SIZE_CIDS.contains(&cid) => st.unsigned()?,
            _ if PER_OBJECT_VARINT_CIDS.contains(&cid) => {
                let count = st.unsigned()?;
                for _ in 0..count {
                    st.unsigned()?;
                }
                count
            }
            _ => {
                return Err(format!(
                    "unsupported cluster cid {cid} at cluster {ci} (offset {:#x}); \
                     its ReadAlloc skip is not ported yet",
                    st.pos
                ));
            }
        };
        *by_cid.entry(cid).or_default() += count;
        total_walked += count;
        order.push(ClusterAlloc {
            cid,
            canonical,
            count,
            aux,
            aux2,
            start_ref,
        });
        next_ref += count;
    }

    let expected = num_objects
        .checked_sub(num_base_objects)
        .ok_or_else(|| "num_objects < num_base_objects in snapshot preamble".to_owned())?;
    if total_walked != expected {
        return Err(format!(
            "cluster walk mismatch: walked {total_walked} objects, preamble expects {expected}"
        ));
    }
    let code_count = by_cid.get(&18).copied().unwrap_or(0);
    if code_count != instructions_table_len {
        return Err(format!(
            "code inventory mismatch: counted {code_count} Code objects, \
             instructions_table_len={instructions_table_len}"
        ));
    }
    Ok(AllocWalk {
        inventory: ClusterInventory {
            num_base_objects,
            num_objects,
            num_clusters,
            instructions_table_len,
            clusters_walked: num_clusters,
            total_walked,
            by_cid,
        },
        order,
        fill_start: st.pos,
        code_regular,
        instruction_table_data_offset,
        mints,
        blob_end,
    })
}

/// Walk the allocation section of the isolate snapshot blob (second header
/// when present) and inventory objects per class id.
pub fn probe_cluster_inventory(bytes: &[u8]) -> Result<ClusterInventory, String> {
    Ok(walk_alloc(bytes, 1)?.inventory)
}

/// Fill-section inventory (v6 M3 step): decode the String cluster fill
/// (exact pool strings) and the Function cluster fill (name ref +
/// code_index + kind_tag per function), skipping intervening fills using
/// their Dart 3.11 `ReadFill` layouts. Stops after the Function cluster.
/// Function names are resolved through the decoded string table
/// (ref indices: base objects first, then allocation order).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FillInventory {
    pub strings_decoded: usize,
    /// Function objects total (Function cluster count).
    pub functions_total: u64,
    /// Functions whose code_index != 0 (has an instructions-table entry).
    pub functions_with_code: u64,
    /// Distinct code_index values > 0 referenced by functions.
    pub distinct_code_indices: usize,
    /// Distinct instructions-table pc_offsets among referenced codes
    /// (entry-point inventory; table index = code_index - 1 in the
    /// precompiled root unit, per `GetCodeAndEntryPointByIndex`).
    pub distinct_entry_offsets: usize,
    /// First resolved (name, code_index) pairs with code, for parity checks.
    pub sample_names: Vec<(String, u64)>,
}

/// One ObjectPool entry decoded from the fill section (Dart 3.11
/// `ObjectPoolDeserializationCluster`): entry_bits byte layout is
/// TypeBits[0..4] | PatchableBit[4] | SnapshotBehaviorBits[5..8].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoolSlot {
    /// kTaggedObject: snapshot ref id.
    Ref(u64),
    /// kImmediate: raw int64 value (marker-192 varint64).
    Immediate(i64),
    /// kNativeFunction: nothing serialized.
    Native,
    /// SnapshotBehavior 2/3/4: reset-to-* / set-to-zero, nothing serialized.
    Reset(u8),
}

/// A decoded Function object (fill capture; refs are snapshot ref ids).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawFunction {
    pub ref_id: u64,
    pub name_ref: u64,
    pub owner_ref: u64,
    pub signature_ref: u64,
    pub data_ref: u64,
    pub code_index: u64,
    pub kind_tag: u32,
}

/// A decoded Class/PatchClass-adjacent object (Class cluster only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawClass {
    pub ref_id: u64,
    pub name_ref: u64,
    /// VM class id from the fill tail (predefined: < 175 by construction of
    /// the alloc section is not guaranteed; allocated: >= 175 or
    /// >= 2^20 for top-level classes).
    pub cid: u64,
    pub script_ref: u64,
    pub library_ref: u64,
    pub super_ref: u64,
    pub functions_ref: u64,
    pub instance_size_words: Option<i64>,
    pub next_field_offset_words: Option<i64>,
    pub predefined: bool,
}

/// A decoded FunctionType object (cid 50 fill capture, Phase P): 6 refs
/// (type_test_stub, hash, type_parameters, result_type, parameter_types,
/// named_parameter_names), flags byte, packed parameter counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawFunctionType {
    pub refs: [u64; 6],
    pub flags: u8,
    pub packed_parameter_counts: u32,
    pub packed_type_parameter_counts: u32,
}

/// One ExceptionHandlers entry (cid 28 fill capture, Phase P).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawExceptionHandler {
    pub handler_pc_offset: u32,
    pub outer_try_index: i32,
    pub needs_stacktrace: bool,
    pub has_catch_all: bool,
    pub is_generated: bool,
}

/// Result of decoding every cluster fill in the isolate snapshot blob.
/// `bad_refs` counts ref ids outside `[0, num_objects]`; a healthy decode
/// has exactly 0 (the VM's `Deserializer::Ref` asserts the same bound).
#[derive(Debug, Clone)]
pub struct DecodedSnapshot {
    pub strings: std::collections::BTreeMap<u64, String>,
    pub functions: Vec<RawFunction>,
    pub classes: Vec<RawClass>,
    /// Library ref -> (name_ref, url_ref).
    pub libraries: std::collections::BTreeMap<u64, (u64, u64)>,
    /// Script ref -> url_ref.
    pub scripts: std::collections::BTreeMap<u64, u64>,
    /// (ref, name_ref, owner_ref, host_offset_ref, kind_bits) per Field.
    pub fields: Vec<(u64, u64, u64, u64, u32)>,
    /// FunctionType ref -> decoded signature parts (Phase P, cid 50).
    pub function_types: std::collections::BTreeMap<u64, RawFunctionType>,
    /// ClosureData ref -> (parent_function_ref, closure_ref) (Phase P, cid 9).
    pub closure_data: std::collections::BTreeMap<u64, (u64, u64)>,
    /// Closure ref -> 6 fill refs (Phase P, cid 57; refs[3] = function).
    pub closures: std::collections::BTreeMap<u64, Vec<u64>>,
    /// ExceptionHandlers ref -> entries (Phase P, cid 28).
    pub exception_handlers: std::collections::BTreeMap<u64, Vec<RawExceptionHandler>>,
    /// Code ref -> ExceptionHandlers ref (Phase P, cid 18 refs[1]).
    pub code_exception_handlers: std::collections::BTreeMap<u64, u64>,
    /// Code ref -> PcDescriptors ref (cid 18 refs[2]).
    pub code_pc_descriptors: std::collections::BTreeMap<u64, u64>,
    /// PcDescriptors ref -> raw descriptor bytes (cid 24 fill capture).
    pub pc_descriptors: std::collections::BTreeMap<u64, Vec<u8>>,
    /// Array ref -> element refs (Phase P, cid 17; parameter type/name
    /// arrays of FunctionType point here).
    pub arrays: std::collections::BTreeMap<u64, Vec<u64>>,
    /// Type ref -> flags word (Phase P, cid 49; class id in bits 3..23).
    pub types: std::collections::BTreeMap<u64, u64>,
    /// Global Dispatch Table entries (Phase P): instructions-table code
    /// index per entry, `u64::MAX` for null-error-stub entries. Empty when
    /// the table could not be decoded (see `dispatch_error`).
    pub dispatch_table: Vec<u64>,
    pub dispatch_first_code_id: u64,
    pub dispatch_error: Option<String>,
    /// UnlinkedCall/ICData/MegamorphicCache ref -> target_name ref
    /// (selector recovery for Phase M; resolved to strings in assemble).
    pub call_site_name_refs: std::collections::BTreeMap<u64, u64>,
    pub pool: Vec<PoolSlot>,
    /// Double object ref -> IEEE-754 bits (captured in fill, cid 62).
    pub doubles: std::collections::BTreeMap<u64, u64>,
    pub mints: std::collections::BTreeMap<u64, i64>,
    pub fill_end: usize,
    pub blob_end: usize,
    pub bad_refs: usize,
    pub clusters_consumed: usize,
}

const TYPED_DATA_ELEM_SIZES: [usize; 14] = [1, 1, 1, 2, 2, 4, 4, 8, 8, 4, 8, 16, 16, 16];
/// `(1 << 20)`: `ClassTable::kTopLevelCidOffset = kClassIdTagMax + 1`.
const TOP_LEVEL_CID_OFFSET: u64 = 1 << 20;
/// Instance first-field word index (`Instance::NextFieldOffset() /
/// kCompressedWordSize`): 2 on Dart 3.11 arm64-compressed fixtures
/// (8-byte object header), validated by ref-range checks on both fixtures.
const INSTANCE_FIRST_FIELD_WORD: i64 = 2;

/// Full fill-section decode (v6 M3): port of every Dart 3.11
/// `ReadFill` body for the cluster kinds present in AOT snapshots.
/// Stream primitives follow `Deserializer::Local`: `Read<T>` for
/// T in {i8,u8,bool} is one raw byte; wider ints are marker-192 LEB128;
/// `ReadUnsigned64` is marker-128 LEB128. Unsupported cluster kinds fail
/// loud with cluster index and stream offset instead of guessing.
pub fn decode_snapshot(bytes: &[u8]) -> Result<DecodedSnapshot, String> {
    decode_snapshot_blob(bytes, 1)
}

/// Decode one snapshot blob (0 = VM snapshot, 1 = isolate snapshot).
/// The VM blob's ref numbering is the isolate blob's base-object range,
/// which is how base refs in the isolate model get resolved.
pub fn decode_snapshot_blob(bytes: &[u8], blob_index: usize) -> Result<DecodedSnapshot, String> {
    let walk = walk_alloc(bytes, blob_index)?;
    let inv = &walk.inventory;
    let headers = probe_snapshot_headers(bytes)?;
    let header = headers.get(blob_index).unwrap_or(&headers[0]);
    let is_product = header.features.contains("product");
    let blob_start = header.offset as usize;

    let mut st = Stream {
        bytes,
        pos: walk.fill_start,
    };
    let mut bad_refs: usize = 0;
    // Helper values are threaded through a small struct-like closure set.
    macro_rules! read_refid {
        () => {{
            // ReadRefId: big-endian 7-bit signed groups terminated by a byte
            // with the sign bit set, +128 correction (datastream.h).
            let mut r: i64 = 0;
            loop {
                let b = st.byte()? as i8;
                r = (b as i64).wrapping_add(r.wrapping_shl(7));
                if b < 0 {
                    break;
                }
            }
            let v = r.wrapping_add(128) as u64;
            if v > inv.num_objects {
                bad_refs += 1;
            }
            v
        }};
    }
    macro_rules! read_refs {
        ($n:expr) => {{
            let mut out = Vec::with_capacity($n as usize);
            for _ in 0..$n {
                out.push(read_refid!());
            }
            out
        }};
    }

    let mut strings: std::collections::BTreeMap<u64, String> = std::collections::BTreeMap::new();
    let mut functions: Vec<RawFunction> = Vec::new();
    let mut classes: Vec<RawClass> = Vec::new();
    let mut libraries: std::collections::BTreeMap<u64, (u64, u64)> =
        std::collections::BTreeMap::new();
    let mut scripts: std::collections::BTreeMap<u64, u64> = std::collections::BTreeMap::new();
    let mut fields: Vec<(u64, u64, u64, u64, u32)> = Vec::new();
    let mut function_types: std::collections::BTreeMap<u64, RawFunctionType> =
        std::collections::BTreeMap::new();
    let mut closure_data: std::collections::BTreeMap<u64, (u64, u64)> =
        std::collections::BTreeMap::new();
    let mut closures: std::collections::BTreeMap<u64, Vec<u64>> = std::collections::BTreeMap::new();
    let mut exception_handlers: std::collections::BTreeMap<u64, Vec<RawExceptionHandler>> =
        std::collections::BTreeMap::new();
    let mut code_exception_handlers: std::collections::BTreeMap<u64, u64> =
        std::collections::BTreeMap::new();
    let mut code_pc_descriptors: std::collections::BTreeMap<u64, u64> =
        std::collections::BTreeMap::new();
    let mut pc_descriptors: std::collections::BTreeMap<u64, Vec<u8>> =
        std::collections::BTreeMap::new();
    let mut arrays: std::collections::BTreeMap<u64, Vec<u64>> = std::collections::BTreeMap::new();
    let mut types: std::collections::BTreeMap<u64, u64> = std::collections::BTreeMap::new();
    let mut call_site_name_refs: std::collections::BTreeMap<u64, u64> =
        std::collections::BTreeMap::new();
    let mut pool: Vec<PoolSlot> = Vec::new();
    let mut doubles: std::collections::BTreeMap<u64, u64> = std::collections::BTreeMap::new();

    for (ci, cl) in walk.order.iter().enumerate() {
        let cid = cl.cid;
        let count = cl.count;
        let start = cl.start_ref;
        match cid {
            93 => {
                for k in 0..count {
                    let encoded = st.unsigned()?;
                    let length = (encoded >> 1) as usize;
                    let s = if encoded & 1 == 1 {
                        let mut units = Vec::with_capacity(length);
                        for _ in 0..length {
                            let lo = st.byte()? as u16;
                            let hi = st.byte()? as u16;
                            units.push(lo | (hi << 8));
                        }
                        String::from_utf16_lossy(&units)
                    } else {
                        let at = st.pos;
                        let raw = bytes
                            .get(at..at + length)
                            .ok_or_else(|| "string fill truncated".to_owned())?;
                        let s = String::from_utf8_lossy(raw).into_owned();
                        st.pos += length;
                        s
                    };
                    strings.insert(start + k, s);
                }
            }
            61 => {} // Mint fill: no-op (values captured in alloc section).
            62 => {
                // Double: one u64 of IEEE-754 bits per object; captured
                // by ref so pool slots pointing at a Double resolve to
                // PoolEntry::Double (ConstDouble PP-load statements).
                for k in 0..count {
                    let bits = st.marked64()?;
                    doubles.insert(start + k, bits);
                }
            }
            52 => {
                for _ in 0..count {
                    read_refs!(3);
                    st.marked32()?;
                    st.marked32()?;
                    st.byte()?;
                }
            }
            49 => {
                for k in 0..count {
                    read_refs!(3);
                    let flags = st.unsigned()?;
                    types.insert(start + k, flags);
                }
            }
            50 => {
                for k in 0..count {
                    let refs = read_refs!(6);
                    let flags = st.byte()?;
                    let packed_parameter_counts = st.marked32()?;
                    let packed_type_parameter_counts = st.marked32()?;
                    function_types.insert(
                        start + k,
                        RawFunctionType {
                            refs: [refs[0], refs[1], refs[2], refs[3], refs[4], refs[5]],
                            flags,
                            packed_parameter_counts,
                            packed_type_parameter_counts,
                        },
                    );
                }
            }
            51 => {
                for _ in 0..count {
                    read_refs!(4);
                    st.byte()?;
                }
            }
            47 => {
                for _ in 0..count {
                    let length = st.unsigned()?;
                    st.marked32()?;
                    st.unsigned()?;
                    read_refs!(1 + length);
                }
            }
            18 => {
                let regular = cl.aux;
                let deferred = count - regular;
                for k in 0..regular {
                    st.unsigned()?;
                    let refs = read_refs!(6);
                    // refs: owner, exception_handlers, pc_descriptors,
                    // catch_entry, inlined_id_to_function, code_source_map.
                    code_exception_handlers.insert(start + k, refs[1]);
                    code_pc_descriptors.insert(start + k, refs[2]);
                }
                for k in 0..deferred {
                    let refs = read_refs!(6);
                    code_exception_handlers.insert(start + regular + k, refs[1]);
                    code_pc_descriptors.insert(start + regular + k, refs[2]);
                }
            }
            7 => {
                for k in 0..count {
                    let refs = read_refs!(4);
                    let code_index = st.unsigned()?;
                    let kind_tag = st.marked32()?;
                    functions.push(RawFunction {
                        ref_id: start + k,
                        name_ref: refs[0],
                        owner_ref: refs[1],
                        signature_ref: refs[2],
                        data_ref: refs[3],
                        code_index,
                        kind_tag,
                    });
                }
            }
            57 => {
                // Closure: ReadFromTo = 6 refs (to_snapshot == to()).
                for k in 0..count {
                    let refs = read_refs!(6);
                    closures.insert(start + k, refs);
                }
            }
            _ if is_instance_cid(cid) => {
                // Instance fill: one ReadUnsigned64 unboxed-field bitmap for
                // the whole cluster, then per instance one slot per word
                // from NextFieldOffset to next_field_offset: unboxed slots
                // read two marker-192 u32 varints (ReadWordWith32BitReads),
                // boxed slots read a ref.
                let bitmap = st.unsigned()?;
                let nfo_words = cl.aux as i32 as i64;
                let nslots = nfo_words - INSTANCE_FIRST_FIELD_WORD;
                if nslots < 0 {
                    return Err(format!(
                        "instance cluster {ci} cid {cid}: next_field_offset_words \
                         {nfo_words} smaller than first-field word \
                         {INSTANCE_FIRST_FIELD_WORD}"
                    ));
                }
                for _ in 0..count {
                    for slot in 0..nslots {
                        // Bitmap is a u64; slots at word index >= 64 have
                        // no bitmap bit (boxed). Guard the shift: Rust
                        // would wrap shift amounts >= 64 (the VM's
                        // big-int semantics read them as 0).
                        let bit_idx = INSTANCE_FIRST_FIELD_WORD + slot;
                        let bit = if bit_idx < 64 {
                            (bitmap >> bit_idx) & 1
                        } else {
                            0
                        };
                        if bit == 1 {
                            st.marked32()?;
                            st.marked32()?;
                        } else {
                            read_refid!();
                        }
                    }
                }
            }
            87 | 89 => {
                // ConstMap/ConstSet: LinkedHashBase to_snapshot stops at
                // deleted_keys => 5 refs.
                for _ in 0..count {
                    read_refs!(5);
                }
            }
            90 | 91 => {
                for k in 0..count {
                    let length = st.unsigned()?;
                    read_refid!();
                    let refs = read_refs!(length);
                    // Array clusters (Phase P): element refs for
                    // FunctionType parameter_types / named_parameter_names.
                    arrays.insert(start + k, refs);
                }
            }
            5 => {
                // Class fill (PRODUCT+AOT: 13 refs; to_snapshot ends at
                // invocation_dispatcher_cache). Tail: cid, size pair, type-
                // args offset, i16, u16, state_bits, bitmap (allocated
                // classes only when not top-level, i.e. cid < 2^20).
                let pre = cl.aux;
                let alloc = cl.aux2;
                for k in 0..pre {
                    let refs = read_refs!(13);
                    let class_id = st.marked32()? as u64;
                    st.marked32()?;
                    st.marked32()?;
                    st.marked32()?;
                    st.marked32()?;
                    st.marked32()?;
                    st.marked32()?;
                    st.unsigned()?;
                    classes.push(RawClass {
                        ref_id: start + k,
                        name_ref: refs[0],
                        cid: class_id,
                        script_ref: refs[6],
                        library_ref: refs[7],
                        super_ref: refs[9],
                        functions_ref: refs[1],
                        instance_size_words: None,
                        next_field_offset_words: None,
                        predefined: true,
                    });
                }
                for k in 0..alloc {
                    let refs = read_refs!(13);
                    let class_id = st.marked32()? as u64;
                    let isz = st.marked32()? as i32 as i64;
                    let nfo = st.marked32()? as i32 as i64;
                    st.marked32()?;
                    st.marked32()?;
                    st.marked32()?;
                    st.marked32()?;
                    if class_id < TOP_LEVEL_CID_OFFSET {
                        st.unsigned()?;
                    }
                    classes.push(RawClass {
                        ref_id: start + pre + k,
                        name_ref: refs[0],
                        cid: class_id,
                        script_ref: refs[6],
                        library_ref: refs[7],
                        super_ref: refs[9],
                        functions_ref: refs[1],
                        instance_size_words: Some(isz),
                        next_field_offset_words: Some(nfo),
                        predefined: false,
                    });
                }
            }
            6 => {
                // PatchClass AOT: to_snapshot == &script => 2 refs.
                for _ in 0..count {
                    read_refs!(2);
                }
            }
            8 => {
                for _ in 0..count {
                    read_refs!(4);
                }
            }
            9 => {
                // ClosureData AOT: context_scope is null without a stream
                // read; parent_function + closure refs + packed unsigned.
                for k in 0..count {
                    let refs = read_refs!(2);
                    st.unsigned()?;
                    closure_data.insert(start + k, (refs[0], refs[1]));
                }
            }
            11 => {
                // Field AOT: 4 refs + kind_bits u32 + host_offset ref.
                for k in 0..count {
                    let refs = read_refs!(4);
                    let kind_bits = st.marked32()?;
                    let off_ref = read_refid!();
                    fields.push((start + k, refs[0], refs[1], off_ref, kind_bits));
                }
            }
            12 => {
                // Script AOT: PRODUCT to_snapshot == &url (1 ref), else
                // &resolved_url (2 refs); then kernel_script_index i32.
                let nrefs: u64 = if is_product { 1 } else { 2 };
                for k in 0..count {
                    let refs = read_refs!(nrefs);
                    st.marked32()?;
                    scripts.insert(start + k, refs[0]);
                }
            }
            13 => {
                // Library AOT: to_snapshot == &exports => 10 refs, then
                // index i32, num_imports u16, load_state i8, flags u8.
                for k in 0..count {
                    let refs = read_refs!(10);
                    st.marked32()?;
                    st.marked32()?;
                    st.byte()?;
                    st.byte()?;
                    libraries.insert(start + k, (refs[0], refs[1]));
                }
            }
            17 => {
                for k in 0..count {
                    let length = st.unsigned()?;
                    let refs = read_refs!(length);
                    arrays.insert(start + k, refs);
                }
            }
            23 => {
                for _ in 0..count {
                    let length = st.unsigned()?;
                    for _ in 0..length {
                        let bits = st.byte()?;
                        let behavior = (bits >> 5) & 7;
                        let etype = bits & 15;
                        if behavior == 0 {
                            match etype {
                                1 => pool.push(PoolSlot::Ref(read_refid!())),
                                0 => pool.push(PoolSlot::Immediate(st.marked64()? as i64)),
                                2 => pool.push(PoolSlot::Native),
                                other => {
                                    return Err(format!(
                                        "object pool entry type {other} at cluster {ci} \
                                         (offset {:#x}) is not present in Dart 3.11 \
                                         snapshotable pools",
                                        st.pos
                                    ));
                                }
                            }
                        } else if (2..=4).contains(&behavior) {
                            pool.push(PoolSlot::Reset(behavior));
                        } else {
                            return Err(format!(
                                "object pool snapshot behavior {behavior} at cluster \
                                 {ci} (offset {:#x})",
                                st.pos
                            ));
                        }
                    }
                }
            }
            24 | 25 => {
                for k in 0..count {
                    let length = st.unsigned()? as usize;
                    let end = st
                        .pos
                        .checked_add(length)
                        .filter(|p| *p <= bytes.len())
                        .ok_or_else(|| {
                            "fill overruns file (PcDescriptors/CodeSourceMap)".to_owned()
                        })?;
                    if cid == 24 {
                        // Capture PcDescriptors bytes for try-range decode.
                        pc_descriptors.insert(start + k, bytes[st.pos..end].to_vec());
                    }
                    st.pos = end;
                }
            }
            28 => {
                // ExceptionHandlers: packed_fields unsigned (bit0 async,
                // NumEntriesBits above it), handled_types ref, then per
                // entry u32 + i16 + i8 + i8 + i8.
                for k in 0..count {
                    let packed = st.unsigned()?;
                    let n = (packed >> 1) & 0x7FFF_FFFF;
                    read_refid!();
                    let mut entries = Vec::new();
                    for _ in 0..n {
                        let handler_pc_offset = st.marked32()?;
                        let outer_try_index = st.marked32()? as i32;
                        let needs_stacktrace = st.byte()? != 0;
                        let has_catch_all = st.byte()? != 0;
                        let is_generated = st.byte()? != 0;
                        entries.push(RawExceptionHandler {
                            handler_pc_offset,
                            outer_try_index,
                            needs_stacktrace,
                            has_catch_all,
                            is_generated,
                        });
                    }
                    exception_handlers.insert(start + k, entries);
                }
            }
            35 => {
                // UnlinkedCall: 2 refs (target_name, args_descriptor) + bool.
                for k in 0..count {
                    let refs = read_refs!(2);
                    call_site_name_refs.insert(start + k, refs[0]);
                    st.byte()?;
                }
            }
            38 => {
                for _ in 0..count {
                    read_refid!();
                    st.marked32()?;
                    st.marked32()?;
                }
            }
            39 => {
                for _ in 0..count {
                    read_refid!();
                    st.marked64()?;
                }
            }
            10 => {
                // FfiTrampolineData: 4 refs + callback_id i32 + kind u8.
                for _ in 0..count {
                    read_refs!(4);
                    st.marked32()?;
                    st.byte()?;
                }
            }
            14 => {
                // Namespace AOT: to_snapshot == &target => 1 ref.
                for _ in 0..count {
                    read_refs!(1);
                }
            }
            26 => {
                // CompressedStackMaps: flags_and_size unsigned; length is
                // SizeField (bits above the low 2 flag bits); raw bytes.
                for _ in 0..count {
                    let flags_and_size = st.unsigned()?;
                    let length = (flags_and_size >> 2) as usize;
                    st.pos = st
                        .pos
                        .checked_add(length)
                        .filter(|p| *p <= bytes.len())
                        .ok_or_else(|| "compressed stack maps overrun file".to_owned())?;
                }
            }
            29 => {
                // Context: length + parent ref + length refs.
                for _ in 0..count {
                    let length = st.unsigned()?;
                    read_refid!();
                    read_refs!(length);
                }
            }
            30 => {
                // ContextScope: length + is_implicit bool + length refs.
                for _ in 0..count {
                    let length = st.unsigned()?;
                    st.byte()?;
                    read_refs!(length);
                }
            }
            36 => {
                // ICData AOT: target_name, args_descriptor, entries refs
                // (to_snapshot == &entries) + state_bits i32.
                for k in 0..count {
                    let refs = read_refs!(3);
                    call_site_name_refs.insert(start + k, refs[0]);
                    st.marked32()?;
                }
            }
            37 => {
                // MegamorphicCache: target_name, args_descriptor, buckets,
                // mask refs + filled_entry_count i32.
                for k in 0..count {
                    let refs = read_refs!(4);
                    call_site_name_refs.insert(start + k, refs[0]);
                    st.marked32()?;
                }
            }
            42 => {
                // LanguageError: 4 refs + token_pos i32 + report bool + kind i8.
                for _ in 0..count {
                    read_refs!(4);
                    st.marked32()?;
                    st.byte()?;
                    st.byte()?;
                }
            }
            43 => {
                // UnhandledException: exception + stacktrace refs.
                for _ in 0..count {
                    read_refs!(2);
                }
            }
            46 => {
                // LibraryPrefix AOT: name + imports refs (to_snapshot ==
                // &imports) + num_imports u16 + is_deferred_load bool.
                for _ in 0..count {
                    read_refs!(2);
                    st.marked32()?;
                    st.byte()?;
                }
            }
            64..=66 => {
                // Simd128 (Int32x4/Float32x4/Float64x2): raw 16-byte value.
                for _ in 0..count {
                    st.pos = st
                        .pos
                        .checked_add(16)
                        .filter(|p| *p <= bytes.len())
                        .ok_or_else(|| "simd128 fill overruns file".to_owned())?;
                }
            }
            67 => {
                // Record: shape unsigned (num_fields = low 16 bits), then
                // num_fields refs. Alloc already consumed per-object
                // num_fields varints (same consumption).
                for _ in 0..count {
                    let shape = st.unsigned()?;
                    let num_fields = shape & 0xFFFF;
                    read_refs!(num_fields);
                }
            }
            77 => {
                // StackTrace: 3 refs.
                for _ in 0..count {
                    read_refs!(3);
                }
            }
            79 => {
                // RegExp: 6 refs + num_one_byte i32 + num_two_byte i32 + flags i8.
                for _ in 0..count {
                    read_refs!(6);
                    st.marked32()?;
                    st.marked32()?;
                    st.byte()?;
                }
            }
            80 => {
                // WeakProperty: key + value refs.
                for _ in 0..count {
                    read_refs!(2);
                }
            }
            92 => {
                for _ in 0..count {
                    read_refs!(3);
                }
            }
            112..=169 => {
                if cid >= 168 {
                    // ByteDataView / UnmodifiableByteDataView share the
                    // TypedDataView layout (length, typed_data, offset).
                    for _ in 0..count {
                        read_refs!(3);
                    }
                    continue;
                }
                let tindex = ((cid - 112) / 4) as usize;
                let esize = TYPED_DATA_ELEM_SIZES[tindex] as u64;
                match (cid - 112) % 4 {
                    0 => {
                        for _ in 0..count {
                            let length = st.unsigned()?;
                            let nbytes = (length * esize) as usize;
                            st.pos = st
                                .pos
                                .checked_add(nbytes)
                                .filter(|p| *p <= bytes.len())
                                .ok_or_else(|| "typed data fill overruns file".to_owned())?;
                        }
                    }
                    1 => {
                        // TypedDataView: ReadFromTo = 3 refs.
                        for _ in 0..count {
                            read_refs!(3);
                        }
                    }
                    2 => {
                        // ExternalTypedData: length, Align(8) relative to
                        // the snapshot buffer start, then raw bytes.
                        for _ in 0..count {
                            let length = st.unsigned()?;
                            let rel = st.pos - blob_start;
                            let pad = (8 - (rel % 8)) % 8;
                            st.pos += pad;
                            let nbytes = (length * esize) as usize;
                            st.pos = st
                                .pos
                                .checked_add(nbytes)
                                .filter(|p| *p <= bytes.len())
                                .ok_or_else(|| "external typed data overruns file".to_owned())?;
                        }
                    }
                    _ => {
                        // UnmodifiableTypedDataView (% 4 == 3): Dart 3.11's
                        // `ReadCluster` never dispatches these CIDs (no
                        // cluster class exists; the VM FATALs), so a valid
                        // 3.11 AOT snapshot cannot contain one. Ported
                        // defensively with the TypedDataView layout
                        // (ReadFromTo = 3 refs, same instance fields) so a
                        // snapshot from a dialect that does emit them
                        // decodes instead of failing loud spuriously.
                        for _ in 0..count {
                            read_refs!(3);
                        }
                    }
                }
            }
            1 => {
                // DeltaEncodedTypedData: per-object length-in-bytes + bytes.
                for _ in 0..count {
                    let length = st.unsigned()? as usize;
                    st.pos = st
                        .pos
                        .checked_add(length)
                        .filter(|p| *p <= bytes.len())
                        .ok_or_else(|| "delta typed data overruns file".to_owned())?;
                }
            }
            _ => {
                return Err(format!(
                    "fill decode reached unsupported cluster cid {cid} at cluster \
                     {ci} (offset {:#x}); its Dart 3.11 ReadFill body is not ported",
                    st.pos
                ));
            }
        }
        if st.pos > walk.blob_end {
            return Err(format!(
                "fill decode overran snapshot blob after cluster {ci} cid {cid} \
                 (pos {:#x} > blob_end {:#x})",
                st.pos, walk.blob_end
            ));
        }
    }
    if bad_refs > 0 {
        return Err(format!(
            "fill decode produced {bad_refs} out-of-range ref ids \
             (num_objects={}); stream alignment is wrong",
            inv.num_objects
        ));
    }
    // Phase P: Global Dispatch Table after fill + roots
    // (ProgramDeserializationRoots::ReadRoots -> ReadDispatchTable).
    // Roots for kFullAOT Dart 3.11 = ObjectStore fields list_class_..
    // slow_tts_stub_ inclusive (242 refs in shipped 3.11.0 snapshots),
    // then the initial/shared field tables. Failures are recorded, not
    // fatal: older dialects have different root counts.
    let (mut dispatch_table, mut dispatch_first_code_id, mut dispatch_error): (
        Vec<u64>,
        u64,
        Option<String>,
    ) = (Vec::new(), 0, None);
    let blob_end_expected = walk.blob_end;
    if blob_index == 1 {
        let mut decode_dispatch = || -> Result<(Vec<u64>, u64), String> {
            // Phase S: root count comes from the version dialect
            // (242 for Dart 3.11.0 kFullAOT, ObjectStore
            // list_class_..slow_tts_stub_; validated by the exact
            // blob_end stream-end check below).
            let roots = crate::dialect::dialect_for_version(&header.dart_version)
                .map_or(0, |d| d.root_ref_count());
            if roots == 0 {
                return Err(format!(
                    "no validated ObjectStore root count for Dart {}",
                    header.dart_version
                ));
            }
            for _ in 0..roots {
                read_refid!();
            }
            let n_initial = st.unsigned()?;
            for _ in 0..n_initial {
                read_refid!();
            }
            let n_shared = st.unsigned()?;
            for _ in 0..n_shared {
                read_refid!();
            }
            let start_pos = st.pos;
            let length = st.unsigned()?;
            if length > 64_000_000 {
                return Err(format!("implausible dispatch table length {length}"));
            }
            if length == 0 {
                return Ok((Vec::new(), 0));
            }
            let first_code_id = st.unsigned()?;
            let mut entries: Vec<u64> = Vec::with_capacity(length as usize);
            let mut recent: [u64; 64] = [u64::MAX; 64];
            let mut recent_index: usize = 0;
            let mut repeat_count: i64 = 0;
            let mut value: u64 = u64::MAX;
            for _ in 0..length {
                if repeat_count > 0 {
                    entries.push(value);
                    repeat_count -= 1;
                    continue;
                }
                let encoded = st.marked64()? as i64;
                if encoded == 0 {
                    value = u64::MAX;
                } else if encoded < 0 {
                    let r = (!encoded) as usize;
                    if r >= 64 {
                        return Err(format!("dispatch recent index {r} out of range"));
                    }
                    value = recent[r];
                } else if encoded <= 63 {
                    repeat_count = encoded - 1;
                } else {
                    let code_index = (encoded - 64) as u64;
                    value = code_index;
                    recent[recent_index] = value;
                    recent_index = (recent_index + 1) & 63;
                }
                entries.push(value);
                if st.pos > bytes.len() {
                    return Err("dispatch table overruns snapshot bytes".to_owned());
                }
            }
            if repeat_count != 0 {
                return Err("dispatch repeat_count != 0 at end".to_owned());
            }
            let _ = start_pos;
            if st.pos != blob_end_expected {
                return Err(format!(
                    "dispatch stream ended at {:#x}, blob_end is {:#x} (root count mismatch for this dialect)",
                    st.pos, blob_end_expected
                ));
            }
            Ok((entries, first_code_id))
        };
        match decode_dispatch() {
            Ok((entries, first)) => {
                dispatch_table = entries;
                dispatch_first_code_id = first;
            }
            Err(e) => {
                dispatch_error = Some(format!(
                    "dispatch table decode failed at {:#x}: {e}",
                    st.pos
                ));
            }
        }
    }

    Ok(DecodedSnapshot {
        strings,
        functions,
        classes,
        libraries,
        scripts,
        fields,
        function_types,
        closure_data,
        closures,
        exception_handlers,
        code_exception_handlers,
        code_pc_descriptors,
        pc_descriptors,
        arrays,
        types,
        dispatch_table,
        dispatch_first_code_id,
        dispatch_error,
        call_site_name_refs,
        pool,
        doubles,
        mints: walk.mints,
        fill_end: st.pos,
        blob_end: walk.blob_end,
        bad_refs,
        clusters_consumed: walk.order.len(),
    })
}

pub fn probe_fill_inventory(bytes: &[u8]) -> Result<FillInventory, String> {
    let walk = walk_alloc(bytes, 1)?;
    let inv = &walk.inventory;
    let decoded = decode_snapshot(bytes)?;
    let mut functions_with_code: u64 = 0;
    let mut distinct_codes = std::collections::BTreeSet::new();
    let mut sample_names: Vec<(String, u64)> = Vec::new();
    for f in &decoded.functions {
        if f.code_index != 0 {
            functions_with_code += 1;
            distinct_codes.insert(f.code_index);
            if sample_names.len() < 8
                && let Some(s) = decoded.strings.get(&f.name_ref)
            {
                sample_names.push((s.clone(), f.code_index));
            }
        }
    }
    // Instructions-table entry resolution for referenced codes.
    let headers = probe_snapshot_headers(bytes)?;
    let table = probe_instructions_table(
        bytes,
        &headers,
        inv.instructions_table_len,
        walk.instruction_table_data_offset,
    )?;
    let mut entry_offsets = std::collections::BTreeSet::new();
    for ci in &distinct_codes {
        let table_index = (*ci - 1) as usize;
        if let Some(pc) = table.pc_offsets.get(table_index) {
            entry_offsets.insert(*pc);
        }
    }
    Ok(FillInventory {
        strings_decoded: decoded.strings.len(),
        functions_total: decoded.functions.len() as u64,
        functions_with_code,
        distinct_code_indices: distinct_codes.len(),
        distinct_entry_offsets: entry_offsets.len(),
        sample_names,
    })
}

/// Extract `String: "..."` entries from a Blutter `pp.txt` dump
/// (deduplicated, sorted). Escape handling covers the common cases
/// (`\"`, `\\`, `\n`, `\r`, `\t`); unknown escapes keep the escaped char.
pub fn extract_pp_strings(pp_text: &str) -> Vec<String> {
    let mut out = std::collections::BTreeSet::new();
    let mut rest = pp_text;
    while let Some(pos) = rest.find("String: \"") {
        let after = &rest[pos + "String: \"".len()..];
        let mut s = String::new();
        let mut chars = after.char_indices();
        let mut end: Option<usize> = None;
        while let Some((i, c)) = chars.next() {
            match c {
                '"' => {
                    end = Some(i);
                    break;
                }
                '\\' => match chars.next() {
                    Some((_, 'n')) => s.push('\n'),
                    Some((_, 'r')) => s.push('\r'),
                    Some((_, 't')) => s.push('\t'),
                    Some((_, other)) => s.push(other),
                    None => break,
                },
                _ => s.push(c),
            }
        }
        let Some(end) = end else { break };
        if !s.is_empty() {
            out.insert(s);
        }
        rest = &after[end + 1..];
    }
    out.into_iter().collect()
}

/// Count how many expected pool strings appear verbatim in raw snapshot
/// bytes. Returns (found, total). This is the M2 inventory-parity metric:
/// Dart one-byte strings are stored verbatim in the snapshot heap, so a
/// healthy native probe recovers ≥95% of Blutter's pool strings.
pub fn pool_string_coverage(bytes: &[u8], expected: &[String]) -> (usize, usize) {
    let found = expected
        .iter()
        .filter(|s| {
            let needle = s.as_bytes();
            !needle.is_empty() && bytes.windows(needle.len()).any(|w| w == needle)
        })
        .count();
    (found, expected.len())
}

/// Extract `Obj!ClassName` class names from a Blutter `objs.txt` dump
/// (deduplicated, sorted). M2 inventory dimension alongside pool strings:
/// class-name strings are stored verbatim in the snapshot heap.
pub fn extract_obj_class_names(objs_text: &str) -> Vec<String> {
    let mut out = std::collections::BTreeSet::new();
    let mut rest = objs_text;
    while let Some(pos) = rest.find("Obj!") {
        let after = &rest[pos + 4..];
        let name: String = after
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if !name.is_empty()
            && name
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        {
            out.insert(name.clone());
        }
        rest = &after[name.len()..];
    }
    out.into_iter().collect()
}

/// Instructions-table inventory (v6 M3 step): the table at
/// `data_image + instruction_table_data_offset` (a OneByteString whose data
/// starts with `InstructionsTable::Data { canonical_stack_map_entries_offset,
/// length, first_entry_with_code, padding }` followed by
/// `{pc_offset, stack_map_offset}` entries — Dart 3.11 `raw_object.h`).
/// `EntryPointAt(i) = instructions_start + entries[i].pc_offset`
/// (`object.cc`), so distinct pc_offsets over referenced codes are the
/// native entry-point inventory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstructionsTableInfo {
    pub length: u32,
    pub first_entry_with_code: u32,
    pub distinct_pc_offsets: usize,
    pub pc_offsets: Vec<u32>,
}

pub fn probe_instructions_table(
    bytes: &[u8],
    headers: &[SnapshotHeaderInfo],
    instructions_table_len: u64,
    instruction_table_data_offset: u64,
) -> Result<InstructionsTableInfo, String> {
    let header = headers.get(1).unwrap_or(&headers[0]);
    let blob_start = header.offset as usize;
    let total_len = (header.size_field as usize) + 4;
    let data_image = blob_start + total_len.div_ceil(16) * 16;
    // Table object sits at data_image + itab_off; its OneByteString data
    // (the raw table) starts a small header later. Scan a bounded window
    // for a Data header whose length matches the preamble exactly.
    let itab_off = instruction_table_data_offset as usize;
    let mut found: Option<(usize, u32, u32)> = None;
    for delta in (0..256usize).step_by(4) {
        let at = data_image + itab_off + delta;
        let Some(h) = bytes.get(at..at + 16) else {
            continue;
        };
        let length = u32::from_le_bytes([h[4], h[5], h[6], h[7]]);
        let first = u32::from_le_bytes([h[8], h[9], h[10], h[11]]);
        // Normal snapshots: length == itab_len, first == 0. DWARF-mode
        // snapshots prepend stub entries: length == first + itab_len
        // with first_entry_with_code > 0 (measured on the Dart 3.11
        // --split-debug-info fixture: length 7956 = 6235 + 1721).
        if length as u64 >= instructions_table_len
            && first as u64 + instructions_table_len == length as u64
        {
            found = Some((at, length, first));
            break;
        }
    }
    let (at, length, first_entry_with_code) =
        found.ok_or_else(|| "instructions table header not found near itab_off".to_owned())?;
    let mut distinct = std::collections::BTreeSet::new();
    let mut pc_offsets: Vec<u32> = Vec::with_capacity(length as usize);
    for i in 0..length as usize {
        let eoff = at + 16 + i * 8;
        let Some(e) = bytes.get(eoff..eoff + 4) else {
            return Err("instructions table truncated".to_owned());
        };
        let pc = u32::from_le_bytes([e[0], e[1], e[2], e[3]]);
        distinct.insert(pc);
        pc_offsets.push(pc);
    }
    Ok(InstructionsTableInfo {
        length,
        first_entry_with_code,
        distinct_pc_offsets: distinct.len(),
        pc_offsets,
    })
}

/// Isolate instructions payload start VA, from the ELF dynamic symbol
/// `_kDartIsolateSnapshotInstructions` (the Dart ELF writer exports the
/// four snapshot symbols; `st_value` is the payload VA and `st_size` its
/// length). Entry-point VAs are `st_value + pc_offset` per
/// `InstructionsTable::EntryPointAt`. Fails loud when the symbol is absent
/// (stripped of dynsym) rather than guessing an offset.
pub fn instructions_start_va(image: &ElfImage) -> Result<(u64, u64), String> {
    for (name, value, size) in &image.dynsyms {
        if name == "_kDartIsolateSnapshotInstructions" {
            return Ok((*value, *size));
        }
    }
    Err(
        "ELF dynsym _kDartIsolateSnapshotInstructions not found; cannot \
         resolve entry-point VAs honestly"
            .to_owned(),
    )
}

fn va_to_fileoff(image: &ElfImage, va: u64) -> Option<usize> {
    image.loads.iter().find_map(|&(vaddr, offset, filesz)| {
        if va >= vaddr && va < vaddr + filesz {
            Some((offset + (va - vaddr)) as usize)
        } else {
            None
        }
    })
}

/// Immediate offset of a `[x27, #imm]` (PP-relative) operand, if present.
fn pp_imm(op_str: &str) -> Option<u64> {
    let at = op_str.find("[x27")?;
    let after = &op_str[at..];
    let hash = after.find('#')?;
    let tok: String = after[hash + 1..]
        .chars()
        .take_while(|c| c.is_ascii_hexdigit() || *c == 'x' || *c == '-')
        .collect();
    let tok = tok.trim_end_matches('!');
    let v = if let Some(hex) = tok.strip_prefix("-0x") {
        i64::from_str_radix(hex, 16).ok().map(|n| -n)?
    } else if let Some(hex) = tok.strip_prefix("0x") {
        i64::from_str_radix(hex, 16).ok()?
    } else {
        tok.parse::<i64>().ok()?
    };
    u64::try_from(v).ok()
}

/// Map capstone mnemonics onto the forms `fruitter_core::lir::classify`
/// understands (sized load/store suffixes and mov-wide variants collapse
/// to their base forms, matching how Blutter prints raw ARM64 lines).
fn normalize_mnemonic(m: &str) -> String {
    match m {
        // Phase T (Rule 16): movz/movk/movn keep their identity - collapsing
        // them to `mov` silently destroys 64-bit constant assembly
        // (movz+movk chains) and movn's bitwise negation. Chains are
        // folded to a single ConstInt in decode_function_instructions;
        // lone forms are classified in lir.rs.
        "movz" | "movk" | "movn" => m,
        "ldrb" | "ldrsb" | "ldrh" | "ldrsh" | "ldrsw" => "ldr",
        "strb" | "strh" => "str",
        "ldurb" | "ldurh" | "ldursb" | "ldursh" | "ldursw" => "ldur",
        "sturb" | "sturh" => "stur",
        other => other,
    }
    .to_owned()
}

/// Decode one function body at `va` (ELF virtual address) into LIR
/// instructions via capstone. Decoding resynchronizes at 4-byte word
/// boundaries after undecodable words; the returned flag marks functions
/// where any bytes were skipped.
fn decode_function_instructions(
    cs: &capstone::Capstone,
    bytes: &[u8],
    elf: &ElfImage,
    va: u64,
    size: u64,
) -> (Vec<fruitter_core::lir::LirInstruction>, bool) {
    use fruitter_core::lir::LirInstruction;
    let Some(off) = va_to_fileoff(elf, va) else {
        return (Vec::new(), true);
    };
    let Some(code) = bytes.get(off..off + size as usize) else {
        return (Vec::new(), true);
    };
    // Raw disassembly first (resynchronizing at word boundaries), then a
    // normalization pass annotating ObjectPool-relative accesses.
    let mut raw: Vec<(u64, String, String)> = Vec::new();
    let mut truncated = false;
    let mut pos: u64 = 0;
    while pos < size {
        match cs.disasm_all(&code[pos as usize..], va + pos) {
            Ok(insns) if !insns.is_empty() => {
                let end = insns
                    .iter()
                    .last()
                    .map(|i| i.address() + i.bytes().len() as u64)
                    .unwrap_or(va + pos);
                for insn in insns.iter() {
                    let mnemonic =
                        normalize_mnemonic(&insn.mnemonic().unwrap_or("").to_ascii_lowercase());
                    raw.push((
                        insn.address(),
                        mnemonic,
                        insn.op_str().unwrap_or("").to_owned(),
                    ));
                }
                let consumed = end.saturating_sub(va + pos);
                if consumed == 0 {
                    truncated = true;
                    break;
                }
                pos += consumed;
            }
            _ => {
                truncated = true;
                pos += 4;
            }
        }
    }

    // PP-relative addressing in Dart AOT code is usually two-step:
    // `add xD, x27, #hi, lsl #12` then `ldr xR, [xD, #lo]`. Track such
    // additions (valid for a short window until xD is overwritten) so
    // the load can be annotated with the combined [pp+0x...] offset,
    // which is what pool_refs()/constants extraction consumes.
    fn bracket_base_and_imm(op_str: &str) -> Option<(String, i64)> {
        let open = op_str.find('[')?;
        let inner = &op_str[open + 1..];
        let base = inner.split(',').next()?.trim().trim_end_matches(']');
        let imm = match inner.find('#') {
            Some(h) => {
                let tok: String = inner[h + 1..]
                    .chars()
                    .take_while(|c| c.is_ascii_hexdigit() || *c == 'x' || *c == '-')
                    .collect();
                let tok = tok.trim_end_matches(['!', ']']);
                if let Some(hex) = tok.strip_prefix("-0x") {
                    i64::from_str_radix(hex, 16).ok().map(|n| -n)?
                } else if let Some(hex) = tok.strip_prefix("0x") {
                    i64::from_str_radix(hex, 16).ok()?
                } else {
                    tok.parse::<i64>().ok()?
                }
            }
            None => 0,
        };
        Some((base.to_owned(), imm))
    }
    fn parse_imm_token(s: &str) -> Option<i64> {
        let s = s.trim().trim_start_matches('#');
        if let Some(hex) = s.strip_prefix("-0x") {
            i64::from_str_radix(hex, 16).ok().map(|n| -n)
        } else if let Some(hex) = s.strip_prefix("0x") {
            i64::from_str_radix(hex, 16).ok()
        } else {
            s.parse::<i64>().ok()
        }
    }

    let mut out = Vec::with_capacity(raw.len());
    let mut pp_adds: std::collections::HashMap<String, (u64, usize)> =
        std::collections::HashMap::new();
    let reg_num = |r: &str| -> Option<u32> {
        let r = r.trim();
        let digits = r.strip_prefix('x').or_else(|| r.strip_prefix('w'))?;
        digits.parse::<u32>().ok()
    };
    let raw_text = |mnemonic: &str, op_str: &str| -> String {
        if op_str.is_empty() {
            mnemonic.to_owned()
        } else {
            format!("{mnemonic} {op_str}")
        }
    };
    let mut idx = 0usize;
    let mut prev_was_enter_frame = false;
    let mut setup_done = false;
    while idx < raw.len() {
        let (addr, mnemonic, op_str) = &raw[idx];
        let addr = *addr;
        let mnemonic = mnemonic.as_str();
        let op_str = op_str.as_str();
        let text = raw_text(mnemonic, op_str);

        // EnterFrame: stp x29, x30, [...]! ; mov x29, x15/sp
        if mnemonic == "stp"
            && op_str.starts_with("x29, x30")
            && idx + 1 < raw.len()
            && raw[idx + 1].1 == "mov"
            && (raw[idx + 1].2.starts_with("x29, x15") || raw[idx + 1].2.starts_with("x29, sp"))
        {
            out.push(LirInstruction::new(
                addr,
                "EnterFrame",
                vec![text, raw_text(&raw[idx + 1].1, &raw[idx + 1].2)],
            ));
            pp_adds.clear();
            prev_was_enter_frame = true;
            idx += 2;
            continue;
        }
        // LeaveFrame: mov x15/sp, x29 ; ldp x29, x30, [...]
        if mnemonic == "mov"
            && (op_str == "x15, x29" || op_str == "sp, x29")
            && idx + 1 < raw.len()
            && raw[idx + 1].1 == "ldp"
            && raw[idx + 1].2.starts_with("x29, x30")
        {
            out.push(LirInstruction::new(
                addr,
                "LeaveFrame",
                vec![text, raw_text(&raw[idx + 1].1, &raw[idx + 1].2)],
            ));
            pp_adds.clear();
            idx += 2;
            continue;
        }
        // Phase T: fold consecutive movz + movk chain (same dst) into one
        // exact 64/32-bit constant. `movz x1, #0xe15c; movk x1, #3, lsl #16`
        // must become 0x3e15c, not 196608.
        if mnemonic == "movz"
            || (mnemonic == "mov"
                && op_str.contains(", #")
                && idx + 1 < raw.len()
                && raw[idx + 1].1 == "movk")
        {
            let parts: Vec<&str> = op_str.split(',').map(|p| p.trim()).collect();
            let parse_wide = |parts: &[&str]| -> Option<(String, u64, u32)> {
                if parts.len() < 2 {
                    return None;
                }
                let imm = parse_imm_token(parts[1])? as u64;
                // Shift token forms: `lsl #16` (one comma-part) or `lsl`, `#16`.
                let shift: u32 = if parts.len() >= 3
                    && let Some(rest) = parts[2].trim().strip_prefix("lsl")
                {
                    if rest.trim().is_empty() && parts.len() >= 4 {
                        parse_imm_token(parts[3])? as u32
                    } else {
                        parse_imm_token(rest.trim())? as u32
                    }
                } else {
                    0
                };
                Some((parts[0].to_owned(), imm, shift))
            };
            if let Some((dst, imm0, s0)) = parse_wide(&parts) {
                let width32 = dst.starts_with('w');
                let mut value: u64 = imm0.wrapping_shl(s0);
                let mut j = idx + 1;
                while j < raw.len() && raw[j].1 == "movk" {
                    let kp: Vec<&str> = raw[j].2.split(',').map(|p| p.trim()).collect();
                    let Some((kdst, kimm, ks)) = parse_wide(&kp) else {
                        break;
                    };
                    if kdst != dst {
                        break;
                    }
                    value = (value & !(0xFFFFu64 << ks)) | kimm.wrapping_shl(ks);
                    j += 1;
                }
                if j > idx + 1 {
                    let val_i64 = if width32 {
                        (value & 0xFFFF_FFFF) as i64
                    } else {
                        value as i64
                    };
                    let asm: Vec<String> =
                        raw[idx..j].iter().map(|r| raw_text(&r.1, &r.2)).collect();
                    out.push(LirInstruction::new(
                        addr,
                        format!("mov {dst}, #{val_i64}"),
                        asm,
                    ));
                    pp_adds.clear();
                    idx = j;
                    continue;
                }
            }
        }
        // AllocStack: sub x15/sp, x15/sp, #imm right after EnterFrame
        if prev_was_enter_frame && mnemonic == "sub" {
            let parts: Vec<&str> = op_str.split(',').map(|p| p.trim()).collect();
            if parts.len() >= 3
                && (parts[0] == "x15" || parts[0] == "sp")
                && parts[0] == parts[1]
                && let Some(imm) = parse_imm_token(parts[2])
                && imm > 0
            {
                out.push(LirInstruction::new(
                    addr,
                    format!("AllocStack({imm:#x})"),
                    vec![text],
                ));
                prev_was_enter_frame = false;
                idx += 1;
                continue;
            }
        }
        prev_was_enter_frame = false;
        // CheckStackOverflow: ldr xT, [x26, #0x48] ; cmp x15/sp, xT ; b.cond
        if mnemonic == "ldr"
            && op_str.contains("[x26, #0x48]")
            && idx + 2 < raw.len()
            && raw[idx + 1].1 == "cmp"
            && raw[idx + 2].1.starts_with("b.")
        {
            out.push(LirInstruction::new(
                addr,
                "CheckStackOverflow",
                vec![
                    text,
                    raw_text(&raw[idx + 1].1, &raw[idx + 1].2),
                    raw_text(&raw[idx + 2].1, &raw[idx + 2].2),
                ],
            ));
            pp_adds.clear();
            idx += 3;
            continue;
        }
        // SaveReg/RestoreReg synthesis (Blutter-style): pre-indexed
        // pushes of callee-saved pairs and FP regs in prologues, and
        // post-indexed restores in epilogues/interiors.
        {
            let is_callee_saved = |r: &str| -> bool {
                let r = r.trim();
                if let Some(n) = r.strip_prefix('x').and_then(|d| d.parse::<u32>().ok()) {
                    (19..=28).contains(&n)
                } else if let Some(n) = r
                    .strip_prefix(['d', 'q', 'v'])
                    .and_then(|d| d.split('.').next())
                    .and_then(|d| d.parse::<u32>().ok())
                {
                    (8..=31).contains(&n)
                } else {
                    false
                }
            };
            let pair_regs: Vec<&str> = op_str.split(',').map(|p| p.trim()).collect();
            let is_push_pair = (op_str.contains("[x15, #-0x10]!")
                || op_str.contains("[sp, #-0x10]!"))
                && pair_regs.len() >= 2
                && is_callee_saved(pair_regs[0])
                && is_callee_saved(pair_regs[1]);
            let is_pop_pair = (op_str.contains("[x15], #0x10") || op_str.contains("[sp], #0x10"))
                && pair_regs.len() >= 2
                && is_callee_saved(pair_regs[0])
                && is_callee_saved(pair_regs[1]);
            if mnemonic == "stp" && is_push_pair {
                for r in &pair_regs[..2] {
                    out.push(LirInstruction::new(
                        addr,
                        format!("SaveReg {r}"),
                        vec![text.clone()],
                    ));
                }
                prev_was_enter_frame = false;
                idx += 1;
                continue;
            }
            if mnemonic == "ldp" && is_pop_pair {
                for r in &pair_regs[..2] {
                    out.push(LirInstruction::new(
                        addr,
                        format!("RestoreReg {r}"),
                        vec![text.clone()],
                    ));
                }
                prev_was_enter_frame = false;
                idx += 1;
                continue;
            }
            // Single FP reg push/pop: str/ldr qD, [sp, #-0x10]! / [sp], #0x10
            if (mnemonic == "str" || mnemonic == "ldr")
                && (op_str.contains("[x15, #-0x10]!")
                    || op_str.contains("[sp, #-0x10]!")
                    || op_str.contains("[x15], #0x10")
                    || op_str.contains("[sp], #0x10"))
            {
                let first = op_str.split(',').next().unwrap_or("").trim();
                if let Some(rest) = first.strip_prefix('q')
                    && let Ok(n) = rest.parse::<u32>()
                {
                    let verb = if mnemonic == "str" {
                        "SaveReg"
                    } else {
                        "RestoreReg"
                    };
                    out.push(LirInstruction::new(
                        addr,
                        format!("{verb} d{n}"),
                        vec![text.clone()],
                    ));
                    prev_was_enter_frame = false;
                    idx += 1;
                    continue;
                }
            }
        }
        // SetupParameters synthesis: merge the leading argument-shuffle
        // run (movs from x0..x4 and arg stores to fp/sp slots) into one
        // statement, mirroring Blutter's normalization.
        if !setup_done && idx <= 10 {
            let is_arg_reg = |r: &str| matches!(r.trim(), "x0" | "x1" | "x2" | "x3" | "x4");
            let mut run_end = idx;
            while run_end < raw.len() && run_end - idx < 8 {
                let (m2, o2) = (&raw[run_end].1, &raw[run_end].2);
                let parts: Vec<&str> = o2.split(',').map(|p| p.trim()).collect();
                let is_mov_arg = m2 == "mov"
                    && parts.len() >= 2
                    && is_arg_reg(parts[1].split_whitespace().next().unwrap_or(""));
                let is_store_arg = (m2 == "stur" || m2 == "str")
                    && !parts.is_empty()
                    && is_arg_reg(parts[0])
                    && (o2.contains("[x29") || o2.contains("[x15") || o2.contains("[sp"));
                if is_mov_arg || is_store_arg {
                    run_end += 1;
                } else {
                    break;
                }
            }
            if run_end > idx {
                let asm: Vec<String> = (idx..run_end)
                    .map(|j| raw_text(&raw[j].1, &raw[j].2))
                    .collect();
                out.push(LirInstruction::new(addr, "SetupParameters", asm));
                setup_done = true;
                pp_adds.clear();
                idx = run_end;
                continue;
            }
            setup_done = true;
        }
        // Register a PP-relative add: add xD, x27, #imm [, lsl #shift]
        if mnemonic == "add" {
            let parts: Vec<&str> = op_str.split(',').map(|p| p.trim()).collect();
            if parts.len() >= 3
                && parts[1] == "x27"
                && let Some(imm) = parse_imm_token(parts[2])
                && imm >= 0
            {
                let shift: u32 = if parts.len() >= 5 && parts[3] == "lsl" {
                    parse_imm_token(parts[4]).unwrap_or(0).max(0) as u32
                } else if parts.len() >= 4 && parts[3].starts_with("lsl") {
                    parse_imm_token(parts[3].trim_start_matches("lsl").trim())
                        .unwrap_or(0)
                        .max(0) as u32
                } else {
                    0
                };
                pp_adds.insert(parts[0].to_owned(), (((imm as u64) << shift), idx));
            }
        }
        // Annotate PP-relative pool accesses (direct and two-step).
        let pp_off = if let Some(imm) = pp_imm(op_str) {
            Some(imm)
        } else if matches!(mnemonic, "ldr" | "ldur" | "str" | "stur") {
            bracket_base_and_imm(op_str).and_then(|(base, lo)| {
                pp_adds.get(&base).and_then(|(hi, at)| {
                    if idx - *at <= 8 {
                        Some(hi.wrapping_add(lo as u64))
                    } else {
                        None
                    }
                })
            })
        } else {
            None
        };
        let mut asm = vec![text.clone()];
        if let Some(off) = pp_off {
            asm.push(format!("[pp+{off:#x}]"));
        }
        // add xD, xS, x28, lsl #32  ->  DecompressPointer rD (HEAP-base
        // decompression idiom; Blutter annotates it as such, and the
        // classifier maps the raw add to Arithmetic, skewing op-bigrams).
        let emit_text =
            if mnemonic == "add" && op_str.contains(", x28, lsl #32") && !op_str.starts_with("x27")
            {
                let dst = op_str.split(',').next().unwrap_or("").trim();
                match reg_num(dst) {
                    Some(n)
                        if op_str
                            .split(',')
                            .nth(1)
                            .is_some_and(|s| reg_num(s.trim()).is_some()) =>
                    {
                        format!("DecompressPointer r{n}")
                    }
                    _ => text.clone(),
                }
            } else if mnemonic == "add"
                && (op_str.trim_end().ends_with(", x22, #0x20")
                    || op_str.trim_end().ends_with(", x22, #0x30"))
            {
                // `add xD, NULL, #0x20/#0x30` -> true/false singleton (Dart
                // bool tagging; Blutter annotates `; true`/`; false`).
                let dst = op_str.split(',').next().unwrap_or("").trim();
                match reg_num(dst) {
                    Some(n) if op_str.trim_end().ends_with(", x22, #0x20") => {
                        format!("r{n} = true")
                    }
                    Some(n) => format!("r{n} = false"),
                    None => text.clone(),
                }
            } else if mnemonic == "sbfx"
                && (op_str.ends_with(", #1, #31") || op_str.ends_with(", #1, #0x1f"))
            {
                // Smi untag idiom: `sbfx xD, xS, #1, #31` -> LoadInt32Instr.
                let mut parts = op_str.split(',').map(str::trim);
                match (parts.next(), parts.next()) {
                    (Some(d), Some(s)) => match (reg_num(d), reg_num(s)) {
                        (Some(dn), Some(sn)) => format!("r{dn} = LoadInt32Instr(r{sn})"),
                        _ => text.clone(),
                    },
                    _ => text.clone(),
                }
            } else if mnemonic == "mov" && op_str.trim_end().ends_with(", x22") {
                let dst = op_str.split(',').next().unwrap_or("").trim();
                match reg_num(dst) {
                    Some(n) => format!("r{n} = Null"),
                    None => text.clone(),
                }
            } else {
                text
            };
        out.push(LirInstruction::new(addr, emit_text, asm));
        if mnemonic != "add" {
            let dst = op_str.split(',').next().unwrap_or("").trim();
            if pp_adds.contains_key(dst) {
                pp_adds.remove(dst);
            }
        }
        idx += 1;
    }
    (fruitter_core::lir::split_pair_ops(out), truncated)
}

/// Rewrite a PP-relative load into the Blutter-style statement form for
/// its pool entry kind, so the shared classifier produces the same LIR
/// ops (LoadPool/ConstString/LoadClass/ConstInt) as the Blutter
/// frontend. Returns None for kinds without a statement form (the raw
/// two-instruction sequence is kept, still pool-annotated).
fn pp_load_text(reg: &str, off: u64, entry: &fruitter_core::snapshot::PoolEntry) -> Option<String> {
    use fruitter_core::snapshot::PoolEntry;
    let n: u32 = reg
        .strip_prefix('x')
        .or_else(|| reg.strip_prefix('w'))?
        .parse()
        .ok()?;
    match entry {
        PoolEntry::String(text) => {
            let esc = text
                .replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('\n', "\\n");
            Some(format!("r{n} = \"{esc}\""))
        }
        PoolEntry::FunctionRef { name, .. } => {
            let clean = name.replace('\'', "");
            Some(format!("r{n} = Function '{clean}': static."))
        }
        PoolEntry::ClassRef(name)
            if !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') =>
        {
            Some(format!("r{n} = Instance_{name}"))
        }
        PoolEntry::FieldRef(name)
            if !name.is_empty()
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '$' | '.' | ':')) =>
        {
            Some(format!("r{n} = LoadStaticField({name})"))
        }
        PoolEntry::TypeArgs(args) if args.starts_with('<') && args.ends_with('>') => {
            Some(format!("r{n} = {args}"))
        }
        PoolEntry::Double(bits) => {
            let v = f64::from_bits(*bits);
            if v.is_finite() {
                // Force a decimal point so the classifier's i64 parse
                // does not claim integral doubles for ConstInt.
                let text = if v.fract() == 0.0 {
                    format!("{v:.1}")
                } else {
                    format!("{v}")
                };
                Some(format!("r{n} = {text}"))
            } else {
                Some(format!("r{n} = [pp+{off:#x}]"))
            }
        }
        PoolEntry::UnlinkedCall { .. } => Some(format!("r{n} = UnlinkedCall_{off:#x}")),
        PoolEntry::Smi(v) | PoolEntry::Mint(v) => Some(format!("r{n} = {v}")),
        // Generic fallback: every PP load becomes ONE statement (as
        // Blutter annotates), even when the entry kind has no richer
        // form; the `[pp+…]` text classifier maps to LoadPool and the
        // offset in `asm` keeps pool-constant resolution intact.
        _ => Some(format!("r{n} = [pp+{off:#x}]")),
    }
}

fn pp_annotation_of(ins: &fruitter_core::lir::LirInstruction) -> Option<u64> {
    for a in ins.asm_lines() {
        if let Some(rest) = a.strip_prefix("[pp+")
            && let Some(hex) = rest.strip_suffix(']')
            && let Ok(v) = u64::from_str_radix(hex.trim_start_matches("0x"), 16)
        {
            return Some(v);
        }
    }
    None
}

/// Merge two-step PP addressing (`add xD, x27, #hi, lsl #12` +
/// `ldr xR, [xD, #lo]`) and rewrite direct `[x27, #imm]` loads into
/// single Blutter-style pool-load statements where the pool entry kind
/// has a statement form.
fn merge_pp_loads(
    insns: Vec<fruitter_core::lir::LirInstruction>,
    pool_by_offset: &std::collections::HashMap<u32, fruitter_core::snapshot::PoolEntry>,
) -> Vec<fruitter_core::lir::LirInstruction> {
    use fruitter_core::lir::{LirInstruction, LirOp};
    let mut out = Vec::with_capacity(insns.len());
    let mut i = 0usize;
    while i < insns.len() {
        let cur = &insns[i];
        // Two-step form.
        if cur.text.starts_with("add ") && cur.text.contains(", x27,") && i + 1 < insns.len() {
            let next = &insns[i + 1];
            let add_dst = cur
                .text
                .strip_prefix("add ")
                .and_then(|r| r.split(',').next())
                .map(|d| d.trim().to_owned());
            if let LirOp::LoadField { reg, base, .. } = &next.op
                && add_dst.as_deref() == Some(&**base)
                && let Some(off) = pp_annotation_of(next)
                && let Some(entry) = pool_by_offset.get(&(off as u32))
                && let Some(text) = pp_load_text(reg, off, entry)
            {
                out.push(LirInstruction::new(
                    cur.addr,
                    text,
                    vec![
                        cur.text.to_string(),
                        next.text.to_string(),
                        format!("[pp+{off:#x}]"),
                    ],
                ));
                i += 2;
                continue;
            }
        }
        // Direct form: ldr xR, [x27, #imm]
        if let LirOp::LoadField { reg, base, .. } = &cur.op
            && &**base == "x27"
            && let Some(off) = pp_annotation_of(cur)
            && let Some(entry) = pool_by_offset.get(&(off as u32))
            && let Some(text) = pp_load_text(reg, off, entry)
        {
            out.push(LirInstruction::new(
                cur.addr,
                text,
                cur.asm_lines().to_vec(),
            ));
            i += 1;
            continue;
        }
        out.push(cur.clone());
        i += 1;
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StubKind {
    /// THR bump-pointer allocation stub (Allocate*): Blutter calls these
    /// AllocObject. Recognized by the load/cmp/cond-branch/store-back
    /// pattern against the same THR field within the first 8 insns.
    Alloc,
    /// StackOverflow slow-path stub: lr save followed by a run of
    /// register pushes. Blutter calls it via a CheckStackOverflow
    /// statement at the slow-path block.
    StackOverflow,
}

/// Classify a stub body (first ~24 disassembled texts) by pattern.
fn stub_kind(texts: &[String]) -> Option<StubKind> {
    let head = &texts[..texts.len().min(24)];
    // StackOverflow: str x30, [sp, #-8]! then >=3 stp pushes in first 6.
    if head
        .first()
        .is_some_and(|t| t.starts_with("str x30, [x15, #-8]!"))
        && head
            .iter()
            .take(6)
            .filter(|t| t.starts_with("stp "))
            .count()
            >= 3
    {
        return Some(StubKind::StackOverflow);
    }
    // Allocate tail entry: `movz/mov x2, #class-id-lo16` (+ optional movk)
    // then unconditional branch to the shared AllocateObject stub
    // (per-class AllocateXxxStub entrypoints generated by the VM).
    if head.len() >= 2
        && (head[0].starts_with("mov x2,") || head[0].starts_with("movz x2,"))
        && (head[1].starts_with("b #")
            || (head.len() >= 3
                && (head[1].starts_with("mov x2,")
                    || head[1].starts_with("movz x2,")
                    || head[1].starts_with("movk x2,"))
                && head[2].starts_with("b #")))
    {
        return Some(StubKind::Alloc);
    }
    // Allocate: THR load, conditional branch, store back to same THR slot.
    // AllocateArray's fast path is longer (length checks first), so the
    // window is 16 instructions, not 8.
    let thr_off = head.iter().find_map(|t| {
        if t.starts_with("ldr ") || t.starts_with("ldp ") {
            t.find("[x26, #")
                .map(|at| t[at..].split(']').next().unwrap_or("").to_owned())
        } else {
            None
        }
    })?;
    let win = &head[..head.len().min(16)];
    let has_cond_branch = win
        .iter()
        .any(|t| t.starts_with("b.") || t.starts_with("tb"));
    let has_store_back = win
        .iter()
        .any(|t| t.starts_with("str ") && t.contains(&thr_off));
    if has_cond_branch && has_store_back {
        return Some(StubKind::Alloc);
    }
    None
}

/// Rewrite direct calls to recognized stubs into the Blutter-style
/// statement forms the classifier maps to AllocObject /
/// CheckStackOverflow, aligning op kinds with Blutter-normalized LIR.
fn rewrite_stub_calls(
    insns: Vec<fruitter_core::lir::LirInstruction>,
    stub_kinds: &std::collections::HashMap<u64, StubKind>,
) -> Vec<fruitter_core::lir::LirInstruction> {
    use fruitter_core::lir::{LirInstruction, LirOp};
    if stub_kinds.is_empty() {
        return insns;
    }
    let mut out = Vec::with_capacity(insns.len());
    for ins in insns {
        let replacement = match &ins.op {
            LirOp::Call(c) => c.target.and_then(|t| stub_kinds.get(&t).copied()),
            _ => None,
        };
        match replacement {
            Some(StubKind::Alloc) => out.push(LirInstruction::new(
                ins.addr,
                "r0 = AllocateGeneric()",
                vec![ins.text.to_string(), "AllocateGenericStub".to_owned()],
            )),
            Some(StubKind::StackOverflow) => out.push(LirInstruction::new(
                ins.addr,
                "r0 = StackOverflowSharedWithoutFPURegs()",
                vec![
                    ins.text.to_string(),
                    "StackOverflowSharedWithoutFPURegsStub".to_owned(),
                ],
            )),
            None => out.push(ins),
        }
    }
    out
}

/// Numeric register index for `xN`/`wN`/`rN` spellings (width-insensitive).
fn simple_reg_num(r: &str) -> Option<u32> {
    let r = r.trim();
    let digits = r
        .strip_prefix('x')
        .or_else(|| r.strip_prefix('w'))
        .or_else(|| r.strip_prefix('r'))?;
    digits.parse::<u32>().ok()
}

/// A selector/name usable verbatim in the Blutter-style `r0 = name()`
/// statement form: non-empty and free of whitespace/parens/quotes.
fn simple_call_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| !c.is_whitespace() && !matches!(c, '(' | ')' | '"' | '\'' | ';' | ','))
}

/// Name direct `bl` targets from snapshot Function objects, Blutter-style:
/// `r0 = <name>()` with asm note `[<uri>] <Class>::<name>`. Raw
/// `bl #imm` classified as an anonymous Static call (empty selector),
/// which starved `selector_calls`/fingerprint selector features and made
/// `p4_selector_json` blind to `[]`/`[]=` direct calls on `--elf`
/// (0 votes vs 74 on `--blutter` for stress_app). Names come only from
/// the snapshot (already `@<libraryId>`-stripped), never invented.
fn rewrite_direct_call_names(
    insns: Vec<fruitter_core::lir::LirInstruction>,
    call_names: &std::collections::HashMap<u64, String>,
) -> Vec<fruitter_core::lir::LirInstruction> {
    use fruitter_core::lir::{LirInstruction, LirOp};
    if call_names.is_empty() {
        return insns;
    }
    let mut out = Vec::with_capacity(insns.len());
    for ins in insns {
        let named = match &ins.op {
            LirOp::Call(c)
                if c.kind == fruitter_core::lir::CallKind::Static
                    && ins.text.starts_with("bl ") =>
            {
                c.target
                    .and_then(|t| call_names.get(&t).map(|full| (t, full.clone())))
            }
            _ => None,
        };
        match named {
            Some((target, full)) => {
                let tail = full.rsplit("::").next().unwrap_or(full.as_str());
                out.push(LirInstruction::new(
                    ins.addr,
                    format!("r0 = {tail}()"),
                    vec![ins.text.to_string(), format!("bl #{target:#x}  ; {full}")],
                ));
            }
            None => out.push(ins),
        }
    }
    out
}

/// Lower a PP-load of an `UnlinkedCall` pool entry followed (through
/// register moves) by `blr` on the loaded register into the Blutter-style
/// switchable-call statement `r0 = <selector>()`, which the classifier
/// maps to `CallKind::Dynamic` -> MIR `CallSwitchable` with the snapshot
/// selector. Without this, `--elf` emitted only `rN = UnlinkedCall_0x..`
/// (LoadPool) + `blr` (IndirectCall), so `p4_selector_json` never saw a
/// selector on the native path. Register aliases through `mov` are
/// tracked; any redefinition of a tracked register drops the mapping.
/// Decoded Global Dispatch Table access for per-site GDT resolution
/// (Phase R): entry index = cid + selector_offset, where the asm
/// `add lr, x0, #imm` before the `[x21, lr, lsl #3]` load gives
/// selector_offset = imm + 4096 (kOriginElement, dispatch_table.h).
pub struct DispatchInfo<'a> {
    pub table: &'a [u64],
    pub names: &'a std::collections::HashMap<u64, String>,
    pub va_of: &'a (dyn Fn(u64) -> Option<u64> + Sync),
}

fn gdt_candidate_note(info: &DispatchInfo, selector_offset: i64) -> Option<String> {
    if selector_offset < 0 || info.table.is_empty() {
        return None;
    }
    let base = selector_offset as usize;
    if base >= info.table.len() {
        return None;
    }
    let mut names: Vec<String> = Vec::new();
    let mut count = 0usize;
    for &ci in &info.table[base..] {
        if ci == u64::MAX {
            continue;
        }
        count += 1;
        if names.len() < 12
            && let Some(va) = (info.va_of)(ci + 1)
        {
            let name = info
                .names
                .get(&va)
                .cloned()
                .unwrap_or_else(|| format!("sub_{va:x}"));
            names.push(name.replace("::", "."));
        }
    }
    if count == 0 {
        return None;
    }
    let mut s = format!(
        "GDT@{selector_offset:#x} targets({count}): {}",
        names.join(", ")
    );
    if count > names.len() {
        s.push_str(&format!(" (+{})", count - names.len()));
    }
    Some(s)
}

fn parse_asm_imm(s: &str) -> Option<i64> {
    let t = s.trim().trim_start_matches('#').trim();
    if let Some(hex) = t.strip_prefix("-0x") {
        i64::from_str_radix(hex, 16).ok().map(|v| -v)
    } else if let Some(hex) = t.strip_prefix("0x") {
        i64::from_str_radix(hex, 16).ok()
    } else {
        t.parse().ok()
    }
}

fn rewrite_unlinked_calls(
    insns: Vec<fruitter_core::lir::LirInstruction>,
    pool_by_offset: &std::collections::HashMap<u32, fruitter_core::snapshot::PoolEntry>,
    dispatch: Option<&DispatchInfo>,
) -> Vec<fruitter_core::lir::LirInstruction> {
    use fruitter_core::lir::{LirInstruction, LirOp};
    use fruitter_core::snapshot::PoolEntry;
    let mut pending: std::collections::HashMap<u32, (String, u32)> =
        std::collections::HashMap::new();
    // Registers holding a dispatch-table (GDT) entry point loaded via
    // `[x21, ...]`: `blr` on them is Blutter's `GDT[cid_x0 + off]()` call.
    // Value: resolved candidate-target note for that load, if any.
    let mut pending_dispatch: std::collections::HashMap<u32, Option<String>> =
        std::collections::HashMap::new();
    // `add/sub dst, x0, #imm` immediates (cid reg is x0/r0): dst -> imm.
    let mut add_imms: std::collections::HashMap<u32, i64> = std::collections::HashMap::new();
    // Registers holding a known constant (mov/movz immediates), used when
    // the GDT index is built through a register operand.
    let mut const_regs: std::collections::HashMap<u32, i64> = std::collections::HashMap::new();
    let mut out = Vec::with_capacity(insns.len());
    for ins in insns {
        let mut consumed = false;
        if let LirOp::LoadPool { reg, pool, .. } = &ins.op
            && let Some(PoolEntry::UnlinkedCall { selector, .. }) = pool_by_offset.get(&pool.get())
            && simple_call_name(selector)
            && let Some(n) = simple_reg_num(reg)
        {
            pending.insert(n, (selector.clone(), pool.get()));
        } else if let LirOp::DispatchLoad { reg, .. } = &ins.op {
            if let Some(n) = simple_reg_num(reg) {
                // Resolve per-site selector from the load form:
                // `[x21, #imm]` direct, or `[x21, xIdx, ...]` via a prior
                // `add xIdx, x0, #imm` (selector_offset = imm + 4096).
                let note = dispatch.and_then(|info| {
                    let text: &str = &ins.text;
                    if let Some(hash) = text.find("[x21, #") {
                        parse_asm_imm(text[hash + 6..].split([' ', ']']).next().unwrap_or(""))
                            .filter(|imm| imm % 8 == 0)
                            .and_then(|imm| {
                                let idx = 4096i64 + imm / 8;
                                gdt_candidate_note(info, idx)
                            })
                    } else if let Some(open) = text.find("[x21,") {
                        let inner = &text[open + 5..];
                        let idx_reg = inner.split(',').next().and_then(simple_reg_num)?;
                        let imm = add_imms.get(&idx_reg)?;
                        gdt_candidate_note(info, imm + 4096)
                    } else {
                        None
                    }
                });
                pending_dispatch.insert(n, note);
            }
        } else if let LirOp::IndirectCall(r) = &ins.op
            && let Some(n) = simple_reg_num(r)
            && let Some((selector, off)) = pending.remove(&n)
        {
            out.push(LirInstruction::new(
                ins.addr,
                format!("r0 = {selector}()"),
                vec![
                    ins.text.to_string(),
                    format!("[pp+{off:#x}]"),
                    "SwitchableCall".to_owned(),
                ],
            ));
            consumed = true;
        } else if let LirOp::IndirectCall(r) = &ins.op
            && let Some(n) = simple_reg_num(r)
            && let Some(note) = pending_dispatch.remove(&n)
        {
            let mut asm = vec![ins.text.to_string(), "DispatchTableCall".to_owned()];
            if let Some(note) = note {
                asm.push(note);
            }
            out.push(LirInstruction::new(ins.addr, "r0 = GDT()".to_owned(), asm));
            consumed = true;
        }
        if consumed {
            continue;
        }
        // Track `mov dst, src` aliases of pending registers.
        if let LirOp::Move { dst, src } = &ins.op
            && let (Some(d), Some(s)) = (simple_reg_num(dst), simple_reg_num(src))
        {
            if let Some(sel) = pending.get(&s).cloned() {
                pending.insert(d, sel);
            }
            if let Some(note) = pending_dispatch.get(&s).cloned() {
                pending_dispatch.insert(d, note);
            }
            if let Some(imm) = add_imms.get(&s).copied() {
                add_imms.insert(d, imm);
            }
            if let Some(v) = const_regs.get(&s).copied() {
                const_regs.insert(d, v);
            }
        }
        // Any other definition of a tracked register invalidates it.
        for d in ins.defs() {
            if let fruitter_core::lir::RegOrSlot::Reg(n) = d
                && !matches!(
                    &ins.op,
                    LirOp::LoadPool { .. } | LirOp::Move { .. } | LirOp::DispatchLoad { .. }
                )
            {
                pending.remove(&(*n as u32));
                pending_dispatch.remove(&(*n as u32));
                add_imms.remove(&(*n as u32));
                const_regs.remove(&(*n as u32));
            }
        }
        // Record `add/sub dst, x0, #imm` (GDT index computation) after
        // invalidation so the entry survives this instruction. Chained
        // adds (`add lr, lr, #i2` after `add lr, x0, #i1`) and register
        // immediates (mov/movz constants) are folded in.
        match &ins.op {
            LirOp::ConstInt { reg, value } => {
                if let Some(d) = simple_reg_num(reg) {
                    const_regs.insert(d, *value);
                }
            }
            LirOp::Arithmetic { op, dst, lhs, rhs } if &**op == "add" || &**op == "sub" => {
                if let (Some(d), Some(lreg)) = (simple_reg_num(dst), simple_reg_num(lhs)) {
                    let base = if lreg == 0 {
                        Some(0)
                    } else {
                        add_imms.get(&lreg).copied()
                    };
                    let rhs_imm = parse_asm_imm(rhs)
                        .or_else(|| simple_reg_num(rhs).and_then(|r| const_regs.get(&r).copied()));
                    if let (Some(b), Some(v)) = (base, rhs_imm) {
                        add_imms.insert(d, if &**op == "sub" { b - v } else { b + v });
                    }
                }
            }
            _ => {}
        }
        out.push(ins);
    }
    out
}

/// True when `text` contains a `[xN|wN, ...]` operand whose register
/// number equals `want` (width-insensitive).
fn bracket_reg_matches(text: &str, want: Option<u32>) -> bool {
    let Some(want) = want else { return false };
    let Some(open) = text.find('[') else {
        return false;
    };
    let reg = text[open + 1..].split(',').next().unwrap_or("").trim();
    simple_reg_num(reg) == Some(want)
}

/// Collapse the class-id extraction pair
/// `ldur wD, [xB, #-1]; ubfx xD, xB, #12, #20` into Blutter's single
/// `rD = LoadClassIdInstr(rB)` statement (both raw texts kept in `asm`).
fn collapse_load_class_id(
    insns: Vec<fruitter_core::lir::LirInstruction>,
) -> Vec<fruitter_core::lir::LirInstruction> {
    use fruitter_core::lir::LirInstruction;
    let mut out = Vec::with_capacity(insns.len());
    let mut i = 0usize;
    while i < insns.len() {
        if i + 1 < insns.len() {
            let a: &str = &insns[i].text;
            let b: &str = &insns[i + 1].text;
            // ldur wD, [xB, #-1]
            let ld_ops: Vec<&str> = a
                .strip_prefix("ldur ")
                .map(|r| r.split(',').map(str::trim).collect())
                .unwrap_or_default();
            // ubfx xD, xB, #12|#0xc, #20|#0x14
            let ub_ops: Vec<&str> = b
                .strip_prefix("ubfx ")
                .map(|r| r.split(',').map(str::trim).collect())
                .unwrap_or_default();
            let bracket_base = ld_ops.get(1).and_then(|s| {
                let inner = s.strip_prefix('[')?;
                let reg = inner.split(',').next()?.trim();
                simple_reg_num(reg)
            });
            let shape_ok = ld_ops.len() == 2
                && a.contains(", #-1]")
                && ub_ops.len() == 4
                && simple_reg_num(ld_ops[0]) == simple_reg_num(ub_ops[0])
                && bracket_base == simple_reg_num(ub_ops[1])
                && matches!(ub_ops[2], "#12" | "#0xc")
                && matches!(ub_ops[3], "#20" | "#0x14");
            if shape_ok {
                let dn = simple_reg_num(ld_ops[0]).unwrap_or(0);
                let bn = bracket_base.unwrap_or(0);
                out.push(LirInstruction::new(
                    insns[i].addr,
                    format!("r{dn} = LoadClassIdInstr(r{bn})"),
                    vec![a.to_owned(), b.to_owned()],
                ));
                i += 2;
                continue;
            }
        }
        out.push(insns[i].clone());
        i += 1;
    }
    out
}

/// Drop a trailing write-barrier check sequence after a heap store:
/// `tbz wV,#0,L; ldur w16,[xB,#-1]; ldur w17,[xV,#-1];
///  and x16,x17,x16,lsr #2; tst x16,x28,lsr #32; b.eq L; bl #WB`.
/// Blutter folds these into the preceding StoreField/ArrayStore `asm`;
/// emitting them as statements skewed op-bigrams (7 spurious ops/store).
/// Whether an instruction's raw asm must survive into the retained model
/// (Phase W memory vs. Phase T.4/U correctness): `SetupParameters`
/// shuffle lines are re-read by SSA construction (`setup_param_pairs`),
/// and downstream passes match annotation markers that live only in asm
/// (`detect_idioms` THR/dispatch/write-barrier notes, `AllocObject`
/// `fast_path_tlab` THR/top, `MethodChannel::` anchors). Everything else
/// (plain single-line disasm duplicating `text`) is still freed.
fn asm_must_keep(ins: &fruitter_core::lir::LirInstruction) -> bool {
    if matches!(ins.op, fruitter_core::lir::LirOp::SetupParameters) {
        return true;
    }
    const MARKERS: &[&str] = &[
        "methodchannel::",
        "::",
        "thr",
        "top",
        "dispatchtablecall",
        "dispatch_table",
        "gdt@",
        "writebarrier",
        "unlinkedcall",
        "switchable",
        "args_desc",
        "heap_base",
        "unboxint",
        "unboxdouble",
        "[pp+",
    ];
    ins.asm_lines().iter().any(|a| {
        let l = a.to_ascii_lowercase();
        MARKERS.iter().any(|m| l.contains(m))
    })
}

/// The texts are appended to the store's `asm`, nothing is lost.
fn drop_write_barrier_checks(
    insns: Vec<fruitter_core::lir::LirInstruction>,
) -> Vec<fruitter_core::lir::LirInstruction> {
    use fruitter_core::lir::LirOp;
    let mut out: Vec<fruitter_core::lir::LirInstruction> = Vec::with_capacity(insns.len());
    let mut i = 0usize;
    while i < insns.len() {
        let wb_ok = i + 6 < insns.len()
            && matches!(
                out.last().map(|p| &p.op),
                Some(LirOp::StoreField { .. } | LirOp::ArrayStore { .. })
            )
            && insns[i].text.starts_with("tbz ")
            && insns[i + 1].text.starts_with("ldur")
            && insns[i + 1].text.contains(", #-1]")
            && insns[i + 2].text.starts_with("ldur")
            && insns[i + 2].text.contains(", #-1]")
            && insns[i + 3].text.starts_with("and ")
            && insns[i + 3].text.contains(", lsr #2")
            && insns[i + 4].text.starts_with("tst ")
            && insns[i + 4].text.contains("x28, lsr #32")
            && insns[i + 5].text.starts_with("b.eq")
            && insns[i + 5].text.split_whitespace().nth(1)
                == insns[i].text.split(',').next_back().map(str::trim)
            && insns[i + 6].text.starts_with("bl ");
        if wb_ok {
            let prev = out.last_mut().expect("store present");
            for k in 0..7 {
                prev.asm_push(insns[i + k].text.to_string());
            }
            prev.asm_push("WriteBarrier".to_owned());
            i += 7;
            continue;
        }
        out.push(insns[i].clone());
        i += 1;
    }
    out
}

/// Collapse the array-store + write-barrier idiom into Blutter's single
/// `ArrayStore:` statement (the 7 check instructions survive only in
/// `asm`, exactly as Blutter emits them):
/// `add x25, xB, #imm; str wV, [x25]; tbz wV,#0,L; ldur w16,[xB,#-1];
///  ldur w17,[xV,#-1]; and x16,x17,x16,lsr #2; tst x16,x28,lsr #32;
///  b.eq L; bl #WriteBarrierStub`.
/// Element index follows Blutter's addressing (elements start at byte
/// offset 0xF in the tagged object: idx = (imm - 0xF) / 4).
fn collapse_array_store_wb(
    insns: Vec<fruitter_core::lir::LirInstruction>,
) -> Vec<fruitter_core::lir::LirInstruction> {
    use fruitter_core::lir::LirInstruction;
    let mut out = Vec::with_capacity(insns.len());
    let mut i = 0usize;
    while i < insns.len() {
        if i + 8 < insns.len() {
            let t: Vec<&str> = insns[i..=i + 8].iter().map(|x| &*x.text).collect();
            // add xT, xB, #imm   (never the PP hi-add: x27 base excluded)
            let add_ops: Vec<&str> = t[0]
                .strip_prefix("add ")
                .map(|r| r.split(',').map(str::trim).collect())
                .unwrap_or_default();
            // str wV, [xT]
            let str_ops: Vec<&str> = t[1]
                .strip_prefix("str ")
                .map(|r| r.split(',').map(str::trim).collect())
                .unwrap_or_default();
            let shape_ok = add_ops.len() == 3
                && simple_reg_num(add_ops[0]).is_some()
                && simple_reg_num(add_ops[1]).is_some()
                && add_ops[1] != "x27"
                && add_ops[2].starts_with('#')
                && str_ops.len() == 2
                && str_ops[1] == format!("[{}]", add_ops[0])
                && t[2].starts_with("tbz ")
                && t[2].contains(str_ops[0])
                && t[3].starts_with("ldur")
                // Base regs compared by number: width spellings differ
                // (`[x0, #-1]` loads the class-id word of the w0 value).
                && bracket_reg_matches(t[3], simple_reg_num(add_ops[1]))
                && t[4].starts_with("ldur")
                && bracket_reg_matches(t[4], simple_reg_num(str_ops[0]))
                && t[5].starts_with("and ")
                && t[5].contains(", lsr #2")
                && t[6].starts_with("tst ")
                && t[6].contains("x28, lsr #32")
                && t[7].starts_with("b.eq")
                && t[7].split_whitespace().nth(1) == t[2].split(',').next_back().map(str::trim)
                && t[8].starts_with("bl ");
            if shape_ok {
                let base_n = simple_reg_num(add_ops[1]).unwrap_or(0);
                let val_n = simple_reg_num(str_ops[0]).unwrap_or(0);
                let imm: i64 = parse_asm_imm(add_ops[2]).unwrap_or(0xF);
                let idx = ((imm - 0xF) / 4).max(0);
                let mut asm: Vec<String> = t.iter().map(|s| (*s).to_owned()).collect();
                asm.push("ArrayWriteBarrier".to_owned());
                out.push(LirInstruction::new(
                    insns[i].addr,
                    format!("ArrayStore: r{base_n}[{idx}] = r{val_n}"),
                    asm,
                ));
                i += 9;
                continue;
            }
        }
        out.push(insns[i].clone());
        i += 1;
    }
    out
}

/// Minimal ELF image view needed by the native frontend: PT_LOAD mappings
/// for VA translation plus `.dynsym` entries. Built either from goblin's
/// parse (normal files) or from a hand-rolled program-header/dynamic
/// parser (memory-dumped ELFs whose section headers are absent/corrupt —
/// Phase N, e.g. `libapp.so.dump.so`).
#[derive(Debug, Clone, Default)]
pub struct ElfImage {
    /// (p_vaddr, p_offset, p_filesz) per PT_LOAD.
    pub loads: Vec<(u64, u64, u64)>,
    /// (name, st_value, st_size) per dynsym entry.
    pub dynsyms: Vec<(String, u64, u64)>,
    /// True when this view had to be recovered through the hand-rolled
    /// PT_LOAD/PT_DYNAMIC program-header parser (goblin failed or found
    /// no dynsyms, e.g. memory-dumped ELFs with corrupt section headers).
    /// Surfaced as a `model.warnings` entry by `assemble_snapshot_model`
    /// (Phase N requirement).
    pub from_program_headers: bool,
}

fn elf_image_from_goblin(bytes: &[u8]) -> Option<ElfImage> {
    let elf = Elf::parse(bytes).ok()?;
    let loads = elf
        .program_headers
        .iter()
        .filter(|ph| ph.p_type == goblin::elf64::program_header::PT_LOAD)
        .map(|ph| (ph.p_vaddr, ph.p_offset, ph.p_filesz))
        .collect();
    let dynsyms = elf
        .dynsyms
        .iter()
        .filter_map(|sym| {
            elf.dynstrtab
                .get_at(sym.st_name)
                .map(|name| (name.to_owned(), sym.st_value, sym.st_size))
        })
        .collect();
    Some(ElfImage {
        loads,
        dynsyms,
        from_program_headers: false,
    })
}

fn elf_image_from_program_headers(bytes: &[u8]) -> Result<ElfImage, String> {
    fn u16le(b: &[u8], at: usize) -> Result<u16, String> {
        b.get(at..at + 2)
            .map(|s| u16::from_le_bytes([s[0], s[1]]))
            .ok_or_else(|| "ELF header truncated (u16)".to_owned())
    }
    fn u32le(b: &[u8], at: usize) -> Result<u32, String> {
        b.get(at..at + 4)
            .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
            .ok_or_else(|| "ELF header truncated (u32)".to_owned())
    }
    fn u64le(b: &[u8], at: usize) -> Result<u64, String> {
        b.get(at..at + 8)
            .map(|s| u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
            .ok_or_else(|| "ELF header truncated (u64)".to_owned())
    }
    if bytes.len() < 64 || &bytes[0..4] != b"\x7fELF" {
        return Err("not an ELF file (bad magic)".to_owned());
    }
    if bytes[4] != 2 {
        return Err(format!(
            "unsupported ELF class {} (need 2 = ELF64)",
            bytes[4]
        ));
    }
    if bytes[5] != 1 {
        return Err(format!(
            "unsupported ELF data encoding {} (need 1 = little-endian)",
            bytes[5]
        ));
    }
    let machine = u16le(bytes, 18)?;
    if machine != 183 {
        return Err(format!(
            "unsupported ELF machine {machine} (need 183 = AARCH64)"
        ));
    }
    let phoff = u64le(bytes, 32)? as usize;
    let phentsize = u16le(bytes, 54)? as usize;
    let phnum = u16le(bytes, 56)? as usize;
    if phnum == 0xFFFF {
        return Err("ELF PN_XNUM program headers unsupported".to_owned());
    }
    if phentsize < 56 {
        return Err(format!("ELF program header entry size {phentsize} < 56"));
    }
    let mut loads: Vec<(u64, u64, u64)> = Vec::new();
    let mut dynamic_seg: Option<(u64, u64)> = None; // (offset, filesz)
    for i in 0..phnum {
        let at = phoff
            .checked_add(i * phentsize)
            .ok_or_else(|| "ELF program header offset overflow".to_owned())?;
        let p_type = u32le(bytes, at)?;
        let p_offset = u64le(bytes, at + 8)?;
        let p_vaddr = u64le(bytes, at + 16)?;
        let p_filesz = u64le(bytes, at + 32)?;
        match p_type {
            1 => loads.push((p_vaddr, p_offset, p_filesz)), // PT_LOAD
            2 => dynamic_seg = Some((p_offset, p_filesz)),  // PT_DYNAMIC
            _ => {}
        }
    }
    let va_to_off = |va: u64| -> Option<usize> {
        loads.iter().find_map(|&(vaddr, offset, filesz)| {
            if va >= vaddr && va < vaddr + filesz {
                Some((offset + (va - vaddr)) as usize)
            } else {
                None
            }
        })
    };
    let mut dynsyms = Vec::new();
    if let Some((dyn_off, dyn_size)) = dynamic_seg {
        let dyn_off = dyn_off as usize;
        let mut strtab_va: Option<u64> = None;
        let mut symtab_va: Option<u64> = None;
        let mut syment: u64 = 24;
        let mut hash_va: Option<u64> = None;
        let mut gnu_hash_va: Option<u64> = None;
        let mut pos = dyn_off;
        let dyn_end = dyn_off + dyn_size as usize;
        while pos + 16 <= dyn_end && pos + 16 <= bytes.len() {
            let tag = u64le(bytes, pos)? as i64;
            let val = u64le(bytes, pos + 8)?;
            if tag == 0 {
                break;
            }
            match tag {
                5 => strtab_va = Some(val),             // DT_STRTAB
                6 => symtab_va = Some(val),             // DT_SYMTAB
                11 => syment = val,                     // DT_SYMENT
                4 => hash_va = Some(val),               // DT_HASH
                0x06FF_FEF5 => gnu_hash_va = Some(val), // DT_GNU_HASH
                _ => {}
            }
            pos += 16;
        }
        if let (Some(strtab_va), Some(symtab_va)) = (strtab_va, symtab_va) {
            let strtab_off = va_to_off(strtab_va)
                .ok_or_else(|| "DT_STRTAB VA outside PT_LOAD segments".to_owned())?;
            let symtab_off = va_to_off(symtab_va)
                .ok_or_else(|| "DT_SYMTAB VA outside PT_LOAD segments".to_owned())?;
            let syment = if syment == 0 { 24 } else { syment as usize };
            let count: usize = if let Some(hva) = hash_va {
                let hoff = va_to_off(hva)
                    .ok_or_else(|| "DT_HASH VA outside PT_LOAD segments".to_owned())?;
                u32le(bytes, hoff + 4)? as usize // nchain
            } else if let Some(gva) = gnu_hash_va {
                let goff = va_to_off(gva)
                    .ok_or_else(|| "DT_GNU_HASH VA outside PT_LOAD segments".to_owned())?;
                let nbuckets = u32le(bytes, goff)? as usize;
                let symoffset = u32le(bytes, goff + 4)? as usize;
                let bloom_size = u32le(bytes, goff + 8)? as usize;
                let buckets_at = goff + 16 + bloom_size * 8;
                let chains_at = buckets_at + nbuckets * 4;
                let mut max_sym = 0usize;
                for bi in 0..nbuckets {
                    let bucket = u32le(bytes, buckets_at + bi * 4)? as usize;
                    if bucket < symoffset {
                        continue;
                    }
                    let mut idx = bucket;
                    loop {
                        let h = u32le(bytes, chains_at + (idx - symoffset) * 4)?;
                        idx += 1;
                        if h & 1 == 1 {
                            break;
                        }
                    }
                    max_sym = max_sym.max(idx);
                }
                max_sym
            } else if strtab_off > symtab_off {
                (strtab_off - symtab_off) / syment
            } else {
                0
            };
            for i in 0..count {
                let at = symtab_off + i * syment;
                if at + 24 > bytes.len() {
                    break;
                }
                let name_off = u32le(bytes, at)? as usize;
                let value = u64le(bytes, at + 8)?;
                let size = u64le(bytes, at + 16)?;
                let name = if name_off == 0 {
                    String::new()
                } else {
                    let start = strtab_off + name_off;
                    match bytes.get(start..) {
                        Some(slice) => {
                            let end = slice.iter().position(|b| *b == 0).unwrap_or(slice.len());
                            String::from_utf8_lossy(&slice[..end]).into_owned()
                        }
                        None => String::new(),
                    }
                };
                dynsyms.push((name, value, size));
            }
        }
    }
    Ok(ElfImage {
        loads,
        dynsyms,
        from_program_headers: true,
    })
}

/// Best-effort feature-string extraction at the first snapshot magic
/// (for error diagnostics on unknown digests).
fn snapshot_features_at_first_magic(bytes: &[u8]) -> String {
    let magic = SNAPSHOT_MAGIC.to_le_bytes();
    let Some(at) = bytes.windows(4).position(|w| w == magic) else {
        return "<no snapshot magic>".to_owned();
    };
    let start = at + 52;
    match bytes.get(start..) {
        Some(slice) => {
            let end = slice.iter().position(|b| *b == 0).unwrap_or(slice.len());
            String::from_utf8_lossy(&slice[..end]).into_owned()
        }
        None => "<truncated>".to_owned(),
    }
}

/// Parse an ELF image view: goblin first (normal files), falling back to
/// the bounds-checked program-header parser when goblin fails or finds
/// no dynamic symbols (memory-dumped / section-stripped ELFs).
pub fn parse_elf_image(bytes: &[u8]) -> Result<ElfImage, String> {
    if let Some(img) = elf_image_from_goblin(bytes)
        && !img.dynsyms.is_empty()
    {
        return Ok(img);
    }
    match elf_image_from_program_headers(bytes) {
        Ok(img) if !img.dynsyms.is_empty() || img.loads.is_empty() => Ok(img),
        Ok(img) => {
            // Program-header parse worked but found no dynsyms (e.g.
            // static binary): accept it; symbol-dependent features fail
            // loud downstream with a clear message.
            Ok(img)
        }
        Err(e) => match elf_image_from_goblin(bytes) {
            Some(img) => Ok(img),
            None => Err(e),
        },
    }
}

/// One disassembled ARM64 instruction (Plan v12 GUI ASM panel).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawAsmLine {
    pub addr: u64,
    pub bytes: [u8; 4],
    pub mnemonic: String,
    pub op_str: String,
}

/// No-lock ELF code reader for long-lived GUI sessions (Plan v12, Rule 23):
/// `open` reads only the ELF header + program headers (plus a best-effort
/// dynsym probe for the instructions-table VA) and closes the file;
/// `disassemble_range` re-opens, reads exactly `[off..off+size]`, and closes
/// again — never holding a Windows file lock or mmap between calls.
#[derive(Debug, Clone)]
pub struct ElfCodeReader {
    path: std::path::PathBuf,
    image: ElfImage,
    instructions_start_va: Option<u64>,
}

impl ElfCodeReader {
    pub fn open(path: &std::path::Path) -> Result<Self, crate::FrontendError> {
        use std::io::{Read, Seek, SeekFrom};
        fn rd_u16(b: &[u8], at: usize) -> Result<u16, crate::FrontendError> {
            b.get(at..at + 2)
                .map(|s| u16::from_le_bytes([s[0], s[1]]))
                .ok_or_else(|| crate::FrontendError::Invalid("ELF header truncated".into()))
        }
        fn rd_u32(b: &[u8], at: usize) -> Result<u32, crate::FrontendError> {
            b.get(at..at + 4)
                .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
                .ok_or_else(|| crate::FrontendError::Invalid("ELF header truncated".into()))
        }
        fn rd_u64(b: &[u8], at: usize) -> Result<u64, crate::FrontendError> {
            b.get(at..at + 8)
                .map(|s| u64::from_le_bytes(s.try_into().unwrap()))
                .ok_or_else(|| crate::FrontendError::Invalid("ELF header truncated".into()))
        }
        let mut file = std::fs::File::open(path)?;
        let mut header = [0u8; 64];
        file.read_exact(&mut header)?;
        if &header[0..4] != b"\x7fELF" || header[4] != 2 || header[5] != 1 {
            return Err(crate::FrontendError::Invalid(format!(
                "{} is not a little-endian ELF64 file",
                path.display()
            )));
        }
        let machine = rd_u16(&header, 18)?;
        if machine != 183 {
            return Err(crate::FrontendError::Invalid(format!(
                "unsupported ELF machine {machine} (need 183 = AARCH64)"
            )));
        }
        let phoff = rd_u64(&header, 32)? as usize;
        let phentsize = rd_u16(&header, 54)? as usize;
        let phnum = rd_u16(&header, 56)? as usize;
        if phnum == 0 || phnum == 0xFFFF || phentsize < 56 {
            return Err(crate::FrontendError::Invalid(format!(
                "unsupported program headers (count {phnum}, entry size {phentsize})"
            )));
        }
        let ph_bytes_len = phnum
            .checked_mul(phentsize)
            .ok_or_else(|| crate::FrontendError::Invalid("program header overflow".into()))?;
        let mut ph_bytes = vec![0u8; ph_bytes_len];
        file.seek(SeekFrom::Start(phoff as u64))?;
        file.read_exact(&mut ph_bytes)?;
        let (mut loads, mut dynamic) = (Vec::new(), None);
        for i in 0..phnum {
            let at = i * phentsize;
            let p_type = rd_u32(&ph_bytes, at)?;
            let p_offset = rd_u64(&ph_bytes, at + 8)?;
            let p_vaddr = rd_u64(&ph_bytes, at + 16)?;
            let p_filesz = rd_u64(&ph_bytes, at + 32)?;
            match p_type {
                1 => loads.push((p_vaddr, p_offset, p_filesz)),
                2 => dynamic = Some((p_offset, p_filesz)),
                _ => {}
            }
        }
        let image = ElfImage {
            loads: loads.clone(),
            dynsyms: Vec::new(),
            from_program_headers: true,
        };
        // Best-effort instructions-table VA from dynsym (same symbol the
        // native frontend uses); absent symbol -> None, disasm unaffected.
        let instructions_start_va = dynamic
            .and_then(|(off, size)| Self::probe_instructions_va(&mut file, &image, off, size).ok())
            .flatten();
        drop(file);
        Ok(Self {
            path: path.to_path_buf(),
            image,
            instructions_start_va,
        })
    }

    fn read_range(
        file: &mut std::fs::File,
        off: u64,
        len: usize,
    ) -> Result<Vec<u8>, crate::FrontendError> {
        use std::io::{Read, Seek, SeekFrom};
        let mut buf = vec![0u8; len];
        file.seek(SeekFrom::Start(off))?;
        file.read_exact(&mut buf)?;
        Ok(buf)
    }

    fn probe_instructions_va(
        file: &mut std::fs::File,
        image: &ElfImage,
        dyn_off: u64,
        dyn_size: u64,
    ) -> Result<Option<u64>, crate::FrontendError> {
        let dyn_bytes = Self::read_range(file, dyn_off, dyn_size as usize)?;
        let (mut strtab_va, mut symtab_va, mut syment, mut hash_va, mut gnu_hash_va) =
            (None, None, 24u64, None, None);
        let mut pos = 0usize;
        while pos + 16 <= dyn_bytes.len() {
            let tag = i64::from_le_bytes(dyn_bytes[pos..pos + 8].try_into().unwrap());
            let val = u64::from_le_bytes(dyn_bytes[pos + 8..pos + 16].try_into().unwrap());
            match tag {
                5 => strtab_va = Some(val),
                6 => symtab_va = Some(val),
                11 => syment = val,
                4 => hash_va = Some(val),
                0x06FF_FEF5 => gnu_hash_va = Some(val),
                0 => break,
                _ => {}
            }
            pos += 16;
        }
        let (Some(strtab_va), Some(symtab_va)) = (strtab_va, symtab_va) else {
            return Ok(None);
        };
        let strtab_off = va_to_fileoff(image, strtab_va)
            .ok_or_else(|| crate::FrontendError::Invalid("DT_STRTAB outside PT_LOAD".into()))?
            as u64;
        let symtab_off = va_to_fileoff(image, symtab_va)
            .ok_or_else(|| crate::FrontendError::Invalid("DT_SYMTAB outside PT_LOAD".into()))?
            as u64;
        let syment = if syment == 0 { 24 } else { syment } as usize;
        let count: usize = if let Some(hva) = hash_va {
            let hoff = va_to_fileoff(image, hva)
                .ok_or_else(|| crate::FrontendError::Invalid("DT_HASH outside PT_LOAD".into()))?
                as u64;
            let h = Self::read_range(file, hoff, 8)?;
            u32::from_le_bytes(h[4..8].try_into().unwrap()) as usize
        } else if let Some(gva) = gnu_hash_va {
            let goff = va_to_fileoff(image, gva).ok_or_else(|| {
                crate::FrontendError::Invalid("DT_GNU_HASH outside PT_LOAD".into())
            })? as u64;
            let h = Self::read_range(file, goff, 16)?;
            let nbuckets = u32::from_le_bytes(h[0..4].try_into().unwrap()) as usize;
            let symoffset = u32::from_le_bytes(h[4..8].try_into().unwrap()) as usize;
            let bloom = u32::from_le_bytes(h[8..12].try_into().unwrap()) as usize;
            let buckets_at = goff + 16 + (bloom as u64) * 8;
            let chains_at = buckets_at + (nbuckets as u64) * 4;
            let buckets = Self::read_range(file, buckets_at, nbuckets * 4)?;
            let mut max_sym = 0usize;
            for bi in 0..nbuckets {
                let mut idx =
                    u32::from_le_bytes(buckets[bi * 4..bi * 4 + 4].try_into().unwrap()) as usize;
                if idx < symoffset {
                    continue;
                }
                loop {
                    let c = Self::read_range(file, chains_at + ((idx - symoffset) as u64) * 4, 4)?;
                    idx += 1;
                    if u32::from_le_bytes(c.try_into().unwrap()) & 1 == 1 {
                        break;
                    }
                }
                max_sym = max_sym.max(idx);
            }
            max_sym
        } else if strtab_off > symtab_off {
            ((strtab_off - symtab_off) as usize) / syment
        } else {
            0
        };
        if count == 0 || count > 4_000_000 {
            return Ok(None);
        }
        let syms = Self::read_range(file, symtab_off, count * syment)?;
        let strtab = Self::read_range(file, strtab_off, 1 << 20).unwrap_or_default();
        for i in 0..count {
            let at = i * syment;
            let Some(sym) = syms.get(at..at + 24) else {
                break;
            };
            let name_off = u32::from_le_bytes(sym[0..4].try_into().unwrap()) as usize;
            let value = u64::from_le_bytes(sym[8..16].try_into().unwrap());
            let name = strtab
                .get(name_off..)
                .map(|s| {
                    let end = s.iter().position(|b| *b == 0).unwrap_or(s.len());
                    String::from_utf8_lossy(&s[..end]).into_owned()
                })
                .unwrap_or_default();
            if name == "_kDartIsolateSnapshotInstructions" {
                return Ok(Some(value));
            }
        }
        Ok(None)
    }

    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    pub fn instructions_start_va(&self) -> Option<u64> {
        self.instructions_start_va
    }

    pub fn loads(&self) -> &[(u64, u64, u64)] {
        &self.image.loads
    }

    pub fn va_to_offset(&self, va: u64) -> Option<u64> {
        va_to_fileoff(&self.image, va).map(|o| o as u64)
    }

    /// Disassemble `[va, va+size)` by reading exactly that byte range and
    /// closing the file immediately (no lock is held between calls).
    pub fn disassemble_range(
        &self,
        va: u64,
        size: u64,
    ) -> Result<Vec<RawAsmLine>, crate::FrontendError> {
        use capstone::arch::BuildsCapstone as _;
        use std::io::{Read, Seek, SeekFrom};
        if size == 0 {
            return Ok(Vec::new());
        }
        let off = self.va_to_offset(va).ok_or_else(|| {
            crate::FrontendError::Invalid(format!("VA {va:#x} outside PT_LOAD segments"))
        })?;
        // The whole range must lie inside ONE PT_LOAD segment with a
        // contiguous file mapping (v12.1 P0: comparing offsets of the
        // first/last VA rejected every range with size > 1). Segment
        // membership is tested against p_vaddr..p_vaddr+p_filesz, and
        // contiguity via the last VA's file offset.
        let last_va = va.checked_add(size - 1).ok_or_else(|| {
            crate::FrontendError::Invalid(format!("VA range overflow at {va:#x} + {size:#x}"))
        })?;
        let same_segment = self
            .image
            .loads
            .iter()
            .any(|&(p_vaddr, _p_offset, p_filesz)| {
                p_filesz > 0 && va >= p_vaddr && last_va < p_vaddr.saturating_add(p_filesz)
            });
        if !same_segment || self.va_to_offset(last_va) != Some(off + size - 1) {
            return Err(crate::FrontendError::Invalid(format!(
                "range [{va:#x}, {:#x}) crosses or exceeds a PT_LOAD segment",
                va + size
            )));
        }
        let mut code = vec![0u8; size as usize];
        {
            let mut file = std::fs::File::open(&self.path)?;
            file.seek(SeekFrom::Start(off))?;
            file.read_exact(&mut code)?;
        } // handle dropped here — no lock retained
        let cs = capstone::Capstone::new()
            .arm64()
            .mode(capstone::arch::arm64::ArchMode::Arm)
            .build()
            .map_err(|e| crate::FrontendError::Invalid(format!("capstone: {e}")))?;
        let insns = cs
            .disasm_all(&code, va)
            .map_err(|e| crate::FrontendError::Invalid(format!("disasm failed: {e}")))?;
        Ok(insns
            .iter()
            .map(|i| {
                let mut bytes = [0u8; 4];
                let raw = i.bytes();
                bytes[..raw.len().min(4)].copy_from_slice(&raw[..raw.len().min(4)]);
                RawAsmLine {
                    addr: i.address(),
                    bytes,
                    mnemonic: normalize_mnemonic(&i.mnemonic().unwrap_or("").to_ascii_lowercase()),
                    op_str: i.op_str().unwrap_or("").to_owned(),
                }
            })
            .collect())
    }
}

/// Strip a trailing `@<library-id>` suffix from a snapshot name
/// (`_rootRun@5048458` -> `_rootRun`). Dart private-name strings carry the
/// owning library id; Blutter prints names without it and generated
/// corpora (`corpus_dart3.11.json`) follow Blutter, so retaining the
/// suffix breaks name equality in eval/pairing (measured: 68/75 eval
/// mismatches on App2 obf2 `--elf` were suffix-only). Only a suffix of
/// pure ASCII digits after the last `@` is stripped.
fn strip_library_suffix(name: &str) -> String {
    if let Some((head, tail)) = name.rsplit_once('@')
        && !tail.is_empty()
        && tail.bytes().all(|b| b.is_ascii_digit())
    {
        return head.to_owned();
    }
    name.to_owned()
}

fn is_app_uri(uri: &str) -> bool {
    // Mirrors the Blutter frontend's app-library heuristic: SDK libraries
    // (dart:*, package:flutter) are not app code; everything else with a
    // package: or file: scheme counts as app/library code.
    !(uri.starts_with("dart:") || uri.starts_with("package:flutter"))
}

/// Assemble a complete `SnapshotModel` from a native Dart 3.11 AOT
/// `libapp.so`: full cluster alloc+fill decode, instructions-table entry
/// resolution against the ELF `_kDartIsolateSnapshotInstructions` symbol,
/// pool strings, classes, libraries and functions (deduplicated by entry
/// VA, first function in ref order wins; duplicates are counted in
/// warnings). Fails loud on any unsupported cluster or alignment break.
/// Decode precompiled PcDescriptors bytes (VM `PcDescriptors::Iterator`):
/// per entry SLEB128 kind_and_metadata + SLEB128 pc_delta (cumulative).
/// kind_and_metadata bits: kind shift 0..3, try_index+1 at bits 3..13.
pub fn decode_pc_descriptors(data: &[u8]) -> Vec<(u64, i32)> {
    fn read_sleb128(data: &[u8], pos: &mut usize) -> Option<i64> {
        let mut result: i64 = 0;
        let mut shift: u32 = 0;
        loop {
            let b = *data.get(*pos)?;
            *pos += 1;
            if shift < 64 {
                result |= ((b & 0x7F) as i64) << shift;
            }
            shift += 7;
            if b & 0x80 == 0 {
                if shift < 64 && b & 0x40 != 0 {
                    result |= -1i64 << shift;
                }
                return Some(result);
            }
            if shift >= 70 {
                return None;
            }
        }
    }
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut pc_offset: i64 = 0;
    while pos < data.len() {
        let Some(meta) = read_sleb128(data, &mut pos) else {
            break;
        };
        let meta_u = meta as u32;
        let try_index = ((meta_u >> 3) & 0x3FF) as i32 - 1;
        let Some(delta) = read_sleb128(data, &mut pos) else {
            break;
        };
        pc_offset += delta;
        out.push((pc_offset.max(0) as u64, try_index));
    }
    out
}

/// Parallel-decode thread count (Plan v12, Rule 23): `None` keeps the
/// historical CLI behaviour; a GUI passes its bounded worker-pool size so
/// the machine is never saturated by background decode.
pub fn decode_thread_count(max_threads: Option<usize>) -> usize {
    match max_threads {
        Some(n) => n.clamp(1, 64),
        None => std::thread::available_parallelism()
            .map(|v| v.get())
            .unwrap_or(4)
            .clamp(1, 16),
    }
}

pub fn assemble_snapshot_model(bytes: &[u8], elf: &ElfImage) -> Result<SnapshotModel, String> {
    assemble_snapshot_model_with_threads(bytes, elf, None)
}

/// [`assemble_snapshot_model`] with an optional cap on decode threads
/// (GUI worker pools pass `(cpus - 2).clamp(1, 8)`; `None` = CLI default).
pub fn assemble_snapshot_model_with_threads(
    bytes: &[u8],
    elf: &ElfImage,
    max_threads: Option<usize>,
) -> Result<SnapshotModel, String> {
    use fruitter_core::ids::{ClassId, FieldId, FuncId, LibraryId, PoolIdx};
    use fruitter_core::snapshot::{ClassInfo, FunctionInfo, Library, PoolEntry};
    use std::collections::BTreeSet;

    let timing = std::env::var_os("FRUITTER_TIMING").is_some();
    let t_start = std::time::Instant::now();
    macro_rules! tmark {
        ($label:expr) => {
            if timing {
                eprintln!("[timing] {}: {:?}", $label, t_start.elapsed());
            }
        };
    }
    let headers = probe_snapshot_headers(bytes)?;
    let walk = walk_alloc(bytes, 1)?;
    tmark!("headers+walk_alloc");
    let inv = &walk.inventory;
    let decoded = decode_snapshot(bytes)?;
    tmark!("decode_snapshot blob1");
    // VM snapshot blob (index 0): its objects are the isolate blob's base
    // objects (same ref numbering), so its decoded strings resolve base
    // refs (symbol names, predefined class names, pool base entries).
    // Best-effort: failure leaves base refs unresolved with a warning.
    let mut vm_decode_warning: Option<String> = None;
    let vm_decoded: Option<DecodedSnapshot> = match decode_snapshot_blob(bytes, 0) {
        Ok(vm) => Some(vm),
        Err(e) => {
            vm_decode_warning = Some(format!(
                "VM snapshot blob decode failed (base refs unresolved): {e}"
            ));
            None
        }
    };
    let vm_strings: std::collections::BTreeMap<u64, String> = vm_decoded
        .as_ref()
        .map(|vm| vm.strings.clone())
        .unwrap_or_default();
    // VM (base-object) class ref -> name, for FunctionType type refs that
    // point into the base range (Phase P).
    let vm_class_name_by_ref: std::collections::HashMap<u64, String> = vm_decoded
        .as_ref()
        .map(|vm| {
            vm.classes
                .iter()
                .filter_map(|c| {
                    vm.strings
                        .get(&c.name_ref)
                        .map(|n| (c.ref_id, strip_library_suffix(n)))
                })
                .collect()
        })
        .unwrap_or_default();
    tmark!("decode_snapshot blob0 (vm)");
    let table = probe_instructions_table(
        bytes,
        &headers,
        inv.instructions_table_len,
        walk.instruction_table_data_offset,
    )?;
    tmark!("instructions_table");
    let (instr_va, instr_size) = instructions_start_va(elf)?;
    let entry_va = |code_index: u64| -> Option<u64> {
        let idx = usize::try_from(code_index.checked_sub(1)?).ok()?;
        table.pc_offsets.get(idx).map(|pc| instr_va + *pc as u64)
    };
    // Entry sizes from consecutive table offsets (monotonic by index).
    let entry_size = |code_index: u64| -> u64 {
        let idx = usize::try_from(code_index.saturating_sub(1)).unwrap_or(usize::MAX);
        match (table.pc_offsets.get(idx), table.pc_offsets.get(idx + 1)) {
            (Some(a), Some(b)) => u64::from(b.saturating_sub(*a)),
            _ => 0,
        }
    };
    // Native instruction decoding (capstone, ARM64 only): instruction
    // bodies from the ELF text payload at each entry VA.
    use capstone::arch::BuildsCapstone as _;
    let cs = capstone::Capstone::new()
        .arm64()
        .mode(capstone::arch::arm64::ArchMode::Arm)
        .build()
        .ok();

    let mut model = SnapshotModel {
        source: SnapshotSource::NativeElfStub,
        ..Default::default()
    };
    if let Some(first) = headers.first() {
        model.dart_version = Some(first.dart_version.clone());
        if first.features.contains("compressed-pointers")
            && !first.features.contains("no-compressed-pointers")
        {
            model.pointer_mode = PointerMode::Compressed32 {
                heap_base_reg: "X28".to_owned(),
            };
        } else if first.features.contains("no-compressed-pointers") {
            model.pointer_mode = PointerMode::Uncompressed64;
        }
    }
    if elf.from_program_headers {
        model.warnings.push(
            "ELF parsed via PT_LOAD/PT_DYNAMIC program-header fallback \
             (goblin/section headers unavailable); dynsyms recovered via \
             DT_HASH/DT_GNU_HASH without section headers"
                .to_owned(),
        );
    }
    for h in &headers {
        model.warnings.push(format!(
            "snapshot blob @{:#x} size_field={} version={} dart={} features={:?}",
            h.offset, h.size_field, h.version, h.dart_version, h.features
        ));
    }
    model.warnings.push(format!(
        "cluster inventory complete: {} clusters, {} objects (base {}), Code={} Function={} Class={} String={}",
        inv.num_clusters,
        inv.total_walked,
        inv.num_base_objects,
        inv.count_for(18),
        inv.count_for(7),
        inv.count_for(5),
        inv.count_for(93),
    ));
    // Phase P: dispatch table coverage warning.
    if let Some(e) = &decoded.dispatch_error {
        model.warnings.push(format!("dispatch table: {e}"));
    } else if !decoded.dispatch_table.is_empty() {
        let resolved = decoded
            .dispatch_table
            .iter()
            .filter(|&&ci| ci != u64::MAX && entry_va(ci + 1).is_some())
            .count();
        let non_null = decoded
            .dispatch_table
            .iter()
            .filter(|&&ci| ci != u64::MAX)
            .count();
        model.warnings.push(format!(
            "dispatch table: {} entries ({} non-null, {} resolving to known code VAs, first_code_id={})",
            decoded.dispatch_table.len(),
            non_null,
            resolved,
            decoded.dispatch_first_code_id
        ));
        model.dispatch_table = decoded.dispatch_table.clone();
        model.dispatch_first_code_id = decoded.dispatch_first_code_id;
    }
    model.warnings.push(format!(
        "fill decode complete: {} clusters consumed, end @{:#x} (blob end {:#x}), {} bad refs, {} strings, {} pool entries",
        decoded.clusters_consumed,
        decoded.fill_end,
        decoded.blob_end,
        decoded.bad_refs,
        decoded.strings.len(),
        decoded.pool.len(),
    ));
    model.warnings.push(format!(
        "instructions: _kDartIsolateSnapshotInstructions VA={instr_va:#x} size={instr_size} table_len={} distinct_pc={}",
        table.length, table.distinct_pc_offsets
    ));

    if let Some(w) = &vm_decode_warning {
        model.warnings.push(w.clone());
    } else {
        model.warnings.push(format!(
            "VM snapshot blob decoded: {} base strings resolved",
            vm_strings.len()
        ));
    }
    let str_of = |r: u64| {
        decoded
            .strings
            .get(&r)
            .cloned()
            .or_else(|| vm_strings.get(&r).cloned())
    };

    // Libraries: LibraryId assigned in ref order (BTreeMap iteration).
    let mut lib_id_of_ref: std::collections::HashMap<u64, LibraryId> =
        std::collections::HashMap::new();
    for (idx, (lref, (_name_ref, url_ref))) in decoded.libraries.iter().enumerate() {
        let uri = str_of(*url_ref).unwrap_or_default();
        let id = LibraryId::new(idx as u32);
        lib_id_of_ref.insert(*lref, id);
        model.libraries.insert(
            id,
            Library {
                id,
                source_file: uri.clone(),
                is_app: is_app_uri(&uri),
                uri,
            },
        );
    }
    let lib_uri_of_ref = |r: u64| -> String {
        decoded
            .libraries
            .get(&r)
            .and_then(|(_, url_ref)| str_of(*url_ref))
            .unwrap_or_default()
    };

    // Classes keyed by VM cid; predefined classes whose names live in the
    // VM snapshot base objects cannot be resolved from the isolate blob.
    let mut class_by_ref: std::collections::HashMap<u64, &RawClass> =
        std::collections::HashMap::new();
    let mut unresolved_names: usize = 0;
    for c in &decoded.classes {
        class_by_ref.insert(c.ref_id, c);
        let name = match str_of(c.name_ref) {
            Some(n) => strip_library_suffix(&n),
            None => {
                unresolved_names += 1;
                format!("<predefined:{}>", c.cid)
            }
        };
        let cid = ClassId::new(c.cid);
        model.classes.insert(
            cid,
            ClassInfo {
                id: cid,
                name,
                library_uri: lib_uri_of_ref(c.library_ref),
                super_name: None,
                interfaces: Vec::new(),
                mixins: Vec::new(),
                size: c.instance_size_words.map(|w| (w.max(0) as u64) * 4),
                source_file: decoded
                    .scripts
                    .get(&c.script_ref)
                    .and_then(|u| str_of(*u))
                    .unwrap_or_default(),
                fields: BTreeSet::new(),
                function_ids: BTreeSet::new(),
            },
        );
    }
    if unresolved_names > 0 {
        model.warnings.push(format!(
            "{unresolved_names} predefined class names unresolved (VM base objects, not in isolate blob)"
        ));
    }

    // Fields -> owning class (owner_ref is a Class/PatchClass ref).
    let mut class_ref_by_cid: std::collections::HashMap<u64, u64> =
        std::collections::HashMap::new();
    for c in &decoded.classes {
        class_ref_by_cid.entry(c.cid).or_insert(c.ref_id);
    }
    for (_fref, _name_ref, owner_ref, off_ref, _kind_bits) in &decoded.fields {
        if let Some(owner) = class_by_ref.get(owner_ref)
            && let Some(info) = model.classes.get_mut(&ClassId::new(owner.cid))
        {
            let byte_off = decoded.mints.get(off_ref).copied().unwrap_or(-1);
            if byte_off >= 0 {
                info.fields.insert(FieldId::new(
                    (owner.cid << 32) | (byte_off as u64 & 0xFFFF_FFFF),
                ));
            }
        }
    }
    // Phase P field catalog: full Field metadata (name, owner, offset,
    // kind_bits) for type inference and field display.
    {
        let mut catalog: Vec<fruitter_core::snapshot::FieldCatalogEntry> = Vec::new();
        for (_fref, name_ref, owner_ref, off_ref, kind_bits) in &decoded.fields {
            let Some(name) = str_of(*name_ref) else {
                continue;
            };
            let host_offset = decoded.mints.get(off_ref).copied().unwrap_or(-1);
            catalog.push(fruitter_core::snapshot::FieldCatalogEntry {
                name: strip_library_suffix(&name),
                owner_class_id: class_by_ref.get(owner_ref).map(|c| ClassId::new(c.cid)),
                host_offset,
                kind_bits: *kind_bits,
            });
        }
        catalog.sort_by(|a, b| {
            (a.owner_class_id, a.host_offset, &a.name).cmp(&(
                b.owner_class_id,
                b.host_offset,
                &b.name,
            ))
        });
        model.field_catalog = catalog;
    }

    // ObjectPool entries by byte offset (entry_index * 8), built before
    // the function loop so PP-load merging can resolve entry kinds.
    let func_by_ref: std::collections::HashMap<u64, &RawFunction> =
        decoded.functions.iter().map(|f| (f.ref_id, f)).collect();
    // Field objects by ref (name resolved through the string tables):
    // pool slots pointing at a Field become FieldRef entries so PP loads
    // of static fields get a statement form in `pp_load_text`.
    let field_name_by_ref: std::collections::HashMap<u64, String> = decoded
        .fields
        .iter()
        .filter_map(|(fref, name_ref, _, _, _)| {
            str_of(*name_ref).map(|n| (*fref, strip_library_suffix(&n)))
        })
        .collect();
    // Ref -> cluster cid (from the alloc walk): instance refs of
    // allocated classes (cid >= 175) resolve to their class, so PP loads
    // of singleton/class objects get the `Instance_<Class>` form.
    let mut cid_of_ref: std::collections::HashMap<u64, u32> = std::collections::HashMap::new();
    for cl in &walk.order {
        for k in 0..cl.count {
            cid_of_ref.insert(cl.start_ref + k, cl.cid);
        }
    }
    let mut pool_by_offset: std::collections::HashMap<u32, PoolEntry> =
        std::collections::HashMap::new();
    for (j, slot) in decoded.pool.iter().enumerate() {
        let entry = match slot {
            PoolSlot::Ref(r) => {
                if let Some(name_ref) = decoded.call_site_name_refs.get(r) {
                    PoolEntry::UnlinkedCall {
                        selector: decoded
                            .strings
                            .get(name_ref)
                            .cloned()
                            .or_else(|| vm_strings.get(name_ref).cloned())
                            .unwrap_or_default(),
                        args_desc: None,
                    }
                } else if let Some(text) = decoded.strings.get(r).or_else(|| vm_strings.get(r)) {
                    PoolEntry::String(text.clone())
                } else if let Some(bits) = decoded.doubles.get(r) {
                    PoolEntry::Double(*bits)
                } else if let Some(c) = class_by_ref.get(r) {
                    PoolEntry::ClassRef(
                        model
                            .classes
                            .get(&ClassId::new(c.cid))
                            .map(|i| i.name.clone())
                            .unwrap_or_default(),
                    )
                } else if let Some(name) = cid_of_ref
                    .get(r)
                    .filter(|cid| **cid >= 175)
                    .and_then(|cid| model.classes.get(&ClassId::new(*cid as u64)))
                    .map(|i| i.name.clone())
                {
                    PoolEntry::ClassRef(name)
                } else if let Some(f) = func_by_ref.get(r) {
                    PoolEntry::FunctionRef {
                        name: strip_library_suffix(
                            &decoded
                                .strings
                                .get(&f.name_ref)
                                .cloned()
                                .or_else(|| vm_strings.get(&f.name_ref).cloned())
                                .unwrap_or_default(),
                        ),
                        addr: entry_va(f.code_index).unwrap_or(0),
                    }
                } else if let Some(name) = field_name_by_ref.get(r) {
                    PoolEntry::FieldRef(name.clone())
                } else {
                    PoolEntry::Unknown(format!("ref:{r}"))
                }
            }
            PoolSlot::Immediate(v) => {
                if *v >= i32::MIN as i64 && *v <= i32::MAX as i64 {
                    PoolEntry::Smi(*v)
                } else {
                    PoolEntry::Mint(*v)
                }
            }
            PoolSlot::Native => PoolEntry::Unknown("native-function".to_owned()),
            PoolSlot::Reset(b) => PoolEntry::Unknown(format!("reset:{b}")),
        };
        // PP-relative offsets count from the pool header: entry 0 sits
        // at pp+0x10 (16-byte header: tags + length), matching both the
        // instruction immediates and Blutter's pp.txt numbering.
        pool_by_offset.insert(0x10u32.wrapping_add((j as u32).wrapping_mul(8)), entry);
    }

    // Direct-call names by entry VA (`<Class>::<name>`, snapshot-derived
    // and `@<libraryId>`-stripped) for Blutter-style call statements.
    let mut call_names: std::collections::HashMap<u64, String> = std::collections::HashMap::new();
    for f in &decoded.functions {
        let Some(va) = entry_va(f.code_index) else {
            continue;
        };
        let name = strip_library_suffix(&str_of(f.name_ref).unwrap_or_default());
        // Getter/setter snapshot names carry a `get:`/`set:` prefix;
        // Blutter call statements and corpora use the bare name
        // (`runtimeType`, not `get:runtimeType`).
        let tail = name
            .strip_prefix("get:")
            .or_else(|| name.strip_prefix("set:"))
            .unwrap_or(&name)
            .to_owned();
        if !simple_call_name(&tail) {
            continue;
        }
        let class_name = class_by_ref
            .get(&f.owner_ref)
            .and_then(|c| {
                model
                    .classes
                    .get(&ClassId::new(c.cid))
                    .map(|i| i.name.clone())
            })
            .unwrap_or_default();
        let full = if !class_name.is_empty()
            && class_name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '$' | '<' | '>'))
        {
            format!("{class_name}::{tail}")
        } else if decoded.libraries.contains_key(&f.owner_ref) {
            // Top-level function: Blutter note shape `[<library>] ::<name>`
            // (the `::` makes the classifier produce a Static call).
            let uri = lib_uri_of_ref(f.owner_ref);
            if uri.is_empty() {
                tail
            } else {
                format!("[{uri}] ::{tail}")
            }
        } else {
            tail
        };
        call_names.entry(va).or_insert(full);
    }

    // Functions deduplicated by entry VA (first in ref order wins).
    if cs.is_none() {
        model
            .warnings
            .push("capstone ARM64 engine unavailable; instructions not decoded".to_owned());
    }
    // Recognize generated stubs (table entries not referenced by any
    // Function object) by body pattern, for call-site rewriting.
    let referenced_vas: std::collections::BTreeSet<u64> = decoded
        .functions
        .iter()
        .filter_map(|f| entry_va(f.code_index))
        .collect();
    let mut stub_kinds: std::collections::HashMap<u64, StubKind> = std::collections::HashMap::new();
    if cs.is_some() {
        // Candidate stub entries first (cheap), then parallel disasm.
        let mut candidates: Vec<(u64, usize, usize)> = Vec::new();
        for (idx, pc) in table.pc_offsets.iter().enumerate() {
            let va = instr_va + *pc as u64;
            if referenced_vas.contains(&va) {
                continue;
            }
            let end_va = table
                .pc_offsets
                .get(idx + 1)
                .map(|n| instr_va + *n as u64)
                .unwrap_or(instr_va + instr_size);
            let size = end_va.saturating_sub(va).min(192);
            if size < 8 {
                continue;
            }
            let Some(off) = va_to_fileoff(elf, va) else {
                continue;
            };
            if bytes.get(off..off + size as usize).is_none() {
                continue;
            }
            candidates.push((va, off, size as usize));
        }
        let mut found: Vec<(u64, StubKind)> = Vec::new();
        let nthreads = decode_thread_count(max_threads);
        let chunk = (candidates.len() + nthreads - 1) / nthreads.max(1);
        if chunk > 0 {
            std::thread::scope(|scope| {
                let mut handles = Vec::new();
                for part in candidates.chunks(chunk) {
                    let bytes_ref = bytes;
                    handles.push(scope.spawn(move || {
                        let Ok(cs) = capstone::Capstone::new()
                            .arm64()
                            .mode(capstone::arch::arm64::ArchMode::Arm)
                            .build()
                        else {
                            return Vec::new();
                        };
                        let mut out = Vec::new();
                        for &(va, off, size) in part {
                            let Some(code) = bytes_ref.get(off..off + size) else {
                                continue;
                            };
                            if let Ok(insns) = cs.disasm_all(code, va) {
                                let texts: Vec<String> = insns
                                    .iter()
                                    .take(24)
                                    .map(|i| {
                                        let m = normalize_mnemonic(
                                            &i.mnemonic().unwrap_or("").to_ascii_lowercase(),
                                        );
                                        let ops = i.op_str().unwrap_or("");
                                        if ops.is_empty() {
                                            m
                                        } else {
                                            format!("{m} {ops}")
                                        }
                                    })
                                    .collect();
                                if let Some(kind) = stub_kind(&texts) {
                                    out.push((va, kind));
                                }
                            }
                        }
                        out
                    }));
                }
                for h in handles {
                    if let Ok(mut v) = h.join() {
                        found.append(&mut v);
                    }
                }
            });
        }
        for (va, kind) in found {
            stub_kinds.insert(va, kind);
        }
    }
    // Parallel pre-decode (Phase S follow-up): capstone decode + statement
    // rewriting per function is independent; chunk it over std threads
    // (each thread builds its own Capstone handle) and collect by index,
    // so the serial assembly loop below stays byte-identical. This was
    // the dominant serial cost on the 155k-function 3.6.2 dump.
    let dispatch_info = DispatchInfo {
        table: &decoded.dispatch_table,
        names: &call_names,
        va_of: &entry_va,
    };
    let dispatch_ref: Option<&DispatchInfo> = if decoded.dispatch_table.is_empty() {
        None
    } else {
        Some(&dispatch_info)
    };
    // Chunked assembly (Phase W memory): predecode + assemble 8192
    // functions at a time so the predecoded instruction set never
    // coexists at full size with the decoded snapshot and the growing
    // model. Results are identical (per-index collection within chunk).
    let (mut gdt_total, mut gdt_resolved) = (0usize, 0usize);
    let mut total_insns: usize = 0;
    let mut truncated_funcs: usize = 0;
    let func_refs: BTreeSet<u64> = decoded.functions.iter().map(|f| f.ref_id).collect();
    let mut coded: usize = 0;
    let mut dup_va: usize = 0;
    let mut func_offset = 0usize;
    for chunk_funcs in decoded.functions.chunks(8192) {
        let mut predecoded: Vec<Option<(Vec<fruitter_core::lir::LirInstruction>, bool)>> = if cs
            .is_none()
        {
            vec![None; chunk_funcs.len()]
        } else {
            let n = chunk_funcs.len();
            let mut results: Vec<Option<(Vec<fruitter_core::lir::LirInstruction>, bool)>> =
                vec![None; n];
            let nthreads = decode_thread_count(max_threads);
            let chunk = (n + nthreads - 1) / nthreads.max(1);
            if chunk > 0 {
                std::thread::scope(|scope| {
                    let mut handles = Vec::new();
                    for (res_chunk, func_chunk) in
                        results.chunks_mut(chunk).zip(chunk_funcs.chunks(chunk))
                    {
                        let pool_ref = &pool_by_offset;
                        let stub_ref = &stub_kinds;
                        let names_ref = &call_names;
                        let bytes_ref = bytes;
                        let elf_ref = elf;
                        handles.push(scope.spawn(move || {
                            let Ok(cs) = capstone::Capstone::new()
                                .arm64()
                                .mode(capstone::arch::arm64::ArchMode::Arm)
                                .build()
                            else {
                                return;
                            };
                            for (slot, f) in res_chunk.iter_mut().zip(func_chunk.iter()) {
                                let Some(va) = entry_va(f.code_index) else {
                                    continue;
                                };
                                if f.code_index == 0 {
                                    continue;
                                }
                                let size0 = entry_size(f.code_index);
                                let size = if size0 == 0 {
                                    (instr_va + instr_size).saturating_sub(va)
                                } else {
                                    size0.min((instr_va + instr_size).saturating_sub(va))
                                };
                                let (insns, skipped) =
                                    decode_function_instructions(&cs, bytes_ref, elf_ref, va, size);
                                let insns = merge_pp_loads(insns, pool_ref);
                                let insns = rewrite_unlinked_calls(insns, pool_ref, dispatch_ref);
                                let insns = collapse_load_class_id(insns);
                                let insns = collapse_array_store_wb(insns);
                                let insns = drop_write_barrier_checks(insns);
                                let insns = rewrite_stub_calls(insns, stub_ref);
                                let insns = rewrite_direct_call_names(insns, names_ref);
                                *slot = Some((insns, skipped));
                            }
                        }));
                    }
                    for h in handles {
                        let _ = h.join();
                    }
                });
            }
            results
        };
        // GDT per-site resolution coverage (Phase R): accumulate per chunk.
        for item in predecoded.iter().flatten() {
            for ins in &item.0 {
                if ins.asm_lines().iter().any(|a| a == "DispatchTableCall") {
                    gdt_total += 1;
                    if ins.asm_lines().iter().any(|a| a.starts_with("GDT@")) {
                        gdt_resolved += 1;
                    }
                }
            }
        }
        for (local_idx, f) in chunk_funcs.iter().enumerate() {
            let func_idx = func_offset + local_idx;
            let _ = func_idx;
            let Some(va) = entry_va(f.code_index) else {
                continue;
            };
            if f.code_index == 0 {
                continue;
            }
            coded += 1;
            let id = FuncId::new(va);
            if model.functions.contains_key(&id) {
                dup_va += 1;
                continue;
            }
            let owner_class = class_by_ref.get(&f.owner_ref);
            let (class_name, class_id, library_uri) = match owner_class {
                Some(c) => {
                    let cn = model
                        .classes
                        .get(&ClassId::new(c.cid))
                        .map(|i| i.name.clone())
                        .unwrap_or_default();
                    (cn, Some(ClassId::new(c.cid)), lib_uri_of_ref(c.library_ref))
                }
                None if decoded.libraries.contains_key(&f.owner_ref) => {
                    (String::new(), None, lib_uri_of_ref(f.owner_ref))
                }
                None => (String::new(), None, String::new()),
            };
            let mut info = FunctionInfo::new(va);
            info.raw_name = strip_library_suffix(&str_of(f.name_ref).unwrap_or_default());
            info.class_name = class_name;
            info.class_id = class_id;
            info.library_uri = library_uri.clone();
            info.source_file = owner_class
                .and_then(|c| decoded.scripts.get(&c.script_ref))
                .and_then(|u| str_of(*u))
                .unwrap_or_default();
            info.size = entry_size(f.code_index);
            info.is_closure = func_refs.contains(&f.owner_ref);
            info.is_stub = false;
            // Phase P metadata: FunctionType signature, exception handlers,
            // closure parent linkage.
            let vm_ft = vm_decoded
                .as_ref()
                .and_then(|vm| vm.function_types.get(&f.signature_ref));
            if let Some(ft) = decoded.function_types.get(&f.signature_ref).or(vm_ft) {
                let packed = ft.packed_parameter_counts;
                let type_name = |r: u64| -> Option<String> {
                    if let Some(c) = class_by_ref.get(&r) {
                        return model
                            .classes
                            .get(&ClassId::new(c.cid))
                            .map(|i| i.name.clone());
                    }
                    if let Some(n) = vm_class_name_by_ref.get(&r) {
                        return Some(n.clone());
                    }
                    // Type object (cid 49): class id in flags bits 3..23.
                    let flags = decoded
                        .types
                        .get(&r)
                        .or_else(|| vm_decoded.as_ref().and_then(|vm| vm.types.get(&r)))?;
                    let cid = (flags >> 3) & 0xFFFFF;
                    if cid == 0 {
                        return None;
                    }
                    model
                        .classes
                        .get(&ClassId::new(cid))
                        .map(|i| i.name.clone())
                };
                let arr_of = |r: u64| -> Option<&Vec<u64>> {
                    decoded
                        .arrays
                        .get(&r)
                        .or_else(|| vm_decoded.as_ref().and_then(|vm| vm.arrays.get(&r)))
                };
                let param_names: Vec<String> = arr_of(ft.refs[5])
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|r| str_of(*r))
                            .map(|s| strip_library_suffix(&s))
                            .collect()
                    })
                    .unwrap_or_default();
                let param_type_names: Vec<String> = arr_of(ft.refs[4])
                    .map(|arr| arr.iter().filter_map(|r| type_name(*r)).collect())
                    .unwrap_or_default();
                info.signature = Some(fruitter_core::snapshot::FunctionSignature {
                    num_fixed_params: (packed >> 2) & 0x3FFF,
                    num_optional_params: (packed >> 16) & 0x3FFF,
                    has_named_params: (packed >> 1) & 1 == 1,
                    num_implicit_params: packed & 1,
                    param_names,
                    param_type_names,
                    result_type_name: type_name(ft.refs[3]),
                });
            }
            if let Some(code_start) = walk.order.iter().find(|c| c.cid == 18).map(|c| c.start_ref)
                && let Some(code_ref) = code_start.checked_add(f.code_index - 1)
                && let Some(eh_ref) = decoded.code_exception_handlers.get(&code_ref)
                && let Some(entries) = decoded.exception_handlers.get(eh_ref)
            {
                info.exception_handlers = entries
                    .iter()
                    .map(|e| fruitter_core::snapshot::ExceptionHandlerEntry {
                        handler_pc_offset: e.handler_pc_offset as u64,
                        outer_try_index: e.outer_try_index,
                        needs_stacktrace: e.needs_stacktrace,
                        has_catch_all: e.has_catch_all,
                        is_generated: e.is_generated,
                    })
                    .collect();
            }
            // Phase Q try ranges: PcDescriptors entries (pc_offset, try_index)
            // joined with ExceptionHandlers[try_index] for handler/outer.
            {
                let code_ref = walk
                    .order
                    .iter()
                    .find(|c| c.cid == 18)
                    .and_then(|c| c.start_ref.checked_add(f.code_index - 1));
                if let Some(code_ref) = code_ref
                    && let Some(pd_ref) = decoded.code_pc_descriptors.get(&code_ref)
                    && let Some(pd_bytes) = decoded.pc_descriptors.get(pd_ref)
                {
                    let descs = decode_pc_descriptors(pd_bytes);
                    let mut by_try: std::collections::BTreeMap<i32, Vec<u64>> =
                        std::collections::BTreeMap::new();
                    for (pc, t) in &descs {
                        if *t >= 0 {
                            by_try.entry(*t).or_default().push(*pc);
                        }
                    }
                    for (t, pcs) in by_try {
                        let start = *pcs.iter().min().unwrap();
                        let last = *pcs.iter().max().unwrap();
                        let end = descs
                            .iter()
                            .map(|(pc, _)| *pc)
                            .filter(|pc| *pc > last)
                            .min()
                            .unwrap_or(info.size);
                        let (handler_pc, outer) = info
                            .exception_handlers
                            .get(t as usize)
                            .map(|e| (e.handler_pc_offset, e.outer_try_index))
                            .unwrap_or((0, -1));
                        info.try_ranges.push(fruitter_core::snapshot::TryRange {
                            try_index: t,
                            start_pc_offset: start,
                            end_pc_offset: end,
                            handler_pc_offset: handler_pc,
                            outer_try_index: outer,
                        });
                    }
                    info.try_ranges
                        .sort_by_key(|r| (r.start_pc_offset, r.try_index));
                }
            }
            if let Some((parent_ref, _closure_ref)) = decoded.closure_data.get(&f.data_ref)
                && let Some(parent) = func_by_ref.get(parent_ref)
            {
                info.closure_parent_addr = entry_va(parent.code_index);
            }
            if cs.is_some() {
                let Some((mut insns, skipped)) = predecoded[local_idx].take() else {
                    model.functions.insert(id, info);
                    continue;
                };
                if skipped {
                    truncated_funcs += 1;
                }
                total_insns += insns.len();
                info.pool_refs = insns.iter().flat_map(|i| i.pool_refs()).collect();
                for ins in &insns {
                    if let fruitter_core::lir::LirOp::Call(c) = &ins.op
                        && !c.selector.is_empty()
                    {
                        info.selector_calls.insert(c.selector.to_string());
                    }
                    // Blutter-style selector anchor from asm notes
                    // (`bl #addr ; [pkg] Class::method`): the `::tail` is a
                    // selector even when the call op's own selector field is
                    // unreliable (e.g. names starting with `r`).
                    for asm_line in ins.asm_lines() {
                        if let Some(pos) = asm_line.find("::") {
                            let tail = asm_line[pos + 2..]
                                .split([' ', '(', ','].as_slice())
                                .next()
                                .unwrap_or("");
                            if simple_call_name(tail) {
                                info.selector_calls.insert(tail.to_owned());
                            }
                        }
                    }
                }
                // Phase W memory: free asm raw lines that are no longer
                // needed after pool_refs/selector_calls extraction above,
                // keeping SetupParameters shuffles and annotation markers
                // downstream passes still match on (`asm_must_keep`).
                for ins in &mut insns {
                    if !asm_must_keep(ins) {
                        ins.clear_asm();
                    }
                }
                info.instructions = insns;
            }
            model.functions.insert(id, info);
        }
        func_offset += chunk_funcs.len();
    }
    tmark!("predecode parallel");
    // Link coded functions into their owner classes.
    for fun in model.functions.values() {
        if let Some(cid) = fun.class_id
            && let Some(info) = model.classes.get_mut(&cid)
        {
            info.function_ids.insert(fun.id);
        }
    }
    tmark!("function assembly loop");
    model.warnings.push(format!(
        "functions: {} Function objects, {} coded, {} distinct entry VAs ({} duplicate-VA functions folded), {} without code",
        decoded.functions.len(),
        coded,
        model.functions.len(),
        dup_va,
        decoded.functions.len() - coded,
    ));
    // DWARF mode (first_entry_with_code > 0): entries before it are
    // discarded Code objects (real Dart functions whose Code/Function
    // objects were stripped from the snapshot; their machine code and
    // table boundaries remain). Synthesize anonymous FunctionInfo for
    // them (except recognized stubs), recovering their logic.
    if table.first_entry_with_code > 0 {
        let (mut synth, mut synth_insns) = (0usize, 0usize);
        if cs.is_some() {
            // Phase W: parallel DWARF synthesis (chunked std threads,
            // per-thread Capstone, results collected by index).
            let mut candidates: Vec<(u64, u64)> = Vec::new();
            for (idx, pc) in table
                .pc_offsets
                .iter()
                .enumerate()
                .take(table.first_entry_with_code as usize)
            {
                let va = instr_va + *pc as u64;
                if model.functions.contains_key(&FuncId::new(va)) || stub_kinds.contains_key(&va) {
                    continue;
                }
                let size =
                    entry_size(idx as u64 + 1).min((instr_va + instr_size).saturating_sub(va));
                if size < 4 {
                    continue;
                }
                candidates.push((va, size));
            }
            let mut results: Vec<Option<(Vec<fruitter_core::lir::LirInstruction>, bool)>> =
                vec![None; candidates.len()];
            let nthreads = decode_thread_count(max_threads);
            let chunk = (candidates.len() + nthreads - 1) / nthreads.max(1);
            if chunk > 0 {
                std::thread::scope(|scope| {
                    let mut handles = Vec::new();
                    for (res_chunk, cand_chunk) in
                        results.chunks_mut(chunk).zip(candidates.chunks(chunk))
                    {
                        let pool_ref = &pool_by_offset;
                        let stub_ref = &stub_kinds;
                        let dispatch_ref = Some(&dispatch_info);
                        let names_ref = &call_names;
                        handles.push(scope.spawn(move || {
                            let Ok(cs) = capstone::Capstone::new()
                                .arm64()
                                .mode(capstone::arch::arm64::ArchMode::Arm)
                                .build()
                            else {
                                return;
                            };
                            for (slot, &(va, size)) in res_chunk.iter_mut().zip(cand_chunk.iter()) {
                                let (insns, skipped) =
                                    decode_function_instructions(&cs, bytes, elf, va, size);
                                if insns.is_empty() {
                                    continue;
                                }
                                let insns = merge_pp_loads(insns, pool_ref);
                                let insns = rewrite_unlinked_calls(insns, pool_ref, dispatch_ref);
                                let insns = collapse_load_class_id(insns);
                                let insns = collapse_array_store_wb(insns);
                                let insns = drop_write_barrier_checks(insns);
                                let insns = rewrite_stub_calls(insns, stub_ref);
                                let insns = rewrite_direct_call_names(insns, names_ref);
                                *slot = Some((insns, skipped));
                            }
                        }));
                    }
                    for h in handles {
                        let _ = h.join();
                    }
                });
            }
            for item in results.iter().flatten() {
                for ins in &item.0 {
                    if ins.asm_lines().iter().any(|a| a == "DispatchTableCall") {
                        gdt_total += 1;
                        if ins.asm_lines().iter().any(|a| a.starts_with("GDT@")) {
                            gdt_resolved += 1;
                        }
                    }
                }
            }
            for ((va, size), decoded) in candidates.into_iter().zip(results) {
                let Some((mut insns, skipped)) = decoded else {
                    continue;
                };
                if skipped {
                    truncated_funcs += 1;
                }
                total_insns += insns.len();
                synth_insns += insns.len();
                let mut info = FunctionInfo::new(va);
                info.raw_name = format!("sub_{va:x}");
                info.size = size;
                info.pool_refs = insns.iter().flat_map(|i| i.pool_refs()).collect();
                for ins in &insns {
                    if let fruitter_core::lir::LirOp::Call(c) = &ins.op
                        && !c.selector.is_empty()
                    {
                        info.selector_calls.insert(c.selector.to_string());
                    }
                    for asm_line in ins.asm_lines() {
                        if let Some(pos) = asm_line.find("::") {
                            let tail = asm_line[pos + 2..]
                                .split([' ', '(', ','].as_slice())
                                .next()
                                .unwrap_or("");
                            if simple_call_name(tail) {
                                info.selector_calls.insert(tail.to_owned());
                            }
                        }
                    }
                }
                for ins in &mut insns {
                    if !asm_must_keep(ins) {
                        ins.clear_asm();
                    }
                }
                info.instructions = insns;
                model.functions.insert(FuncId::new(va), info);
                synth += 1;
            }
        }
        tmark!("dwarf synthesis");
        model.warnings.push(format!(
            "dwarf-discarded synthesis: {synth} anonymous functions recovered from entries [0, {}) ({synth_insns} instructions)",
            table.first_entry_with_code
        ));
    }
    if gdt_total > 0 {
        model.warnings.push(format!(
            "GDT dispatch sites: {gdt_resolved}/{gdt_total} resolved to candidate target sets"
        ));
    }
    model.warnings.push(format!(
        "native decode: {total_insns} instructions across {} functions ({truncated_funcs} functions with skipped/undecodable words)",
        model.functions.len()
    ));

    // Pool by ObjectPool entry index (PoolIdx = byte offset, matching the
    // [pp+0x...] offsets in instruction text and Blutter's pp.txt), plus
    // supplementary string entries keyed in the reserved 0x4000_0000 range
    // (below the Blutter frontend's 0x8000_0000 synthetic range).
    let mut type_of_ref: std::collections::HashMap<u64, u32> = std::collections::HashMap::new();
    for cl in &walk.order {
        for k in 0..cl.count {
            type_of_ref.insert(cl.start_ref + k, cl.cid);
        }
    }
    let _ = &type_of_ref;
    for j in 0..decoded.pool.len() {
        let key = 0x10u32.wrapping_add((j as u32).wrapping_mul(8));
        let entry = pool_by_offset
            .get(&key)
            .cloned()
            .unwrap_or_else(|| PoolEntry::Unknown("missing".to_owned()));
        model.pool.insert(PoolIdx::new(key), entry);
    }
    let mut pool_strings: usize = 0;
    for (r, s) in &decoded.strings {
        let key = 0x4000_0000u32.wrapping_add((*r as u32).wrapping_mul(8));
        model
            .pool
            .insert(PoolIdx::new(key), PoolEntry::String(s.clone()));
        pool_strings += 1;
    }
    model.warnings.push(format!(
        "pool: {} ObjectPool entries (PoolIdx = 0x10 + entry_index * 8) + {pool_strings} supplementary string entries (PoolIdx = 0x4000_0000 + ref * 8)",
        decoded.pool.len()
    ));

    // Constants (pool strings) and callees (direct call targets present in
    // the model) for fingerprint passes.
    let known_funcs: BTreeSet<FuncId> = model.functions.keys().copied().collect();
    let pool_string_by_idx: std::collections::HashMap<PoolIdx, String> = model
        .pool
        .iter()
        .filter_map(|(k, e)| match e {
            PoolEntry::String(s) => Some((*k, s.clone())),
            _ => None,
        })
        .collect();
    let pool_selector_by_idx: std::collections::HashMap<PoolIdx, String> = model
        .pool
        .iter()
        .filter_map(|(k, e)| match e {
            PoolEntry::UnlinkedCall { selector, .. } if !selector.is_empty() => {
                Some((*k, selector.clone()))
            }
            _ => None,
        })
        .collect();
    for fun in model.functions.values_mut() {
        for p in &fun.pool_refs {
            if let Some(s) = pool_string_by_idx.get(p) {
                fun.constants.insert(s.clone());
            }
            if let Some(sel) = pool_selector_by_idx.get(p) {
                fun.selector_calls.insert(sel.clone());
            }
        }
        for ins in &fun.instructions {
            if let fruitter_core::lir::LirOp::Call(c) = &ins.op
                && let Some(t) = c.target
            {
                let id = FuncId::new(t);
                if known_funcs.contains(&id) {
                    fun.callees.insert(id);
                }
            }
        }
    }
    tmark!("assemble end");
    Ok(model)
}

pub struct NativeElfStubFrontend;

impl SnapshotFrontend for NativeElfStubFrontend {
    fn name(&self) -> &'static str {
        "native-elf-stub"
    }

    fn parse(&self, path: &Path) -> Result<SnapshotModel, FrontendError> {
        let bytes = std::fs::read(path)?;
        let image = parse_elf_image(&bytes)
            .map_err(|e| FrontendError::Invalid(format!("not an ELF file: {e}")))?;
        assemble_snapshot_model(&bytes, &image).map_err(|e| {
            let mut msg = format!("native snapshot deserialization failed (fail-loud): {e}");
            if e.contains("unknown snapshot digest") {
                // Enrich with everything recoverable without section
                // headers: feature string + _kDart* symbol addresses.
                let features = snapshot_features_at_first_magic(&bytes);
                let dart_syms: Vec<String> = image
                    .dynsyms
                    .iter()
                    .filter(|(n, _, _)| n.starts_with("_kDart"))
                    .map(|(n, v, sz)| format!("{n}={v:#x} (size {sz})"))
                    .collect();
                msg.push_str(&format!(
                    "; features={features:?}; _kDart* symbols: [{}]",
                    dart_syms.join(", ")
                ));
            }
            FrontendError::UnsupportedSnapshot(msg)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_blob(digest: &str, features: &str, size: u32) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&SNAPSHOT_MAGIC.to_le_bytes());
        b.extend_from_slice(&size.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&3u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(digest.as_bytes());
        b.extend_from_slice(features.as_bytes());
        b.push(0);
        b.extend(std::iter::repeat_n(0xAAu8, 64));
        b
    }

    #[test]
    fn probe_parses_synthetic_header() {
        let mut bytes = vec![0u8; 0x100];
        bytes.extend(synthetic_blob(
            "78da37fed6bf1489361a312568249f3f",
            "product arm64 compressed-pointers",
            100,
        ));
        let headers = probe_snapshot_headers(&bytes).unwrap();
        assert_eq!(headers.len(), 1);
        assert_eq!(headers[0].offset, 0x100);
        assert_eq!(headers[0].size_field, 100);
        assert_eq!(headers[0].version, 3);
        assert_eq!(headers[0].dart_version, "3.11.0");
        assert!(headers[0].features.contains("compressed-pointers"));
    }

    #[test]
    fn probe_rejects_unknown_digest_and_truncation() {
        let mut bytes = Vec::new();
        bytes.extend(synthetic_blob(
            "00000000000000000000000000000000",
            "product",
            10,
        ));
        assert!(probe_snapshot_headers(&bytes).is_err());
        // Truncated right after magic.
        let mut trunc = SNAPSHOT_MAGIC.to_le_bytes().to_vec();
        trunc.extend_from_slice(&[0u8; 4]);
        assert!(probe_snapshot_headers(&trunc).is_err());
        assert!(probe_snapshot_headers(b"no snapshot here").is_err());
    }

    #[test]
    fn probe_real_libapp_fixture_when_present() {
        // Parity spike: header probe on the real Dart 3.11 fixture must find
        // the VM + isolate blobs and resolve dart_version 3.11.0 (the same
        // version Blutter reports for this dump).
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let so = root.join("testdata/build/plain/lib/arm64-v8a/libapp.so");
        if !so.exists() {
            eprintln!("skip: libapp.so fixture absent");
            return;
        }
        let bytes = std::fs::read(&so).unwrap();
        let headers = probe_snapshot_headers(&bytes).unwrap();
        assert_eq!(headers.len(), 2, "expected VM + isolate snapshot blobs");
        for h in &headers {
            assert_eq!(h.dart_version, "3.11.0");
            assert_eq!(h.version, 3);
            assert!(h.features.contains("compressed-pointers"));
            assert!(h.features.contains("no-dwarf_stack_traces_mode"));
            assert!((h.size_field as u64) < bytes.len() as u64);
        }
        assert!(headers[1].size_field > headers[0].size_field);
    }

    #[test]
    fn pool_string_inventory_parity_on_real_fixtures() {
        // M2 inventory step (implementation_plan_v6.md): Blutter pp.txt
        // strings must be recoverable verbatim from raw libapp.so bytes.
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        for (so_rel, pp_rel) in [
            (
                "testdata/build/plain/lib/arm64-v8a/libapp.so",
                "testdata/blutter/plain/pp.txt",
            ),
            (
                "testdata/build2/obf2/lib/arm64-v8a/libapp.so",
                "testdata/blutter2/obf2/pp.txt",
            ),
        ] {
            let so = root.join(so_rel);
            let pp = root.join(pp_rel);
            if !so.exists() || !pp.exists() {
                eprintln!("skip: fixture absent ({so_rel} / {pp_rel})");
                continue;
            }
            let bytes = std::fs::read(&so).unwrap();
            let text = std::fs::read_to_string(&pp).unwrap();
            let expected: Vec<String> = extract_pp_strings(&text)
                .into_iter()
                .filter(|s| s.len() >= 4)
                .collect();
            assert!(!expected.is_empty());
            let (found, total) = pool_string_coverage(&bytes, &expected);
            let ratio = found as f64 / total as f64;
            assert!(
                ratio >= 0.95,
                "{pp_rel}: pool string coverage {found}/{total} = {ratio:.3} < 0.95"
            );
        }
    }

    #[test]
    fn class_name_inventory_parity_on_real_fixtures() {
        // M2 inventory step: class names from Blutter objs.txt must be
        // recoverable verbatim from raw libapp.so bytes.
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        for (so_rel, objs_rel, min_len) in [
            (
                "testdata/build/plain/lib/arm64-v8a/libapp.so",
                "testdata/blutter/plain/objs.txt",
                4usize,
            ),
            (
                "testdata/build2/obf2/lib/arm64-v8a/libapp.so",
                "testdata/blutter2/obf2/objs.txt",
                1usize,
            ),
        ] {
            let so = root.join(so_rel);
            let objs = root.join(objs_rel);
            if !so.exists() || !objs.exists() {
                eprintln!("skip: fixture absent ({so_rel} / {objs_rel})");
                continue;
            }
            let bytes = std::fs::read(&so).unwrap();
            let text = std::fs::read_to_string(&objs).unwrap();
            let expected: Vec<String> = extract_obj_class_names(&text)
                .into_iter()
                .filter(|s| s.len() >= min_len)
                .collect();
            assert!(
                !expected.is_empty(),
                "no class names parsed from {objs_rel}"
            );
            let (found, total) = pool_string_coverage(&bytes, &expected);
            let ratio = found as f64 / total as f64;
            assert!(
                ratio >= 0.95,
                "{objs_rel}: class-name coverage {found}/{total} = {ratio:.3} < 0.95"
            );
        }
    }

    #[test]
    fn cluster_inventory_walks_real_fixtures() {
        // M2 parity: allocation-section walk must consume exactly
        // num_objects - num_base_objects objects and count Code objects
        // equal to the preamble instructions-table length (the VM
        // Deserializer's own invariants), on plain + obf2 fixtures.
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        for rel in [
            "testdata/build/plain/lib/arm64-v8a/libapp.so",
            "testdata/build2/obf2/lib/arm64-v8a/libapp.so",
        ] {
            let so = root.join(rel);
            if !so.exists() {
                eprintln!("skip: fixture absent ({rel})");
                continue;
            }
            let bytes = std::fs::read(&so).unwrap();
            let inv = probe_cluster_inventory(&bytes)
                .unwrap_or_else(|e| panic!("cluster walk failed on {rel}: {e}"));
            assert_eq!(
                inv.total_walked,
                inv.num_objects - inv.num_base_objects,
                "{rel}: walked-object accounting mismatch"
            );
            assert_eq!(
                inv.count_for(18),
                inv.instructions_table_len,
                "{rel}: Code objects != instructions_table_len"
            );
            assert!(inv.count_for(7) > 0, "{rel}: no Function objects");
            assert!(inv.count_for(5) > 0, "{rel}: no Class objects");
            assert!(inv.count_for(93) > 0, "{rel}: no String objects");
        }
    }

    #[test]
    fn fill_inventory_decodes_strings_and_functions_on_real_fixtures() {
        // M3 step: fill-section decoding must recover the exact pool
        // strings and a function inventory consistent with the allocation
        // walk (Function cluster count) on plain + obf2 fixtures.
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        for rel in [
            "testdata/build/plain/lib/arm64-v8a/libapp.so",
            "testdata/build2/obf2/lib/arm64-v8a/libapp.so",
        ] {
            let so = root.join(rel);
            if !so.exists() {
                eprintln!("skip: fixture absent ({rel})");
                continue;
            }
            let bytes = std::fs::read(&so).unwrap();
            let alloc = probe_cluster_inventory(&bytes).unwrap();
            let fill = probe_fill_inventory(&bytes)
                .unwrap_or_else(|e| panic!("fill decode failed on {rel}: {e}"));
            // Fill decoding stops after the Function cluster; a second
            // (non-canonical) String cluster later in alloc order is not
            // decoded, so decoded <= total String objects is the invariant.
            assert!(
                fill.strings_decoded > 0 && (fill.strings_decoded as u64) <= alloc.count_for(93),
                "{rel}: decoded strings {} outside String cluster total {}",
                fill.strings_decoded,
                alloc.count_for(93)
            );
            assert_eq!(
                fill.functions_total,
                alloc.count_for(7),
                "{rel}: decoded functions != Function cluster count"
            );
            assert!(fill.functions_with_code > 0, "{rel}: no coded functions");
            assert!(
                fill.distinct_code_indices > 0
                    && fill.distinct_code_indices <= fill.functions_with_code as usize,
                "{rel}: implausible distinct code indices {}",
                fill.distinct_code_indices
            );
            assert!(
                !fill.sample_names.is_empty(),
                "{rel}: no resolved function names"
            );
            assert!(
                fill.distinct_entry_offsets > 0
                    && fill.distinct_entry_offsets <= fill.distinct_code_indices,
                "{rel}: implausible distinct entry offsets {}",
                fill.distinct_entry_offsets
            );
            let headers = probe_snapshot_headers(&bytes).unwrap();
            let table =
                probe_instructions_table(&bytes, &headers, alloc.instructions_table_len, 64)
                    .unwrap_or_else(|e| panic!("{rel}: instructions table probe failed: {e}"));
            assert_eq!(
                table.length as u64, alloc.instructions_table_len,
                "{rel}: table length mismatch"
            );
            assert_eq!(
                table.distinct_pc_offsets as u64, table.length as u64,
                "{rel}: pc_offsets not all distinct (measured on Dart 3.11 fixtures)"
            );
        }
        // Plain fixture sanity: well-known framework names must resolve.
        let so = root.join("testdata/build/plain/lib/arm64-v8a/libapp.so");
        if so.exists() {
            let bytes = std::fs::read(&so).unwrap();
            let fill = probe_fill_inventory(&bytes).unwrap();
            assert!(
                fill.sample_names.iter().any(|(n, _)| n == "adoptChild"),
                "expected adoptChild among decoded function names: {:?}",
                fill.sample_names
            );
        }
    }

    #[test]
    fn snapshot_model_assembles_on_real_fixtures() {
        // M3 completion: NativeElfStubFrontend must return a complete
        // SnapshotModel (not UnsupportedSnapshot) on real Dart 3.11
        // fixtures, with pool/classes/libraries/functions populated.
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        for rel in [
            "testdata/build/plain/lib/arm64-v8a/libapp.so",
            "testdata/build2/obf2/lib/arm64-v8a/libapp.so",
        ] {
            let so = root.join(rel);
            if !so.exists() {
                eprintln!("skip: fixture absent ({rel})");
                continue;
            }
            let bytes = std::fs::read(&so).unwrap();
            let elf_image = parse_elf_image(&bytes).unwrap();
            let (instr_va, instr_size) = instructions_start_va(&elf_image).unwrap();
            let model = NativeElfStubFrontend
                .parse(&so)
                .unwrap_or_else(|e| panic!("{rel}: model assembly failed: {e}"));
            assert_eq!(model.dart_version.as_deref(), Some("3.11.0"), "{rel}");
            assert!(
                model.functions.len() > 6000,
                "{rel}: expected >6000 coded functions, got {} (warnings: {:?})",
                model.functions.len(),
                model.warnings
            );
            assert!(
                model.classes.len() > 2000,
                "{rel}: expected >2000 classes, got {}",
                model.classes.len()
            );
            assert!(
                model.libraries.len() > 300,
                "{rel}: expected >300 libraries, got {}",
                model.libraries.len()
            );
            assert!(
                model.string_pool_entries().len() > 8000,
                "{rel}: expected >8000 pool strings, got {}",
                model.string_pool_entries().len()
            );
            // Phase P: snapshot metadata reaches the model. (Measured on
            // plain: 399 catalogued Fields - the AOT snapshot only carries
            // Field objects for a subset of fields - 1564 signatures,
            // 144 functions with exception handlers, 17 named-param sets.)
            assert!(
                model.field_catalog.len() > 300,
                "{rel}: expected >300 catalogued fields, got {}",
                model.field_catalog.len()
            );
            assert!(
                model
                    .field_catalog
                    .iter()
                    .any(|f| !f.name.is_empty() && f.owner_class_id.is_some()),
                "{rel}: no named owned fields in catalog"
            );
            let with_sig = model
                .functions
                .values()
                .filter(|f| f.signature.is_some())
                .count();
            assert!(
                with_sig > 1000,
                "{rel}: expected >1000 functions with FunctionType signatures, got {with_sig}"
            );
            let with_eh = model
                .functions
                .values()
                .filter(|f| !f.exception_handlers.is_empty())
                .count();
            assert!(
                with_eh > 100,
                "{rel}: expected >100 functions with exception handlers, got {with_eh}"
            );
            let with_named = model
                .functions
                .values()
                .filter(|f| {
                    f.signature
                        .as_ref()
                        .is_some_and(|s| !s.param_names.is_empty())
                })
                .count();
            assert!(
                with_named > 10,
                "{rel}: expected >10 functions with named parameters, got {with_named}"
            );
            assert!(
                model.dispatch_table.len() > 10_000,
                "{rel}: expected decoded dispatch table, got {} entries (warnings: {:?})",
                model.dispatch_table.len(),
                model.warnings
            );
            let with_try = model
                .functions
                .values()
                .filter(|f| !f.try_ranges.is_empty())
                .count();
            assert!(
                with_try > 50,
                "{rel}: expected >50 functions with PcDescriptor try ranges, got {with_try}"
            );
            let non_null = model
                .dispatch_table
                .iter()
                .filter(|&&ci| ci != u64::MAX)
                .count();
            assert!(
                non_null > 1000,
                "{rel}: expected >1000 non-null dispatch entries, got {non_null}"
            );
            for f in model.functions.values() {
                assert!(
                    f.addr >= instr_va && f.addr < instr_va + instr_size,
                    "{rel}: function addr {:#x} outside instructions payload [{instr_va:#x}, {:#x})",
                    f.addr,
                    instr_va + instr_size
                );
            }
        }
        // Plain fixture sanity: well-known framework function resolves with
        // a class owner and a flutter library URI.
        let so = root.join("testdata/build/plain/lib/arm64-v8a/libapp.so");
        if so.exists() {
            let model = NativeElfStubFrontend.parse(&so).unwrap();
            let hit = model
                .functions
                .values()
                .find(|f| f.raw_name == "adoptChild")
                .unwrap_or_else(|| panic!("adoptChild not in native model"));
            assert!(
                !hit.class_name.is_empty(),
                "adoptChild owner class unresolved"
            );
            assert!(
                hit.library_uri.starts_with("package:flutter"),
                "adoptChild library uri unexpected: {}",
                hit.library_uri
            );
        }
    }

    #[test]
    fn blutter_function_va_parity_within_one_percent() {
        // M3 parity gate, defined from measured relationships on the plain
        // fixture: Blutter dumps a pool-reachable subset of the snapshot's
        // coded functions (3,898 distinct `// ** addr:` VAs), so raw native
        // inventory (all coded Function objects, deduplicated by entry VA)
        // is a strict superset. Parity = VA coverage: at least 99% of
        // Blutter's dumped entry VAs must be present in the native
        // inventory, i.e. the Blutter-visible subset differs by <= 1%.
        // Measured on Dart 3.11 fixtures: plain 3867/3898 = 99.20%,
        // obf2 2754/2779 = 99.10% (remaining VAs are VM stub entries with
        // no Function object).
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        for (so_rel, asm_rel) in [
            (
                "testdata/build/plain/lib/arm64-v8a/libapp.so",
                "testdata/blutter/plain/asm",
            ),
            (
                "testdata/build2/obf2/lib/arm64-v8a/libapp.so",
                "testdata/blutter2/obf2/asm",
            ),
            (
                "testdata/oss/compass_app/obf2/lib/arm64-v8a/libapp.so",
                "testdata/oss/compass_app/blutter/obf2/asm",
            ),
            (
                "testdata/oss/wger/obf2/lib/arm64-v8a/libapp.so",
                "testdata/oss/wger/blutter/obf2/asm",
            ),
        ] {
            let so = root.join(so_rel);
            let asm = root.join(asm_rel);
            if !so.exists() || !asm.exists() {
                eprintln!("skip: fixture absent ({so_rel} / {asm_rel})");
                continue;
            }
            let model = NativeElfStubFrontend.parse(&so).unwrap();
            let native_vas: std::collections::BTreeSet<u64> =
                model.functions.keys().map(|id| id.get()).collect();
            let mut blutter_vas = std::collections::BTreeSet::new();
            fn walk(dir: &Path, out: &mut std::collections::BTreeSet<u64>) {
                for e in std::fs::read_dir(dir).unwrap() {
                    let p = e.unwrap().path();
                    if p.is_dir() {
                        walk(&p, out);
                    } else if p.extension().is_some_and(|x| x == "dart") {
                        let text = std::fs::read_to_string(&p).unwrap();
                        for part in text.split("// ** addr: ") {
                            let part = part.trim_start();
                            let part = part.strip_prefix("0x").unwrap_or(part);
                            let hex: String =
                                part.chars().take_while(|c| c.is_ascii_hexdigit()).collect();
                            if let Ok(v) = u64::from_str_radix(&hex, 16)
                                && v >= 0x10000
                            {
                                out.insert(v);
                            }
                        }
                    }
                }
            }
            walk(&asm, &mut blutter_vas);
            assert!(
                !blutter_vas.is_empty(),
                "{asm_rel}: no Blutter addrs parsed"
            );
            let covered = blutter_vas.intersection(&native_vas).count();
            let coverage = covered as f64 / blutter_vas.len() as f64;
            assert!(
                coverage >= 0.99,
                "{so_rel}: Blutter VA coverage {covered}/{} = {coverage:.4} < 0.99",
                blutter_vas.len()
            );
            eprintln!(
                "{so_rel}: native VAs={} blutter VAs={} covered={} coverage={coverage:.4}",
                native_vas.len(),
                blutter_vas.len(),
                covered
            );
        }
    }

    #[test]
    fn native_instructions_decode_and_lift_clean_on_plain_fixture() {
        // M3 follow-on: instruction bodies decoded from ELF text at the
        // native entry VAs must lift through SSA/MIR with zero verify
        // errors on a deterministic sample, and pool loads must resolve
        // to ObjectPool string entries.
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let so = root.join("testdata/build/plain/lib/arm64-v8a/libapp.so");
        if !so.exists() {
            eprintln!("skip: libapp.so fixture absent");
            return;
        }
        let model = NativeElfStubFrontend.parse(&so).unwrap();
        let total_insns: usize = model.functions.values().map(|f| f.instructions.len()).sum();
        assert!(
            total_insns > 300_000,
            "expected >300k decoded instructions, got {total_insns}"
        );
        let with_insns = model
            .functions
            .values()
            .filter(|f| !f.instructions.is_empty())
            .count();
        assert!(
            with_insns * 100 >= model.functions.len() * 95,
            "expected >=95% coded functions with instructions, got {with_insns}/{}",
            model.functions.len()
        );
        // Every decoded instruction address lies inside its function span.
        for f in model.functions.values().take(200) {
            for ins in &f.instructions {
                assert!(
                    ins.addr >= f.addr && ins.addr < f.addr + f.size.max(4),
                    "instruction addr {:#x} outside function {:#x}..{:#x}",
                    ins.addr,
                    f.addr,
                    f.addr + f.size
                );
            }
        }
        // Deterministic sample lifts clean through SSA + MIR verify.
        let mut sample: Vec<_> = model.functions.values().collect();
        sample.sort_by_key(|f| f.addr);
        let mut checked = 0usize;
        for f in sample
            .iter()
            .filter(|f| !f.instructions.is_empty())
            .step_by(37)
        {
            let program = fruitter_core::ssa::var_program_from_lir(&f.instructions);
            let cfg = program.cfg();
            let ssa = fruitter_core::ssa::construct_ssa(&program);
            assert!(
                fruitter_core::verify_ssa(&cfg, &ssa).is_empty(),
                "SSA verify failed for {:#x} {}",
                f.addr,
                f.raw_name
            );
            let mir = fruitter_core::mir::build_mir_from_ssa(
                f.id,
                f.addr,
                &f.raw_name,
                &f.instructions,
                &program,
                &ssa,
            );
            assert!(
                fruitter_core::verify_mir(&mir).is_empty(),
                "MIR verify failed for {:#x} {}: {:?}",
                f.addr,
                f.raw_name,
                fruitter_core::verify_mir(&mir)
            );
            checked += 1;
            if checked >= 100 {
                break;
            }
        }
        assert!(checked >= 50, "sample too small: {checked}");
        // Pool loads resolve: at least one known framework string is in the
        // ObjectPool-indexed pool and referenced by some function.
        let adopt_in_pool = model.pool.values().any(
            |e| matches!(e, fruitter_core::snapshot::PoolEntry::String(s) if s == "adoptChild"),
        );
        assert!(adopt_in_pool, "adoptChild string missing from native pool");
    }

    #[test]
    fn oss_native_parse_clean_all_fixtures() {
        // Phase L / Rule 12: native parse must succeed (bad_refs == 0 is
        // enforced inside decode_snapshot) on every Dart 3.11 fixture,
        // including >=10k-function OSS binaries.
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        for rel in [
            "testdata/build/plain/lib/arm64-v8a/libapp.so",
            "testdata/build2/obf2/lib/arm64-v8a/libapp.so",
            "testdata/build_stress/obf2/lib/arm64-v8a/libapp.so",
            "testdata/oss/compass_app/obf2/lib/arm64-v8a/libapp.so",
            "testdata/oss/wger/obf2/lib/arm64-v8a/libapp.so",
            "testdata/oss/immich/obf2/lib/arm64-v8a/libapp.so",
        ] {
            let so = root.join(rel);
            if !so.exists() {
                eprintln!("skip: fixture absent ({rel})");
                continue;
            }
            if rel.contains("wger") || rel.contains("immich") {
                // Largest fixtures: verify deserialization invariants
                // directly without capstone instruction decoding (keeps
                // debug test time bounded; full parse is covered by the
                // smaller fixtures above and CLI smoke runs).
                let bytes = std::fs::read(&so).unwrap();
                let inv = probe_cluster_inventory(&bytes)
                    .unwrap_or_else(|e| panic!("{rel}: alloc walk failed: {e}"));
                assert_eq!(
                    inv.total_walked,
                    inv.num_objects - inv.num_base_objects,
                    "{rel}: walked-object accounting mismatch"
                );
                assert_eq!(
                    inv.count_for(18),
                    inv.instructions_table_len,
                    "{rel}: Code objects != instructions_table_len"
                );
                let decoded = decode_snapshot(&bytes)
                    .unwrap_or_else(|e| panic!("{rel}: fill decode failed: {e}"));
                assert_eq!(decoded.bad_refs, 0, "{rel}: bad refs in fill decode");
                assert!(
                    decoded.functions.len() > 10_000,
                    "{rel}: expected >10k Function objects, got {}",
                    decoded.functions.len()
                );
                eprintln!(
                    "{rel}: functions={} (decode-only check)",
                    decoded.functions.len()
                );
                continue;
            }
            let model = NativeElfStubFrontend
                .parse(&so)
                .unwrap_or_else(|e| panic!("{rel}: native parse failed: {e}"));
            assert!(
                model.functions.len() > 1000,
                "{rel}: expected >1000 functions, got {}",
                model.functions.len()
            );
            let total_insns: usize = model.functions.values().map(|f| f.instructions.len()).sum();
            assert!(
                total_insns > 100_000,
                "{rel}: expected >100k decoded instructions, got {total_insns}"
            );
            eprintln!(
                "{rel}: functions={} instructions={total_insns}",
                model.functions.len()
            );
        }
    }

    #[test]
    fn dwarf_mode_snapshot_decodes_on_dart311() {
        // Phase N: dwarf_stack_traces_mode snapshots (Dart 3.11,
        // `--split-debug-info`) share the normal digest and stream
        // format; sizes come from the instructions table. Verified:
        // full fill walk with bad_refs == 0 and a complete model whose
        // decoded instruction count far exceeds Blutter's 655-instruction
        // dwarf-mode dump.
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let so = root.join("testdata/build/obf/lib/arm64-v8a/libapp.so");
        if !so.exists() {
            eprintln!("skip: dwarf-mode libapp.so fixture absent");
            return;
        }
        let bytes = std::fs::read(&so).unwrap();
        let headers = probe_snapshot_headers(&bytes).unwrap();
        assert!(
            headers
                .iter()
                .all(|h| h.features.contains("dwarf_stack_traces_mode")
                    && !h.features.contains("no-dwarf_stack_traces_mode")),
            "fixture must be dwarf_stack_traces_mode: {headers:?}"
        );
        let decoded = decode_snapshot(&bytes).expect("dwarf-mode fill decode must succeed");
        assert_eq!(decoded.bad_refs, 0);
        let model = NativeElfStubFrontend.parse(&so).unwrap();
        let total_insns: usize = model.functions.values().map(|f| f.instructions.len()).sum();
        assert!(
            model.functions.len() >= 1000,
            "expected >=1000 functions, got {}",
            model.functions.len()
        );
        // Measured on this fixture: 1,545 functions / ~40k instructions
        // (Blutter's dwarf-mode dump of the same binary: 407 functions,
        // 655 instructions). Thresholds sit below the measured values
        // with margin, far above Blutter's.
        assert!(
            total_insns >= 30_000,
            "expected >=30k decoded instructions (Blutter dwarf dump: 655), got {total_insns}"
        );
        eprintln!(
            "dwarf-mode: functions={} instructions={total_insns}",
            model.functions.len()
        );
    }

    #[test]
    fn corrupted_section_header_falls_back_to_program_headers() {
        // Phase N: memory-dumped ELFs may lack valid section headers.
        // Corrupting e_shoff must not lose the dynsym/PT_LOAD view.
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let so = root.join("testdata/build/plain/lib/arm64-v8a/libapp.so");
        if !so.exists() {
            eprintln!("skip: libapp.so fixture absent");
            return;
        }
        let mut bytes = std::fs::read(&so).unwrap();
        let (want_va, want_size) = {
            let img = parse_elf_image(&bytes).unwrap();
            instructions_start_va(&img).unwrap()
        };
        // Corrupt e_shoff (offset 0x28) far beyond EOF.
        bytes[0x28..0x30].copy_from_slice(&u64::MAX.to_le_bytes());
        let img = parse_elf_image(&bytes).expect("program-header fallback must succeed");
        let (va, size) = instructions_start_va(&img).expect("dynsym via PT_DYNAMIC");
        assert_eq!((va, size), (want_va, want_size));
        // Full frontend parse on the corrupted copy must still assemble.
        let dir = std::env::temp_dir().join(format!("fruitter-elfx-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("libapp_corrupt.so");
        std::fs::write(&p, &bytes).unwrap();
        let model = NativeElfStubFrontend
            .parse(&p)
            .expect("fallback parse must succeed");
        assert!(model.functions.len() > 1000);
        // Phase N: the fallback must be visible in model.warnings.
        assert!(
            model
                .warnings
                .iter()
                .any(|w| w.contains("PT_LOAD/PT_DYNAMIC program-header fallback")),
            "PHDR fallback warning missing: {:?}",
            model.warnings
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn memory_dumped_dart362_decodes_via_program_headers() {
        // Phase N + v8 dialect: libapp.so.dump.so (memory-dumped ELF,
        // Dart 3.6.2 digest f956f595844a2f845a55707faaaa51e4) must pass
        // the ELF layer via PT_LOAD/PT_DYNAMIC (section headers are
        // absent) and decode with bad_refs == 0 under the 3.6.2 dialect
        // (CID remap 33->35 for UnlinkedCall; all other predefined CIDs
        // and cluster bodies verified identical to 3.11 by source diff).
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let dump = root.join("libapp.so.dump.so");
        if !dump.exists() {
            eprintln!("skip: libapp.so.dump.so absent");
            return;
        }
        let bytes = std::fs::read(&dump).unwrap();
        let headers = probe_snapshot_headers(&bytes).unwrap();
        assert!(
            headers.iter().all(|h| h.dart_version == "3.6.2"),
            "expected Dart 3.6.2 headers: {headers:?}"
        );
        let image = parse_elf_image(&bytes).expect("PT fallback must parse dump ELF");
        let (va, _sz) = instructions_start_va(&image)
            .expect("_kDartIsolateSnapshotInstructions via PT_DYNAMIC");
        assert!(va > 0);
        let decoded = decode_snapshot(&bytes).expect("3.6.2 isolate fill decode must succeed");
        assert_eq!(decoded.bad_refs, 0);
        assert!(
            decoded.functions.len() > 50_000,
            "expected >50k Function objects in dump, got {}",
            decoded.functions.len()
        );
        eprintln!(
            "dump362: functions={} strings={} clusters={}",
            decoded.functions.len(),
            decoded.strings.len(),
            decoded.clusters_consumed
        );
    }

    #[test]
    fn unknown_digest_fails_loud_with_diagnostics() {
        // Rule 11 / Phase N exit gate: an ELF whose snapshot digest is
        // not in KNOWN_DIGESTS must fail loud with `unknown snapshot
        // digest` plus the feature string and `_kDart*` symbol
        // addresses — including when section headers are corrupt, so
        // the ELF layer itself comes from the PT_LOAD/PT_DYNAMIC
        // fallback. (Dart 3.6.2 dump.so is a documented exception: it
        // is in KNOWN_DIGESTS via the validated remap; genuinely
        // unknown digests still fail loud.)
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let so = root.join("testdata/build/plain/lib/arm64-v8a/libapp.so");
        if !so.exists() {
            eprintln!("skip: libapp.so fixture absent");
            return;
        }
        let mut bytes = std::fs::read(&so).unwrap();
        // Patch the first snapshot digest (magic + 20) to an unknown one.
        let magic = SNAPSHOT_MAGIC.to_le_bytes();
        let at = bytes
            .windows(4)
            .position(|w| w == magic)
            .expect("snapshot magic present");
        bytes[at + 20..at + 52].copy_from_slice(b"0123456789abcdef0123456789abcdef");
        // Corrupt e_shoff so goblin fails and the PHDR fallback runs.
        bytes[0x28..0x30].copy_from_slice(&u64::MAX.to_le_bytes());
        let dir = std::env::temp_dir().join(format!("fruitter-elfu-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("libapp_unknown_digest.so");
        std::fs::write(&p, &bytes).unwrap();
        let err = NativeElfStubFrontend
            .parse(&p)
            .expect_err("unknown digest must fail loud");
        let msg = format!("{err:?}");
        assert!(
            msg.contains("unknown snapshot digest")
                && msg.contains("0123456789abcdef0123456789abcdef"),
            "error must name the unknown digest: {msg}"
        );
        assert!(
            msg.contains("_kDartIsolateSnapshotInstructions"),
            "error must list _kDart* symbols recovered via PT_DYNAMIC: {msg}"
        );
        assert!(
            msg.contains("compressed-pointers"),
            "error must include the snapshot feature string: {msg}"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn rejects_non_elf() {
        let dir = std::env::temp_dir().join(format!("fruitter-elf-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("fake.so");
        std::fs::write(&p, b"not an elf").unwrap();
        assert!(NativeElfStubFrontend.parse(&p).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Rule 25 regression (v12.2 #1): the old same-offset check rejected
    /// every range with size > 1. Disassembling a real code range at the
    /// instructions-table VA must succeed with 4-byte raw bytes and a
    /// non-empty `op_str` somewhere, must reject VA outside PT_LOAD, and
    /// must hold no Windows file lock after the reader is dropped.
    #[test]
    fn elf_code_reader_disassembles_real_function_and_releases_lock() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let so = root.join("testdata/build/plain/lib/arm64-v8a/libapp.so");
        if !so.exists() {
            eprintln!("skip: libapp.so fixture absent");
            return;
        }
        let reader = ElfCodeReader::open(&so).expect("ElfCodeReader::open plain");
        // A real function entry from the assembled model (size >= 16).
        let model = NativeElfStubFrontend.parse(&so).expect("plain model");
        let f = model
            .functions
            .values()
            .find(|f| !f.is_stub && f.size >= 16)
            .expect("plain fixture has a real function");
        let (va, size) = (f.addr, f.size);
        let insns = reader
            .disassemble_range(va, size)
            .expect("real function range must disassemble (v12.1 PT_LOAD bug)");
        assert!(!insns.is_empty(), "no instructions decoded at {va:#x}");
        assert!(
            insns.iter().any(|i| i.bytes != [0u8; 4]),
            "expected non-zero raw bytes: {insns:?}"
        );
        assert!(
            insns.iter().any(|i| !i.op_str.is_empty()),
            "expected a non-empty op_str: {insns:?}"
        );
        // Fully outside every PT_LOAD segment -> loud error, not empty Ok.
        let past_end = reader
            .loads()
            .iter()
            .map(|&(v, _o, sz)| v.saturating_add(sz))
            .max()
            .unwrap_or(0)
            + 0x1_0000;
        assert!(
            reader.disassemble_range(past_end, 16).is_err(),
            "VA past all PT_LOAD segments must error"
        );

        // No-lock proof (Rule 23): temp copy can be renamed + deleted
        // immediately after use.
        let dir = std::env::temp_dir().join(format!("fruitter-elflock-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let copy = dir.join("libapp_copy.so");
        std::fs::copy(&so, &copy).unwrap();
        {
            let r = ElfCodeReader::open(&copy).expect("open temp copy");
            let n = r
                .disassemble_range(va, size)
                .expect("disasm temp copy real function");
            assert!(!n.is_empty());
        }
        let moved = dir.join("libapp_moved.so");
        std::fs::rename(&copy, &moved).expect("rename must succeed: no file lock held");
        std::fs::remove_file(&moved).expect("delete must succeed: no file lock held");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn collapse_array_store_wb_parses_hex_offset() {
        let mk =
            |addr: u64, text: &str| fruitter_core::lir::LirInstruction::new(addr, text, vec![]);
        let insns = vec![
            mk(0x100, "add x25, x1, #0x1b"),
            mk(0x104, "str w0, [x25]"),
            mk(0x108, "tbz w0, #0, #0x124"),
            mk(0x10c, "ldur w16, [x1, #-1]"),
            mk(0x110, "ldur w17, [x0, #-1]"),
            mk(0x114, "and x16, x17, x16, lsr #2"),
            mk(0x118, "tst x16, x28, lsr #32"),
            mk(0x11c, "b.eq #0x124"),
            mk(0x120, "bl #0x2000"),
        ];
        let out = collapse_array_store_wb(insns);
        assert_eq!(out.len(), 1);
        assert_eq!(&*out[0].text, "ArrayStore: r1[3] = r0");
    }

    #[test]
    fn stub_kind_recognizes_two_instruction_alloc_tail_stub() {
        let texts = vec!["mov x2, #0x42".to_owned(), "b #0x100000".to_owned()];
        assert_eq!(stub_kind(&texts), Some(StubKind::Alloc));
    }
}
