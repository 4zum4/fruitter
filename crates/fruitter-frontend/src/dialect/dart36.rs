//! Dart 3.6.2 snapshot dialect (libapp.so.dump.so, memory-dumped ELF).
//!
//! Verified against the Dart 3.6.2 VM sources (testdata/dartvm362)
//! during v7 Phase N: the CID map is identical to 3.11 except the
//! call-site trio rotation below, and every cluster body consumes the
//! identical stream (Field kind_bits width differs in the source but
//! has identical stream consumption).

use super::SnapshotDialect;

pub struct Dart362;

impl SnapshotDialect for Dart362 {
    fn digest(&self) -> &'static str {
        "f956f595844a2f845a55707faaaa51e4"
    }
    fn dart_version(&self) -> &'static str {
        "3.6.2"
    }
    fn remap_cid(&self, raw: u32) -> u32 {
        // 3.6.2: UnlinkedCall=33, MonomorphicSmiableCall=34,
        // CallSiteData=35. Canonical (3.11): UnlinkedCall=35. Raw
        // 34/35 are runtime-only/abstract in 3.6.2 and never appear as
        // snapshot clusters (the VM FATALs on them), so they pass
        // through unchanged like every other CID.
        if raw == 33 { 35 } else { raw }
    }
    fn root_ref_count(&self) -> u64 {
        // Not validated for 3.6.2: dispatch-table decode is skipped
        // (recorded in DecodedSnapshot::dispatch_error) instead of
        // guessing a root count.
        0
    }
}
