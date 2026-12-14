//! Frontend adapters. The core never learns where its data came from.

pub mod blutter;
pub mod dialect;
pub mod flutter_obf_map;
pub mod jadart;
pub mod merger;
pub mod native_elf;

use fruitter_core::snapshot::SnapshotModel;
use std::path::Path;

#[derive(Debug, thiserror::Error)]
pub enum FrontendError {
    #[error("frontend I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Invalid(String),
    #[error("snapshot version not supported natively: {0}")]
    UnsupportedSnapshot(String),
}

pub trait SnapshotFrontend {
    fn name(&self) -> &'static str;
    fn parse(&self, dir: &Path) -> Result<SnapshotModel, FrontendError>;
}

pub fn blutter_dir(dir: &Path) -> Result<SnapshotModel, FrontendError> {
    blutter::BlutterFrontend.parse(dir)
}

pub fn detect(dir: &Path) -> Result<Box<dyn SnapshotFrontend>, FrontendError> {
    if dir.is_file() {
        // Native path: a libapp.so ELF carrying Dart snapshot blobs.
        use std::io::Read;
        let mut magic = [0u8; 4];
        let is_elf = std::fs::File::open(dir)
            .and_then(|mut f| f.read_exact(&mut magic))
            .is_ok()
            && magic == [0x7f, b'E', b'L', b'F'];
        if is_elf {
            return Ok(Box::new(native_elf::NativeElfStubFrontend));
        }
    }
    if dir.join("pp.txt").is_file() || dir.join("asm").is_dir() {
        Ok(Box::new(blutter::BlutterFrontend))
    } else if dir.join("objects.json").is_file() {
        Ok(Box::new(jadart::JadartFrontend))
    } else {
        Err(FrontendError::Invalid(format!(
            "cannot detect frontend format in {}",
            dir.display()
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_native_elf() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let so = root.join("testdata/build/plain/lib/arm64-v8a/libapp.so");
        if !so.exists() {
            eprintln!("skip: libapp.so fixture absent");
            return;
        }
        assert_eq!(detect(&so).unwrap().name(), "native-elf-stub");
    }

    #[test]
    fn detect_blutter() {
        let dir = std::env::temp_dir().join(format!("fruitter-detect-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        std::fs::write(dir.join("pp.txt"), "[pp+0x8] Null").unwrap();
        assert_eq!(detect(&dir).unwrap().name(), "blutter");
        std::fs::remove_dir_all(&dir).ok();
    }
}
