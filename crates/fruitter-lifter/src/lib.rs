//! Architecture lifters. `ArchLifter` is the seam for adding iOS ARM64 later
//! without touching `fruitter-core`.

pub mod arm64_dart;

use fruitter_core::ids::FuncId;
use fruitter_core::mir::MirFunction;
use fruitter_core::snapshot::{FunctionInfo, SnapshotModel};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum IdiomKind {
    DispatchTable,
    SwitchableCall,
    InlineTlab,
    NullRegister,
    WriteBarrier,
    CompressedPointer,
    UncompressedPointer,
    UnboxedInt64,
    UnboxedDouble,
    ArgsDescriptor,
    OpaqueAsm,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdiomHit {
    pub addr: u64,
    pub kind: IdiomKind,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiftResult {
    pub func_id: FuncId,
    pub func_name: String,
    pub mir: MirFunction,
    pub idioms: Vec<IdiomHit>,
    pub opaque_count: usize,
    pub instruction_count: usize,
    #[serde(default)]
    pub ssa: fruitter_core::ssa::SsaProgram,
    #[serde(default)]
    pub cfg: fruitter_core::cfg::Cfg,
}

impl LiftResult {
    pub fn opaque_ratio(&self) -> f64 {
        if self.instruction_count == 0 {
            0.0
        } else {
            self.opaque_count as f64 / self.instruction_count as f64
        }
    }
}

pub trait ArchLifter {
    fn name(&self) -> &'static str;
    fn lift(&self, model: &SnapshotModel, func: &FunctionInfo) -> LiftResult;
}

pub fn arm64() -> arm64_dart::Arm64DartLifter {
    arm64_dart::Arm64DartLifter
}
