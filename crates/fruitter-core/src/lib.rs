//! Fruitter core: snapshot model, LIR/MIR, type lattice, SSA and the pass API.
//!
//! Design rules (see implementation_plan.md):
//! * no `HashMap` in any serialized state;
//! * fail-loud for unknown instructions;
//! * every inferred name carries `Provenance` + a heuristic score;
//! * all parallel results are sorted before merging.

pub mod cfg;
pub mod ids;
pub mod lir;
pub mod mir;
pub mod pass;
pub mod provenance;
pub mod snapshot;
pub mod ssa;
pub mod types;
pub mod verify;

pub use cfg::{Block, Cfg, Terminator};
pub use ids::*;
pub use lir::{
    CallKind, LirInstruction, LirOp, RegOrSlot, def_use, intern_table_len, parse_reg_or_slot,
    prune_interned_text, split_operands,
};
pub use mir::{
    MirBlock, MirFunction, MirInstr, MirOp, MirPhi, MirTerminator, build_mir_from_ssa, lift_lir,
};
pub use pass::{Pass, PassManager, PassReport, PassStage};
pub use provenance::*;
pub use snapshot::*;
pub use ssa::{
    SsaProgram, SsaStmt, VarProgram, VarStmt, construct_ssa, lir_block_starts,
    var_program_from_lir, var_program_from_mir,
};
pub use types::*;

pub use verify::{VerifyError, verify_mir, verify_ssa};
