//! Tier 2 — block-structured SSA MIR.
//!
//! Phase A pipeline (the only legal order):
//! `LIR (named RegOrSlot) -> Real BasicBlock CFG -> Liveness-Filtered Braun
//! SSA -> Block-Structured MIR`. ValueIds are allocated by the SSA renamer,
//! never by a linear register map. Undefined inputs are materialized as
//! entry-block `Param(RegOrSlot)` values; there is no `ValueId(0)` fallback
//! and a call's receiver is never its own `def`.

use crate::cfg::Terminator;
use crate::ids::{BlockId, ClassId, FuncId, PoolIdx, ValueId};
use crate::lir::{CallKind, LirInstruction, LirOp, RegOrSlot, parse_reg_or_slot};
use crate::types::{DartType, Representation, ValueTypeInfo};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// One operand of an arithmetic instruction (Phase O.1): immediates are
/// preserved verbatim instead of being dropped at LIR->MIR lowering
/// (`add x18, x12, #0x10` must not degrade to `add(v12)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MirArg {
    Val(ValueId),
    Imm(i64),
}

impl MirArg {
    pub fn value(self) -> Option<ValueId> {
        match self {
            MirArg::Val(v) => Some(v),
            MirArg::Imm(_) => None,
        }
    }
}

/// Comparison kind for `BranchCond::Cmp` (Phase O.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CmpKind {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Ult,
    Ule,
    Ugt,
    Uge,
    /// FP ordered (`b.vc` after `fcmp`): neither operand is NaN.
    Ordered,
    /// FP unordered (`b.vs` after `fcmp`): at least one operand is NaN.
    Unordered,
    /// Integer overflow (`b.vs` after `subs`/`adds`/`cmp`).
    Overflow,
    /// Integer no-overflow (`b.vc` after `subs`/`adds`/`cmp`).
    NoOverflow,
}

impl CmpKind {
    pub fn negate(self) -> CmpKind {
        match self {
            CmpKind::Eq => CmpKind::Ne,
            CmpKind::Ne => CmpKind::Eq,
            CmpKind::Lt => CmpKind::Ge,
            CmpKind::Le => CmpKind::Gt,
            CmpKind::Gt => CmpKind::Le,
            CmpKind::Ge => CmpKind::Lt,
            CmpKind::Ult => CmpKind::Uge,
            CmpKind::Ule => CmpKind::Ugt,
            CmpKind::Ugt => CmpKind::Ule,
            CmpKind::Uge => CmpKind::Ult,
            CmpKind::Ordered => CmpKind::Unordered,
            CmpKind::Unordered => CmpKind::Ordered,
            CmpKind::Overflow => CmpKind::NoOverflow,
            CmpKind::NoOverflow => CmpKind::Overflow,
        }
    }
    /// Dart operator glyph for this comparison.
    pub fn glyph(self) -> &'static str {
        match self {
            CmpKind::Eq => "==",
            CmpKind::Ne => "!=",
            CmpKind::Lt | CmpKind::Ult => "<",
            CmpKind::Le | CmpKind::Ule => "<=",
            CmpKind::Gt | CmpKind::Ugt => ">",
            CmpKind::Ge | CmpKind::Uge => ">=",
            CmpKind::Ordered => "is-ordered-with",
            CmpKind::Unordered => "is-unordered-with",
            CmpKind::Overflow => "overflows",
            CmpKind::NoOverflow => "not-overflows",
        }
    }
    /// Map an ARM64 condition-code suffix (`eq`, `hs`, `lo`, ...) to a kind.
    pub fn from_suffix(suffix: &str) -> Option<CmpKind> {
        Some(match suffix.trim().trim_start_matches("b.") {
            "eq" => CmpKind::Eq,
            "ne" => CmpKind::Ne,
            "lt" => CmpKind::Lt,
            "le" => CmpKind::Le,
            "gt" => CmpKind::Gt,
            "ge" => CmpKind::Ge,
            "hs" | "cs" => CmpKind::Uge,
            "lo" | "cc" => CmpKind::Ult,
            "hi" => CmpKind::Ugt,
            "ls" => CmpKind::Ule,
            "vc" => CmpKind::NoOverflow,
            "vs" => CmpKind::Overflow,
            _ => return None,
        })
    }
}

/// Branch condition carried directly by `MirTerminator::Branch` (Phase O.3),
/// replacing the old guess from the last `Compare` in the block (which left
/// every `tbz`/`cbz` as `/*cond*/ true`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BranchCond {
    Cmp {
        kind: CmpKind,
        lhs: MirArg,
        rhs: MirArg,
    },
    Zero(MirArg),
    NonZero(MirArg),
    BitZero {
        val: MirArg,
        bit: u8,
    },
    BitNonZero {
        val: MirArg,
        bit: u8,
    },
    /// Condition could not be determined from the block (verify warns).
    Unknown(String),
}

impl Default for BranchCond {
    fn default() -> Self {
        BranchCond::Unknown(String::new())
    }
}

impl BranchCond {
    /// Exact logical negation of this condition.
    pub fn negate(&self) -> BranchCond {
        match self {
            BranchCond::Cmp { kind, lhs, rhs } => BranchCond::Cmp {
                kind: kind.negate(),
                lhs: *lhs,
                rhs: *rhs,
            },
            BranchCond::Zero(v) => BranchCond::NonZero(*v),
            BranchCond::NonZero(v) => BranchCond::Zero(*v),
            BranchCond::BitZero { val, bit } => BranchCond::BitNonZero {
                val: *val,
                bit: *bit,
            },
            BranchCond::BitNonZero { val, bit } => BranchCond::BitZero {
                val: *val,
                bit: *bit,
            },
            BranchCond::Unknown(s) => BranchCond::Unknown(s.clone()),
        }
    }
    pub fn is_unknown(&self) -> bool {
        matches!(self, BranchCond::Unknown(_))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MirOp {
    /// Entry-block parameter for a `RegOrSlot` read before any definition.
    Param(RegOrSlot),
    Phi {
        incoming: Vec<(BlockId, ValueId)>,
    },
    ConstNull,
    ConstString {
        value: String,
    },
    ConstInt {
        value: i64,
    },
    ConstDouble {
        bits: u64,
    },
    ConstBool {
        value: bool,
    },
    /// Operand that could not be resolved to any SSA value at MIR lowering
    /// (not a Param/Phi/def, not an immediate, not the zero register).
    /// Carries a fresh `def` so downstream gaps telemetry can aggregate the
    /// raw register name; the value itself is null-like.
    UnresolvedRegister(String),
    DecompressPointer(ValueId),
    LoadClassId(ValueId),
    LocalLoad {
        offset: i64,
    },
    LocalStore {
        value: ValueId,
        offset: i64,
    },
    LoadStaticField {
        field: String,
    },
    StoreStaticField {
        field: String,
        value: ValueId,
    },
    InitLateFinalStaticField {
        field: String,
    },
    LoadGlobal {
        name: String,
    },
    DispatchLoad {
        offset: String,
    },
    IndirectCall(ValueId),
    Arithmetic {
        op: String,
        args: Vec<MirArg>,
    },
    LoadPool {
        pool: PoolIdx,
        note: String,
    },
    LoadField {
        base: ValueId,
        offset: u32,
    },
    StoreField {
        base: ValueId,
        offset: u32,
        value: ValueId,
    },
    ArrayLoad {
        base: ValueId,
        index: ValueId,
    },
    ArrayStore {
        base: ValueId,
        index: ValueId,
        value: ValueId,
    },
    AllocObject {
        class_id: Option<ClassId>,
        class_hint: String,
        type_args: String,
        fast_path_tlab: bool,
    },
    CallStatic {
        target: Option<FuncId>,
        selector: String,
        args: Vec<ValueId>,
    },
    CallDispatchTable {
        receiver: Option<ValueId>,
        selector_offset: u32,
        class_hint: String,
        args: Vec<ValueId>,
    },
    CallSwitchable {
        receiver: Option<ValueId>,
        selector: String,
        pool: Option<PoolIdx>,
        args_desc: Option<PoolIdx>,
        args: Vec<ValueId>,
    },
    CallClosure {
        closure: ValueId,
        args: Vec<ValueId>,
    },
    CallRuntimeStub {
        stub: String,
        target: Option<FuncId>,
    },
    SmiTag(ValueId),
    SmiUntag(ValueId),
    BoxInt64(ValueId),
    UnboxInt64(ValueId),
    BoxDouble(ValueId),
    UnboxDouble(ValueId),
    Compare {
        lhs: ValueId,
        rhs: ValueId,
    },
    Branch {
        kind: String,
        target: Option<u64>,
    },
    Return(Option<ValueId>),
    Move(ValueId),
    OpaqueAsm {
        addr: u64,
        disasm: String,
        reason: String,
    },
    Nop,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MirInstr {
    pub id: usize,
    pub addr: Option<u64>,
    pub op: MirOp,
    pub def: Option<ValueId>,
    pub uses: Vec<ValueId>,
    pub ty: DartType,
    #[serde(default)]
    pub repr: Representation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MirPhi {
    pub def: ValueId,
    pub var: String,
    pub incoming: Vec<(BlockId, ValueId)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MirTerminator {
    Fallthrough(BlockId),
    Branch {
        #[serde(default)]
        cond: BranchCond,
        then: BlockId,
        otherwise: BlockId,
    },
    Return,
    Unreachable,
}

impl From<Terminator> for MirTerminator {
    fn from(t: Terminator) -> Self {
        match t {
            Terminator::Fallthrough(b) => MirTerminator::Fallthrough(b),
            Terminator::Branch { then, otherwise } => MirTerminator::Branch {
                cond: BranchCond::default(),
                then,
                otherwise,
            },
            Terminator::Return => MirTerminator::Return,
            Terminator::Unreachable => MirTerminator::Unreachable,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MirBlock {
    pub id: BlockId,
    pub phis: Vec<MirPhi>,
    pub instructions: Vec<MirInstr>,
    pub terminator: MirTerminator,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MirFunction {
    pub func_id: FuncId,
    pub addr: u64,
    pub name: String,
    pub entry: BlockId,
    pub params: Vec<(ValueId, RegOrSlot)>,
    pub blocks: BTreeMap<BlockId, MirBlock>,
    /// Flat concatenation of block instructions (block order) — kept for the
    /// many passes/emitters that walk linearly.
    pub instructions: Vec<MirInstr>,
    pub value_info: BTreeMap<ValueId, ValueTypeInfo>,
    /// Owner class of the lifted function (Phase T.3): lets the emitter
    /// resolve `this` (the `FpSlot(-8)` receiver param) field names by
    /// (ClassId, offset) instead of falling back to `field_0x..`.
    #[serde(default)]
    pub owner_class_id: Option<crate::ids::ClassId>,
    /// Entry param that is the method receiver (`this`): the source
    /// register of the `FpSlot(-8)` SetupParameters pair, resolved at
    /// build time (Phase T.3/U). Copy propagation rewrites receiver
    /// loads to this param, so emitters match on it directly.
    #[serde(default)]
    pub this_value: Option<ValueId>,
    pub opaque_count: usize,
    pub unresolved_reg_count: usize,
}

impl MirFunction {
    pub fn instruction_count(&self) -> usize {
        self.instructions.len()
    }
    pub fn opaque_ratio(&self) -> f64 {
        if self.instructions.is_empty() {
            0.0
        } else {
            self.opaque_count as f64 / self.instructions.len() as f64
        }
    }
    pub fn unresolved_reg_ratio(&self) -> f64 {
        if self.instructions.is_empty() {
            0.0
        } else {
            self.unresolved_reg_count as f64 / self.instructions.len() as f64
        }
    }
    pub fn effective_unsolved_ratio(&self) -> f64 {
        if self.instructions.is_empty() {
            0.0
        } else {
            (self.opaque_count + self.unresolved_reg_count) as f64 / self.instructions.len() as f64
        }
    }
    /// Re-sync block instruction lists from the flat list (after passes that
    /// remove/rewrite flat instructions). Block membership is preserved:
    /// instructions not present in any block anymore are dropped from blocks,
    /// and block-local order follows the flat order.
    pub fn sync_blocks_from_flat(&mut self) {
        if self.blocks.is_empty() {
            return;
        }
        let by_id: BTreeMap<usize, MirInstr> = self
            .instructions
            .iter()
            .map(|i| (i.id, i.clone()))
            .collect();
        for block in self.blocks.values_mut() {
            let kept: Vec<MirInstr> = block
                .instructions
                .iter()
                .filter_map(|i| by_id.get(&i.id).cloned())
                .collect();
            block.instructions = kept;
        }
    }
    pub fn cfg(&self) -> crate::cfg::Cfg {
        let mut cfg = crate::cfg::Cfg::new(self.entry);
        for (id, block) in &self.blocks {
            let term = match block.terminator {
                MirTerminator::Fallthrough(t) => Terminator::Fallthrough(t),
                MirTerminator::Branch {
                    then, otherwise, ..
                } => Terminator::Branch { then, otherwise },
                MirTerminator::Return => Terminator::Return,
                MirTerminator::Unreachable => Terminator::Unreachable,
            };
            cfg.add_block(*id, term);
        }
        for (id, block) in &self.blocks {
            match block.terminator {
                MirTerminator::Fallthrough(t) => cfg.add_edge(*id, t),
                MirTerminator::Branch {
                    then, otherwise, ..
                } => {
                    cfg.add_edge(*id, then);
                    cfg.add_edge(*id, otherwise);
                }
                _ => {}
            }
        }
        cfg
    }
}

fn parse_var_name(name: &str) -> RegOrSlot {
    if let Some(rest) = name.strip_prefix("reg:") {
        RegOrSlot::Reg(rest.parse().unwrap_or(0))
    } else if let Some(rest) = name.strip_prefix("fpreg:") {
        RegOrSlot::FpReg(rest.parse().unwrap_or(0))
    } else if let Some(rest) = name.strip_prefix("fp:") {
        RegOrSlot::FpSlot(rest.parse().unwrap_or(0))
    } else if let Some(rest) = name.strip_prefix("x15:") {
        RegOrSlot::X15Slot(rest.parse().unwrap_or(0))
    } else if let Some(rest) = name.strip_prefix("named:") {
        RegOrSlot::Named(crate::lir::intern_named(rest))
    } else {
        RegOrSlot::Named(crate::lir::intern_named(name))
    }
}

fn parse_imm(s: &str) -> Option<i64> {
    let t = s.trim();
    // Shifted immediate form (`#imm, lsl #shift`): fold when present.
    if let Some((imm_part, shift_part)) = t.split_once(',')
        && imm_part.trim().starts_with('#')
        && shift_part.trim().starts_with("lsl")
        && let Some(imm) = parse_imm(imm_part)
        && let Some(shift) = parse_imm(shift_part.trim().trim_start_matches("lsl").trim())
        && (0..64).contains(&shift)
    {
        return Some(imm << shift);
    }
    let t = t.strip_prefix('#').unwrap_or(t);
    if let Some(hex) = t.strip_prefix("0x") {
        // Capstone prints negative immediates as large hex (0xffff...f0 = -16).
        u64::from_str_radix(hex, 16).ok().map(|v| v as i64)
    } else if let Some(hex) = t.strip_prefix("-0x") {
        u64::from_str_radix(hex, 16)
            .ok()
            .map(|v| (0u64.wrapping_sub(v)) as i64)
    } else {
        t.parse().ok()
    }
}

/// Lower LIR to MIR via the correct Phase-A order:
/// LIR -> real CFG (`var_program_from_lir`) -> liveness-filtered Braun SSA
/// (`construct_ssa`) -> block-structured MIR (`build_mir_from_ssa`).
pub fn lift_lir(func_id: FuncId, addr: u64, name: &str, lir: &[LirInstruction]) -> MirFunction {
    let program = crate::ssa::var_program_from_lir(lir);
    let ssa = crate::ssa::construct_ssa(&program);
    build_mir_from_ssa(func_id, addr, name, lir, &program, &ssa)
}

/// Build block-structured MIR from an SSA program over LIR variables.
pub fn build_mir_from_ssa(
    func_id: FuncId,
    addr: u64,
    name: &str,
    lir: &[LirInstruction],
    program: &crate::ssa::VarProgram,
    ssa: &crate::ssa::SsaProgram,
) -> MirFunction {
    let mut opaque_count = 0usize;
    let mut unresolved_reg_count = 0usize;

    // Fresh ids for entry-block constants (immediates / xzr) start above all
    // SSA ids so they never collide with renamer allocations.
    let mut next_fresh: u64 = ssa
        .def_block
        .keys()
        .map(|v| v.get())
        .max()
        .unwrap_or(0)
        .saturating_add(1);
    // Params sorted by ValueId for determinism.
    let mut params: Vec<(ValueId, RegOrSlot)> = ssa
        .params
        .iter()
        .map(|(var, v)| (*v, parse_var_name(var)))
        .collect();
    params.sort();
    // Phase T.3/U: the receiver (`this`) is the source register of the
    // `x1 -> FpSlot(-8)` SetupParameters pair (instance methods only).
    let this_value = lir
        .iter()
        .filter(|ins| matches!(ins.op, crate::lir::LirOp::SetupParameters))
        .flat_map(|ins| crate::lir::setup_param_pairs(&ins.text, ins.asm_lines()))
        .find(|(_, d)| matches!(d, crate::lir::RegOrSlot::FpSlot(-8)))
        .and_then(|(u, _)| params.iter().find(|(_, s)| s == &u).map(|(v, _)| *v));

    // Entry constants are collected lazily; their instrs are prepended to the
    // entry block below.
    let mut const_values: BTreeMap<i64, ValueId> = BTreeMap::new();
    let mut const_instrs: Vec<MirInstr> = Vec::new();

    let mut blocks: BTreeMap<BlockId, MirBlock> = BTreeMap::new();
    // Phase U.1: Dart AOT stack calling convention - values stored to
    // X15/SP slots since the last call are that call's arguments
    // (offset-ascending; first slot is the receiver for instance calls).
    let mut stack_writes: BTreeMap<i64, ValueId> = BTreeMap::new();
    // Dominators for the all-or-nothing stack-args guard below: a slot
    // value may only become a call argument when its definition block
    // dominates the call block.
    let program_dom = program.cfg().dominators();
    let mut flat: Vec<MirInstr> = Vec::new();
    let mut next_id = 0usize;
    // SSA stmt lookup: label `i{idx}` -> stmt (non-phi), per block stmts are
    // already in program order.
    for (block_id, (term, _var_stmts)) in &program.blocks {
        let mut mterm: MirTerminator = (*term).clone().into();
        // Branch instruction text for this block (last LIR stmt), needed to
        // recover tbz/tbnz bit numbers that MirOp::Branch does not carry.
        let branch_text: std::sync::Arc<str> = _var_stmts
            .last()
            .and_then(|s| s.label.strip_prefix('i'))
            .and_then(|n| n.parse::<usize>().ok())
            .and_then(|idx| lir.get(idx))
            .map(|ins| ins.text.clone())
            .unwrap_or_else(|| std::sync::Arc::from(""));
        let mut block_instrs: Vec<MirInstr> = Vec::new();
        let mut phis: Vec<MirPhi> = Vec::new();

        if *block_id == program.entry {
            // Entry constants first (they dominate every use).
            for mut ci in const_instrs.drain(..) {
                ci.id = next_id;
                next_id += 1;
                block_instrs.push(ci);
            }
            for (v, slot) in &params {
                block_instrs.push(MirInstr {
                    id: next_id,
                    addr: None,
                    op: MirOp::Param(slot.clone()),
                    def: Some(*v),
                    uses: Vec::new(),
                    ty: DartType::bottom(),
                    repr: Representation::Unknown,
                });
                next_id += 1;
            }
        }

        if let Some(ssa_stmts) = ssa.blocks.get(block_id) {
            for stmt in ssa_stmts {
                if stmt.is_phi {
                    let incoming: Vec<(BlockId, ValueId)> =
                        stmt.incoming.iter().map(|(b, v)| (*b, *v)).collect();
                    if let Some(def) = stmt.def {
                        phis.push(MirPhi {
                            def,
                            var: stmt.label.clone(),
                            incoming: incoming.clone(),
                        });
                        block_instrs.push(MirInstr {
                            id: next_id,
                            addr: None,
                            op: MirOp::Phi { incoming },
                            def: Some(def),
                            uses: stmt.incoming.values().copied().collect(),
                            ty: DartType::bottom(),
                            repr: Representation::Unknown,
                        });
                        next_id += 1;
                    }
                    continue;
                }
                let Some(idx) = stmt
                    .label
                    .strip_prefix('i')
                    .and_then(|s| s.parse::<usize>().ok())
                else {
                    continue;
                };
                let Some(ins) = lir.get(idx) else {
                    continue;
                };
                // External unconditional branch lowered as Terminator::Return
                // by `var_program_from_lir`: emit CallStatic(target) + Return(call_def).
                if matches!(mterm, MirTerminator::Return)
                    && let LirOp::Branch {
                        kind,
                        target: Some(t),
                    } = &ins.op
                    && &**kind == "b"
                {
                    let r0_val = stmt.uses.first().copied().unwrap_or_else(|| {
                        let v = ValueId::new(next_fresh);
                        next_fresh += 1;
                        const_instrs.push(MirInstr {
                            id: 0,
                            addr: None,
                            op: MirOp::ConstNull,
                            def: Some(v),
                            uses: Vec::new(),
                            ty: DartType::bottom(),
                            repr: Representation::Unknown,
                        });
                        v
                    });
                    let ret_val = ValueId::new(next_fresh);
                    next_fresh += 1;
                    let call_args = if stack_writes.is_empty() {
                        vec![r0_val]
                    } else if stack_writes.values().all(|v| {
                        ssa.def_block.get(v).is_some_and(|db| {
                            *db == *block_id
                                || program_dom.get(block_id).is_some_and(|s| s.contains(db))
                        })
                    }) {
                        stack_writes.values().copied().collect()
                    } else {
                        vec![r0_val]
                    };
                    stack_writes.clear();
                    block_instrs.push(MirInstr {
                        id: next_id,
                        addr: Some(ins.addr),
                        op: MirOp::CallStatic {
                            target: Some(FuncId::new(*t)),
                            selector: String::new(),
                            args: call_args.clone(),
                        },
                        def: Some(ret_val),
                        uses: call_args,
                        ty: DartType::bottom(),
                        repr: Representation::Unknown,
                    });
                    next_id += 1;
                    block_instrs.push(MirInstr {
                        id: next_id,
                        addr: Some(ins.addr),
                        op: MirOp::Return(Some(ret_val)),
                        def: None,
                        uses: vec![ret_val],
                        ty: DartType::bottom(),
                        repr: Representation::Unknown,
                    });
                    next_id += 1;
                    continue;
                }
                // Entry constants discovered while lowering THIS block must be
                // in the entry block, not here: handled by pre-scanning below.
                let (mut op, unresolved) = lower_op(
                    ins,
                    stmt,
                    &mut const_values,
                    &mut const_instrs,
                    &mut next_fresh,
                );
                // Phase U.1 stack-arg recovery (see stack_writes above).
                if let LirOp::LocalStore { offset, .. } = &ins.op {
                    let lower_text = ins.text.to_ascii_lowercase();
                    let is_x15 = lower_text.contains("[x15") || lower_text.contains("[sp");
                    if is_x15 && let Some(v) = stmt.uses.first().copied() {
                        stack_writes.insert(*offset, v);
                    }
                }
                let mut applied_uses: Option<Vec<ValueId>> = None;
                let stack_applies = !stack_writes.is_empty()
                    && stack_writes.values().all(|v| {
                        ssa.def_block.get(v).is_some_and(|db| {
                            *db == *block_id
                                || program_dom.get(block_id).is_some_and(|s| s.contains(db))
                        })
                    });
                if stack_applies {
                    let slots: Vec<ValueId> = stack_writes.values().copied().collect();
                    match &mut op {
                        MirOp::CallStatic { args, .. } => {
                            *args = slots.clone();
                            applied_uses = Some(slots);
                        }
                        MirOp::CallSwitchable { receiver, args, .. } => {
                            *receiver = Some(slots[0]);
                            *args = slots[1..].to_vec();
                            applied_uses = Some(slots);
                        }
                        MirOp::CallDispatchTable { receiver, args, .. } => {
                            *receiver = Some(slots[0]);
                            *args = slots[1..].to_vec();
                            applied_uses = Some(slots);
                        }
                        MirOp::CallClosure { args, .. } => {
                            *args = slots.clone();
                            applied_uses = Some(slots);
                        }
                        _ => {}
                    }
                }
                if matches!(
                    op,
                    MirOp::CallStatic { .. }
                        | MirOp::CallSwitchable { .. }
                        | MirOp::CallDispatchTable { .. }
                        | MirOp::CallClosure { .. }
                        | MirOp::CallRuntimeStub { .. }
                        | MirOp::IndirectCall(_)
                ) {
                    stack_writes.clear();
                }
                unresolved_reg_count += unresolved;
                if matches!(ins.op, LirOp::Opaque { .. } | LirOp::Raw) {
                    opaque_count += 1;
                }
                block_instrs.push(MirInstr {
                    id: next_id,
                    addr: Some(ins.addr),
                    op,
                    def: stmt.def,
                    uses: applied_uses.unwrap_or_else(|| stmt.uses.clone()),
                    ty: DartType::bottom(),
                    repr: Representation::Unknown,
                });
                next_id += 1;
            }
        }
        if let MirTerminator::Branch { cond, .. } = &mut mterm {
            *cond = compute_branch_cond(&block_instrs, &branch_text);
        }
        blocks.insert(
            *block_id,
            MirBlock {
                id: *block_id,
                phis,
                instructions: block_instrs,
                terminator: mterm,
            },
        );
    }

    // Second chance for Unknown branch conditions: the compare may sit in a
    // predecessor block (block split between `cmp` and `b.cond`).
    {
        let preds: BTreeMap<BlockId, Vec<BlockId>> = {
            let mut m: BTreeMap<BlockId, Vec<BlockId>> = BTreeMap::new();
            for (id, block) in &blocks {
                let succs: Vec<BlockId> = match &block.terminator {
                    MirTerminator::Fallthrough(t) => vec![*t],
                    MirTerminator::Branch {
                        then, otherwise, ..
                    } => {
                        vec![*then, *otherwise]
                    }
                    _ => Vec::new(),
                };
                for s in succs {
                    m.entry(s).or_default().push(*id);
                }
            }
            m
        };
        let unknown_blocks: Vec<BlockId> = blocks
            .iter()
            .filter(|(_, b)| {
                matches!(&b.terminator, MirTerminator::Branch { cond, .. } if cond.is_unknown())
            })
            .map(|(id, _)| *id)
            .collect();
        for bid in unknown_blocks {
            let kind: Option<CmpKind> = blocks.get(&bid).and_then(|b| {
                b.instructions.iter().rev().find_map(|i| match &i.op {
                    MirOp::Branch { kind, .. } => CmpKind::from_suffix(kind),
                    _ => None,
                })
            });
            let Some(ck) = kind else { continue };
            let mut found: Option<BranchCond> = None;
            // BFS over predecessors up to depth 3 (compare may sit several
            // empty branch blocks above the `b.cond`).
            let mut cand_preds: Vec<BlockId> = Vec::new();
            {
                let mut seen: std::collections::BTreeSet<BlockId> =
                    std::collections::BTreeSet::from([bid]);
                let mut frontier: Vec<BlockId> = preds.get(&bid).cloned().unwrap_or_default();
                for _depth in 0..3 {
                    let mut next: Vec<BlockId> = Vec::new();
                    for p in frontier {
                        if seen.insert(p) {
                            cand_preds.push(p);
                            if let Some(pp) = preds.get(&p) {
                                next.extend(pp.iter().copied());
                            }
                        }
                    }
                    frontier = next;
                    if frontier.is_empty() {
                        break;
                    }
                }
            }
            {
                for p in &cand_preds {
                    if let Some(pb) = blocks.get(p) {
                        let fp_only = matches!(ck, CmpKind::Ordered | CmpKind::Unordered);
                        for ins in pb.instructions.iter().rev() {
                            if !fp_only && let MirOp::Compare { lhs, rhs } = &ins.op {
                                found = Some(BranchCond::Cmp {
                                    kind: ck,
                                    lhs: MirArg::Val(*lhs),
                                    rhs: MirArg::Val(*rhs),
                                });
                                break;
                            }
                            if let MirOp::Arithmetic { op, args } = &ins.op
                                && op == "fcmp"
                                && args.len() >= 2
                            {
                                let kind = match ck {
                                    CmpKind::Overflow => CmpKind::Unordered,
                                    CmpKind::NoOverflow => CmpKind::Ordered,
                                    other => other,
                                };
                                found = Some(BranchCond::Cmp {
                                    kind,
                                    lhs: args[0],
                                    rhs: args[1],
                                });
                                break;
                            }
                            if !fp_only
                                && let (MirOp::Arithmetic { op, .. }, Some(def)) =
                                    (&ins.op, ins.def)
                                && matches!(op.as_str(), "subs" | "ands" | "adds" | "eors")
                            {
                                found = Some(BranchCond::Cmp {
                                    kind: ck,
                                    lhs: MirArg::Val(def),
                                    rhs: MirArg::Imm(0),
                                });
                                break;
                            }
                        }
                    }
                    if found.is_some() {
                        break;
                    }
                }
            }
            if let (Some(fc), Some(block)) = (found, blocks.get_mut(&bid))
                && let MirTerminator::Branch { cond, .. } = &mut block.terminator
            {
                *cond = fc;
            }
        }
    }

    // Entry constants discovered while lowering later blocks still must
    // dominate every use: prepend them to the entry block, then rebuild the
    // flat list in block order with sequential ids (single source of truth).
    if !const_instrs.is_empty()
        && let Some(eb) = blocks.get_mut(&program.entry)
    {
        let mut extra: Vec<MirInstr> = std::mem::take(&mut const_instrs);
        extra.append(&mut eb.instructions);
        eb.instructions = extra;
    }
    {
        let mut seq = 0usize;
        let mut ordered: Vec<BlockId> = blocks.keys().copied().collect();
        ordered.sort();
        // Entry block first so flat order is program order.
        ordered.sort_by_key(|b| *b != program.entry);
        for bid in ordered {
            if let Some(b) = blocks.get_mut(&bid) {
                for ins in &mut b.instructions {
                    ins.id = seq;
                    seq += 1;
                    flat.push(ins.clone());
                }
            }
        }
    }

    let mut value_info: BTreeMap<ValueId, ValueTypeInfo> = BTreeMap::new();
    for ins in &flat {
        if let Some(d) = ins.def {
            value_info.entry(d).or_default();
        }
    }

    MirFunction {
        func_id,
        addr,
        name: name.to_owned(),
        entry: program.entry,
        params,
        blocks,
        instructions: flat,
        value_info,
        owner_class_id: None,
        this_value,
        opaque_count,
        unresolved_reg_count,
    }
}

/// Determine the branch condition of a block from its lowered instructions
/// plus the raw branch text (for `tbz` bit numbers). Falls back to the last
/// `Compare`, then to flag-setting arithmetic (`subs`/`ands`/`adds` whose
/// result compared against zero drives `b.cond`).
fn compute_branch_cond(instrs: &[MirInstr], branch_text: &str) -> BranchCond {
    let Some(br) = instrs
        .iter()
        .rev()
        .find(|i| matches!(i.op, MirOp::Branch { .. }))
    else {
        return BranchCond::Unknown(String::new());
    };
    let MirOp::Branch { kind, .. } = &br.op else {
        return BranchCond::Unknown(String::new());
    };
    let use0 = br
        .uses
        .first()
        .copied()
        .map(MirArg::Val)
        .unwrap_or(MirArg::Imm(0));
    match kind.as_str() {
        "tbz" | "tbnz" => {
            let bit: u8 = branch_text
                .split(',')
                .nth(1)
                .and_then(|t| t.trim().trim_start_matches('#').parse().ok())
                .unwrap_or(0);
            if kind == "tbz" {
                BranchCond::BitZero { val: use0, bit }
            } else {
                BranchCond::BitNonZero { val: use0, bit }
            }
        }
        "cbz" => BranchCond::Zero(use0),
        "cbnz" => BranchCond::NonZero(use0),
        _ if kind.starts_with("b.") => {
            let Some(ck) = CmpKind::from_suffix(kind) else {
                return BranchCond::Unknown(kind.clone());
            };
            // Last Compare before the branch. `b.vc`/`b.vs` mean integer
            // overflow here; after `fcmp` they mean FP ordered/unordered.
            for ins in instrs.iter().rev() {
                if matches!(ins.op, MirOp::Branch { .. }) {
                    continue;
                }
                if let MirOp::Compare { lhs, rhs } = &ins.op {
                    return BranchCond::Cmp {
                        kind: ck,
                        lhs: MirArg::Val(*lhs),
                        rhs: MirArg::Val(*rhs),
                    };
                }
                if let MirOp::Arithmetic { op, args } = &ins.op
                    && op == "fcmp"
                    && args.len() >= 2
                {
                    let kind = match ck {
                        CmpKind::Overflow => CmpKind::Unordered,
                        CmpKind::NoOverflow => CmpKind::Ordered,
                        other => other,
                    };
                    return BranchCond::Cmp {
                        kind,
                        lhs: args[0],
                        rhs: args[1],
                    };
                }
                if let MirOp::Arithmetic { op, args } = &ins.op
                    && matches!(op.as_str(), "subs" | "ands" | "adds" | "eors")
                {
                    if matches!(ck, CmpKind::Overflow | CmpKind::NoOverflow) && args.len() >= 2 {
                        return BranchCond::Cmp {
                            kind: ck,
                            lhs: args[0],
                            rhs: args[1],
                        };
                    }
                    if let Some(def) = ins.def {
                        return BranchCond::Cmp {
                            kind: ck,
                            lhs: MirArg::Val(def),
                            rhs: MirArg::Imm(0),
                        };
                    }
                }
            }
            BranchCond::Unknown(kind.clone())
        }
        other => BranchCond::Unknown(other.to_owned()),
    }
}

fn lower_op(
    ins: &LirInstruction,
    stmt: &crate::ssa::SsaStmt,
    const_values: &mut BTreeMap<i64, ValueId>,
    const_instrs: &mut Vec<MirInstr>,
    next_fresh: &mut u64,
) -> (MirOp, usize) {
    let uses = &stmt.uses;
    let use_at = |i: usize| -> Option<ValueId> { uses.get(i).copied() };
    let mut unresolved = 0usize;
    fn unresolved_value_instr(
        raw: &str,
        const_instrs: &mut Vec<MirInstr>,
        next_fresh: &mut u64,
    ) -> ValueId {
        let v = ValueId::new(*next_fresh);
        *next_fresh += 1;
        const_instrs.push(MirInstr {
            id: usize::MAX,
            addr: None,
            op: MirOp::UnresolvedRegister(raw.trim().to_owned()),
            def: Some(v),
            uses: Vec::new(),
            ty: DartType::bottom(),
            repr: Representation::Unknown,
        });
        v
    }
    let zero = |const_values: &mut BTreeMap<i64, ValueId>,
                const_instrs: &mut Vec<MirInstr>,
                next_fresh: &mut u64|
     -> ValueId {
        if let Some(v) = const_values.get(&0) {
            return *v;
        }
        let v = ValueId::new(*next_fresh);
        *next_fresh += 1;
        const_values.insert(0, v);
        const_instrs.push(MirInstr {
            id: usize::MAX,
            addr: None,
            op: MirOp::ConstInt { value: 0 },
            def: Some(v),
            uses: Vec::new(),
            ty: DartType::bottom(),
            repr: Representation::Unknown,
        });
        v
    };

    // Resolve an operand string to its SSA value by RegOrSlot identity.
    // Missing operands are classified honestly: zero-register/immediate
    // operands materialize as the correct entry constant (NOT unresolved),
    // anything else increments `unresolved_reg_count`.
    let resolve = |raw: &str,
                   unresolved: &mut usize,
                   const_values: &mut BTreeMap<i64, ValueId>,
                   const_instrs: &mut Vec<MirInstr>,
                   next_fresh: &mut u64|
     -> ValueId {
        if let Some(slot) = parse_reg_or_slot(raw)
            && let Some(p) = ins.uses().iter().position(|u| u == &slot)
            && let Some(v) = uses.get(p)
        {
            return *v;
        }
        let t = raw.trim();
        if t == "xzr" || t == "wzr" {
            return zero(const_values, const_instrs, next_fresh);
        }
        if let Some(imm) = parse_imm(t).or_else(|| t.parse::<i64>().ok()) {
            if let Some(v) = const_values.get(&imm) {
                return *v;
            }
            let v = ValueId::new(*next_fresh);
            *next_fresh += 1;
            const_values.insert(imm, v);
            const_instrs.push(MirInstr {
                id: usize::MAX,
                addr: None,
                op: MirOp::ConstInt { value: imm },
                def: Some(v),
                uses: Vec::new(),
                ty: DartType::bottom(),
                repr: Representation::Unknown,
            });
            return v;
        }
        *unresolved += 1;
        // Materialize the unresolved operand as its own SSA value whose
        // defining op records the raw register name, so audit-gaps can
        // aggregate it (previously this silently became the shared zero
        // constant and `top_unresolved_reg` was always empty).
        unresolved_value_instr(t, const_instrs, next_fresh)
    };

    // Resolve a textual arithmetic operand to a `MirArg`, preserving
    // immediates verbatim (Phase O.1) instead of dropping them.
    let mir_arg = |raw: &str,
                   unresolved: &mut usize,
                   const_values: &mut BTreeMap<i64, ValueId>,
                   const_instrs: &mut Vec<MirInstr>,
                   next_fresh: &mut u64|
     -> Option<MirArg> {
        let t = raw.trim();
        if t.is_empty() {
            return None;
        }
        if let Some(slot) = parse_reg_or_slot(t)
            && let Some(p) = ins.uses().iter().position(|u| u == &slot)
            && let Some(v) = uses.get(p)
        {
            return Some(MirArg::Val(*v));
        }
        // Named special registers (thr/pp/heap/null) still resolve via
        // their SSA param when present in uses; fall through to resolve.
        if t == "xzr" || t == "wzr" {
            return Some(MirArg::Imm(0));
        }
        if let Some(imm) = parse_imm(t).or_else(|| t.parse::<i64>().ok()) {
            return Some(MirArg::Imm(imm));
        }
        // FP zero immediate (`fcmp d0, #0.0`): the only float literal an
        // integer MirArg can represent faithfully.
        if let Ok(f) = t.trim_start_matches('#').parse::<f64>()
            && f == 0.0
        {
            return Some(MirArg::Imm(0));
        }
        // ARM condition-code operand (`cset x2, eq`): encode numerically.
        let code = match t {
            "eq" => Some(0),
            "ne" => Some(1),
            "hs" | "cs" => Some(2),
            "lo" | "cc" => Some(3),
            "mi" => Some(4),
            "pl" => Some(5),
            "vs" => Some(6),
            "vc" => Some(7),
            "hi" => Some(8),
            "ls" => Some(9),
            "ge" => Some(10),
            "lt" => Some(11),
            "gt" => Some(12),
            "le" => Some(13),
            "al" => Some(14),
            _ => None,
        };
        if let Some(c) = code {
            return Some(MirArg::Imm(c));
        }
        Some(MirArg::Val(resolve(
            t,
            unresolved,
            const_values,
            const_instrs,
            next_fresh,
        )))
    };

    let op = match &ins.op {
        LirOp::ConstNull { .. } => MirOp::ConstNull,
        LirOp::ConstString { value, .. } => MirOp::ConstString {
            value: value.to_string(),
        },
        LirOp::ConstInt { value, .. } => MirOp::ConstInt { value: *value },
        LirOp::ConstDouble { bits, .. } => MirOp::ConstDouble { bits: *bits },
        LirOp::ConstBool { value, .. } => MirOp::ConstBool { value: *value },
        LirOp::DecompressPointer(r) => MirOp::DecompressPointer(resolve(
            r,
            &mut unresolved,
            const_values,
            const_instrs,
            next_fresh,
        )),
        LirOp::LoadClassId { src, .. } => MirOp::LoadClassId(resolve(
            src,
            &mut unresolved,
            const_values,
            const_instrs,
            next_fresh,
        )),
        LirOp::LocalLoad { offset, .. } => MirOp::LocalLoad { offset: *offset },
        LirOp::LocalStore { reg, offset } => MirOp::LocalStore {
            value: resolve(reg, &mut unresolved, const_values, const_instrs, next_fresh),
            offset: *offset,
        },
        LirOp::LoadStaticField { field, .. } => MirOp::LoadStaticField {
            field: field.clone(),
        },
        LirOp::StoreStaticField { field, value } => MirOp::StoreStaticField {
            field: field.clone(),
            value: resolve(
                value,
                &mut unresolved,
                const_values,
                const_instrs,
                next_fresh,
            ),
        },
        LirOp::InitLateFinalStaticField { field, .. } => MirOp::InitLateFinalStaticField {
            field: field.clone(),
        },
        LirOp::LoadGlobal { name, .. } => MirOp::LoadGlobal { name: name.clone() },
        LirOp::DispatchLoad { offset, .. } => MirOp::DispatchLoad {
            offset: offset.clone(),
        },
        LirOp::IndirectCall(r) => MirOp::IndirectCall(resolve(
            r,
            &mut unresolved,
            const_values,
            const_instrs,
            next_fresh,
        )),
        LirOp::Arithmetic { op, lhs, rhs, .. } => {
            let mut args: Vec<MirArg> = Vec::new();
            for raw in [&**lhs, &**rhs] {
                if let Some(a) =
                    mir_arg(raw, &mut unresolved, const_values, const_instrs, next_fresh)
                {
                    args.push(a);
                }
            }
            // Unary forms (`neg x0, x1` -> lhs only) and cset-family keep
            // their single encoded operand; binary forms have two args.
            MirOp::Arithmetic {
                op: op.to_string(),
                args,
            }
        }
        LirOp::TernaryArith(t) => {
            let mut args: Vec<MirArg> = Vec::new();
            for raw in [&*t.lhs, &*t.rhs, &*t.acc] {
                if let Some(a) =
                    mir_arg(raw, &mut unresolved, const_values, const_instrs, next_fresh)
                {
                    args.push(a);
                }
            }
            MirOp::Arithmetic {
                op: t.op.to_string(),
                args,
            }
        }
        LirOp::TypeArgs { value: note, .. } => MirOp::LoadPool {
            pool: ins
                .pool_refs()
                .first()
                .copied()
                .unwrap_or_else(|| PoolIdx::new(0)),
            note: note.to_string(),
        },
        LirOp::LoadClass { class: note, .. } => MirOp::LoadPool {
            pool: ins
                .pool_refs()
                .first()
                .copied()
                .unwrap_or_else(|| PoolIdx::new(0)),
            note: note.clone(),
        },
        LirOp::LoadPool { pool, note, .. } => MirOp::LoadPool {
            pool: *pool,
            note: note.to_string(),
        },
        LirOp::LoadField { base, offset, .. } => MirOp::LoadField {
            base: resolve(
                base,
                &mut unresolved,
                const_values,
                const_instrs,
                next_fresh,
            ),
            offset: *offset,
        },
        LirOp::StoreField {
            base,
            offset,
            value,
        } => MirOp::StoreField {
            base: resolve(
                base,
                &mut unresolved,
                const_values,
                const_instrs,
                next_fresh,
            ),
            offset: *offset,
            value: resolve(
                value,
                &mut unresolved,
                const_values,
                const_instrs,
                next_fresh,
            ),
        },
        LirOp::ArrayLoad { base, index, .. } => MirOp::ArrayLoad {
            base: resolve(
                base,
                &mut unresolved,
                const_values,
                const_instrs,
                next_fresh,
            ),
            index: resolve(
                index,
                &mut unresolved,
                const_values,
                const_instrs,
                next_fresh,
            ),
        },
        LirOp::ArrayStore { base, index, value } => MirOp::ArrayStore {
            base: resolve(
                base,
                &mut unresolved,
                const_values,
                const_instrs,
                next_fresh,
            ),
            index: resolve(
                index,
                &mut unresolved,
                const_values,
                const_instrs,
                next_fresh,
            ),
            value: resolve(
                value,
                &mut unresolved,
                const_values,
                const_instrs,
                next_fresh,
            ),
        },
        LirOp::AllocObject { class, .. } => MirOp::AllocObject {
            class_id: None,
            class_hint: class.clone(),
            type_args: String::new(),
            fast_path_tlab: ins
                .asm_lines()
                .iter()
                .any(|a| a.contains("THR") || a.to_ascii_lowercase().contains("top")),
        },
        LirOp::Call(c) => {
            let selector: &std::sync::Arc<str> = &c.selector;
            let target = c.target;
            let target_name: &std::sync::Arc<str> = &c.target_name;
            let kind = &c.kind;
            let pool = c.pool;
            let args_desc = &c.args_desc;
            let callee = target.map(FuncId::new);
            match kind {
                CallKind::Static => MirOp::CallStatic {
                    target: callee,
                    selector: if target_name.is_empty() {
                        selector.to_string()
                    } else {
                        target_name.to_string()
                    },
                    args: uses.clone(),
                },
                CallKind::RuntimeStub => MirOp::CallRuntimeStub {
                    stub: selector.to_string(),
                    target: callee,
                },
                CallKind::Closure => MirOp::CallClosure {
                    closure: use_at(0)
                        .unwrap_or_else(|| zero(const_values, const_instrs, next_fresh)),
                    args: uses.iter().skip(1).copied().collect(),
                },
                CallKind::DispatchTable => MirOp::CallDispatchTable {
                    receiver: use_at(0),
                    selector_offset: 0,
                    class_hint: selector.to_string(),
                    args: uses.iter().skip(1).copied().collect(),
                },
                CallKind::Switchable | CallKind::Dynamic => MirOp::CallSwitchable {
                    receiver: use_at(0),
                    selector: selector.to_string(),
                    pool: pool.or_else(|| ins.pool_refs().first().copied()),
                    args_desc: *args_desc,
                    args: uses.iter().skip(1).copied().collect(),
                },
            }
        }
        LirOp::SmiTag(r) => MirOp::SmiTag(resolve(
            r,
            &mut unresolved,
            const_values,
            const_instrs,
            next_fresh,
        )),
        LirOp::SmiUntag { src, .. } => MirOp::SmiUntag(resolve(
            src,
            &mut unresolved,
            const_values,
            const_instrs,
            next_fresh,
        )),
        LirOp::BoxInt64 { src, .. } => MirOp::BoxInt64(resolve(
            src,
            &mut unresolved,
            const_values,
            const_instrs,
            next_fresh,
        )),
        LirOp::UnboxInt64 { src, .. } => MirOp::UnboxInt64(resolve(
            src,
            &mut unresolved,
            const_values,
            const_instrs,
            next_fresh,
        )),
        LirOp::BoxDouble { src, .. } => MirOp::BoxDouble(resolve(
            src,
            &mut unresolved,
            const_values,
            const_instrs,
            next_fresh,
        )),
        LirOp::UnboxDouble { src, .. } => MirOp::UnboxDouble(resolve(
            src,
            &mut unresolved,
            const_values,
            const_instrs,
            next_fresh,
        )),
        LirOp::Compare { lhs, rhs } => {
            let lhs_v = resolve(lhs, &mut unresolved, const_values, const_instrs, next_fresh);
            let rhs_v = if rhs.trim().is_empty() {
                lhs_v
            } else {
                resolve(rhs, &mut unresolved, const_values, const_instrs, next_fresh)
            };
            MirOp::Compare {
                lhs: lhs_v,
                rhs: rhs_v,
            }
        }
        LirOp::Branch { kind, target } => MirOp::Branch {
            kind: kind.to_string(),
            target: *target,
        },
        LirOp::Return => MirOp::Return(use_at(0)),
        LirOp::Move { src, .. } => {
            if let Some(v) = use_at(0) {
                MirOp::Move(v)
            } else {
                // Immediate/xzr sources materialize their true constant
                // instead of silently becoming zero.
                MirOp::Move(resolve(
                    src,
                    &mut unresolved,
                    const_values,
                    const_instrs,
                    next_fresh,
                ))
            }
        }
        // Phase T.4: expanded SetupParameters pairs lower to a Move of
        // their single source (param shuffle definition, not a Param).
        LirOp::SetupParameters => {
            if stmt.uses.len() == 1
                && let Some(u) = use_at(0)
            {
                MirOp::Move(u)
            } else {
                MirOp::Nop
            }
        }
        LirOp::Aux(_)
        | LirOp::EnterFrame
        | LirOp::LeaveFrame
        | LirOp::AllocStack(_)
        | LirOp::CheckStackOverflow
        | LirOp::InitAsync
        | LirOp::SaveReg(_)
        | LirOp::RestoreReg(_)
        | LirOp::WriteBarrier
        | LirOp::NullCheck(_) => MirOp::Nop,
        LirOp::Opaque { reason } => MirOp::OpaqueAsm {
            addr: ins.addr,
            disasm: ins.text.to_string(),
            reason: reason.clone(),
        },
        LirOp::Raw => MirOp::OpaqueAsm {
            addr: ins.addr,
            disasm: ins.text.to_string(),
            reason: "raw annotation was not lifted".to_owned(),
        },
    };
    (op, unresolved)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lir::LirInstruction;

    #[test]
    fn lifting_is_deterministic_and_fail_loud() {
        let lir = vec![
            LirInstruction::new(0x10, "r0 = \"hello\"", vec![]),
            LirInstruction::new(0x14, "StoreField: r1->field_8 = r0", vec![]),
            LirInstruction::new(0x18, "frobnicate r2, r3", vec![]),
        ];
        let a = lift_lir(FuncId::new(0x10), 0x10, "f", &lir);
        let b = lift_lir(FuncId::new(0x10), 0x10, "f", &lir);
        assert_eq!(
            serde_json::to_string(&a).unwrap(),
            serde_json::to_string(&b).unwrap()
        );
        assert!(
            a.instructions
                .iter()
                .any(|i| matches!(i.op, MirOp::OpaqueAsm { .. }))
        );
    }

    #[test]
    fn store_field_uses_are_not_value_zero() {
        // r1 is never defined: it must become an entry Param (a real SSA def
        // that dominates the store), not a fabricated ValueId(0) fallback.
        let lir = vec![
            LirInstruction::new(0x10, "r0 = \"hello\"", vec![]),
            LirInstruction::new(0x14, "StoreField: r1->field_8 = r0", vec![]),
        ];
        let a = lift_lir(FuncId::new(0x10), 0x10, "f", &lir);
        let param_ids: std::collections::BTreeSet<ValueId> =
            a.params.iter().map(|(v, _)| *v).collect();
        for ins in &a.instructions {
            if let MirOp::StoreField { base, .. } = &ins.op {
                assert!(
                    param_ids.contains(base),
                    "StoreField base {base} must be an entry Param, params={:?}",
                    a.params
                );
            }
        }
        assert_eq!(a.unresolved_reg_count, 0);
        assert!(
            crate::verify::verify_mir(&a).is_empty(),
            "{:?}",
            crate::verify::verify_mir(&a)
        );
    }

    #[test]
    fn array_load_literal_index_is_not_unresolved_and_bad_base_is_counted() {
        // Literal index -8 materializes as entry const, not unresolved.
        let lir = vec![LirInstruction::new(0x10, "ArrayLoad: r0 = r2[-8]", vec![])];
        let a = lift_lir(FuncId::new(0x10), 0x10, "f", &lir);
        assert_eq!(a.unresolved_reg_count, 0, "{a:?}");
        assert!(
            a.instructions
                .iter()
                .any(|i| matches!(i.op, MirOp::ConstInt { value: -8 })),
            "literal index -8 must become an entry const: {:?}",
            a.instructions.iter().map(|i| &i.op).collect::<Vec<_>>()
        );

        // Unparseable base counts as unresolved (honest accounting).
        let lir = vec![LirInstruction::new(
            0x10,
            "LoadField: r0 = ???->field_8",
            vec![],
        )];
        let b = lift_lir(FuncId::new(0x10), 0x10, "f", &lir);
        assert_eq!(b.unresolved_reg_count, 1, "{b:?}");
    }

    #[test]
    fn arithmetic_preserves_immediates_and_branchcond_negates() {
        // add with #imm keeps the immediate as MirArg::Imm (Phase O.1).
        let lir = vec![
            LirInstruction::new(0x10, "r0 = \"a\"", vec![]),
            LirInstruction::new(0x14, "add x1, x0, #0x10", vec![]),
            LirInstruction::new(0x18, "tbz w1, #0, #0x20", vec![]),
            LirInstruction::new(0x1c, "r2 = \"b\"", vec![]),
            LirInstruction::new(0x20, "ret", vec![]),
        ];
        let a = lift_lir(FuncId::new(0x10), 0x10, "f", &lir);
        assert!(
            a.instructions.iter().any(|i| matches!(
                &i.op,
                MirOp::Arithmetic { op, args } if op == "add"
                    && args.len() == 2
                    && matches!(args[1], MirArg::Imm(16))
            )),
            "add immediate dropped: {:?}",
            a.instructions.iter().map(|i| &i.op).collect::<Vec<_>>()
        );
        // tbz becomes BitZero terminator cond (Phase O.3), negate flips it.
        let mut found_bit = false;
        for b in a.blocks.values() {
            if let MirTerminator::Branch { cond, .. } = &b.terminator
                && let BranchCond::BitZero { bit, .. } = cond
            {
                assert_eq!(*bit, 0);
                assert!(matches!(cond.negate(), BranchCond::BitNonZero { .. }));
                found_bit = true;
            }
        }
        assert!(found_bit, "tbz cond not recovered as BitZero");
        // negate() pairs across variants.
        assert_eq!(
            BranchCond::Cmp {
                kind: CmpKind::Lt,
                lhs: MirArg::Imm(1),
                rhs: MirArg::Imm(2),
            }
            .negate(),
            BranchCond::Cmp {
                kind: CmpKind::Ge,
                lhs: MirArg::Imm(1),
                rhs: MirArg::Imm(2),
            }
        );
        assert_eq!(
            BranchCond::Zero(MirArg::Imm(0)).negate(),
            BranchCond::NonZero(MirArg::Imm(0))
        );
    }

    #[test]
    fn call_args_recovered_from_x15_stack_stores() {
        // Dart AOT: args pushed to [x15] slots before the call, not in
        // r1..r3 (Phase U.1). First slot = receiver, rest = args.
        let lir = vec![
            LirInstruction::new(0x10, "r1 = \"recv\"", vec![]),
            LirInstruction::new(0x14, "r2 = \"arg0\"", vec![]),
            LirInstruction::new(0x18, "str r1, [x15, #0x0]", vec![]),
            LirInstruction::new(0x1c, "str r2, [x15, #0x8]", vec![]),
            LirInstruction::new(0x20, "r0 = foo()", vec![]),
            LirInstruction::new(0x24, "ret", vec![]),
        ];
        let a = lift_lir(FuncId::new(0x10), 0x10, "f", &lir);
        let call = a
            .instructions
            .iter()
            .find_map(|i| match &i.op {
                MirOp::CallSwitchable { receiver, args, .. } => {
                    Some((i.def, *receiver, args.clone()))
                }
                _ => None,
            })
            .expect("switchable call");
        let (def, receiver, args) = call;
        let recv = receiver.expect("receiver from first stack slot");
        assert_eq!(args.len(), 1, "args={args:?}");
        assert_ne!(recv, args[0]);
        assert_ne!(Some(recv), def);
        assert!(
            crate::verify::verify_mir(&a).is_empty(),
            "{:?}",
            crate::verify::verify_mir(&a)
        );
    }

    #[test]
    fn call_receiver_is_never_def() {
        let lir = vec![
            LirInstruction::new(0x10, "r1 = \"recv\"", vec![]),
            LirInstruction::new(0x14, "r0 = []()", vec![]),
        ];
        let a = lift_lir(FuncId::new(0x10), 0x10, "f", &lir);
        for ins in &a.instructions {
            if let MirOp::CallSwitchable { receiver, .. } = &ins.op {
                assert_ne!(*receiver, ins.def);
            }
        }
    }

    #[test]
    fn smi_untag_uses_source_and_raw_bl_redefines_r0() {
        let lir = vec![
            LirInstruction::new(0x10, "r0 = 42", vec![]),
            LirInstruction::new(0x14, "r3 = LoadInt32Instr(r0)", vec![]),
            LirInstruction::new(0x18, "bl #0x2000", vec!["bl #0x2000".to_owned()]),
            LirInstruction::new(0x1c, "StoreField: r0->field_8 = r3", vec![]),
            LirInstruction::new(0x20, "ret", vec![]),
        ];
        let mir = lift_lir(FuncId::new(0x10), 0x10, "f", &lir);
        let const_def = mir
            .instructions
            .iter()
            .find_map(|i| match i.op {
                MirOp::ConstInt { value: 42 } => i.def,
                _ => None,
            })
            .expect("const 42 def");
        let (untag_def, untag_src) = mir
            .instructions
            .iter()
            .find_map(|i| match i.op {
                MirOp::SmiUntag(src) => Some((i.def, src)),
                _ => None,
            })
            .expect("smi untag");
        assert_eq!(untag_src, const_def, "SmiUntag must read source reg r0");
        assert_ne!(untag_def, Some(const_def));

        let call_def = mir
            .instructions
            .iter()
            .find_map(|i| match &i.op {
                MirOp::CallStatic {
                    target: Some(t), ..
                } if t.get() == 0x2000 => i.def,
                _ => None,
            })
            .expect("raw bl call def");
        let store_base = mir
            .instructions
            .iter()
            .find_map(|i| match i.op {
                MirOp::StoreField { base, .. } => Some(base),
                _ => None,
            })
            .expect("store field base");
        assert_eq!(
            store_base, call_def,
            "post-call use of r0 must read the call's def, not pre-call value"
        );
        assert_ne!(store_base, const_def);
        assert!(
            crate::verify::verify_mir(&mir).is_empty(),
            "{:?}",
            crate::verify::verify_mir(&mir)
        );
    }

    #[test]
    fn msub_lifts_three_inputs_and_tail_call_returns_phi() {
        // 1. msub preserves all 3 input values.
        let lir_msub = vec![
            LirInstruction::new(0x10, "r1 = 10", vec![]),
            LirInstruction::new(0x14, "r4 = 3", vec![]),
            LirInstruction::new(0x18, "r2 = 2", vec![]),
            LirInstruction::new(0x1c, "msub x3, x4, x2, x1", vec![]),
            LirInstruction::new(0x20, "ret", vec![]),
        ];
        let mir_msub = lift_lir(FuncId::new(0x10), 0x10, "m", &lir_msub);
        let msub_args = mir_msub
            .instructions
            .iter()
            .find_map(|i| match &i.op {
                MirOp::Arithmetic { op, args } if op == "msub" => Some(args.clone()),
                _ => None,
            })
            .expect("msub op");
        assert_eq!(msub_args.len(), 3, "{msub_args:?}");
        assert!(crate::verify::verify_mir(&mir_msub).is_empty());

        // 2. Async-style external tail-call after conditional branch produces
        // a Phi for r0, a CallStatic to 0x9999, and Return(Some(call_def)).
        let lir_tail = vec![
            LirInstruction::new(0x10, "cmp x0, x1", vec![]),
            LirInstruction::new(0x14, "b.ne #0x1c", vec![]),
            LirInstruction::new(0x18, "r0 = \"empty\"", vec![]),
            LirInstruction::new(0x1c, "b #0x9999", vec![]),
        ];
        let program = crate::ssa::var_program_from_lir(&lir_tail);
        let ssa = crate::ssa::construct_ssa(&program);
        let cfg = program.cfg();
        let ssa_errs = crate::verify::verify_ssa(&cfg, &ssa);
        assert!(ssa_errs.is_empty(), "SSA errs: {ssa_errs:?}");
        let mir_tail = build_mir_from_ssa(FuncId::new(0x10), 0x10, "t", &lir_tail, &program, &ssa);
        assert!(
            mir_tail
                .instructions
                .iter()
                .any(|i| matches!(i.op, MirOp::Phi { .. })),
            "expected Phi for r0 before tail-call: {:?}",
            mir_tail.instructions
        );
        let call_def = mir_tail
            .instructions
            .iter()
            .find_map(|i| match &i.op {
                MirOp::CallStatic {
                    target: Some(t), ..
                } if t.get() == 0x9999 => i.def,
                _ => None,
            })
            .expect("tail-call CallStatic to 0x9999");
        assert!(
            mir_tail
                .instructions
                .iter()
                .any(|i| matches!(i.op, MirOp::Return(Some(v)) if v == call_def)),
            "expected Return(Some(call_def)): {:?}",
            mir_tail.instructions
        );
        let mir_errs = crate::verify::verify_mir(&mir_tail);
        assert!(mir_errs.is_empty(), "MIR errs: {mir_errs:?}");
    }
}
