//! ARM64 Dart AOT lifter. It works from Blutter's annotated assembly (no raw
//! byte decoder in the MVP) and keeps a complete register-role map.

use crate::{ArchLifter, IdiomHit, IdiomKind, LiftResult};
use fruitter_core::ids::PoolIdx;
use fruitter_core::lir::LirInstruction;
use fruitter_core::mir::{MirOp, build_mir_from_ssa};
use fruitter_core::snapshot::{FunctionInfo, SnapshotModel};

/// Dart AOT ARM64 register roles. Kept as a table so the mapping is auditable.
pub const DART_REGISTERS: &[(&str, &str)] = &[
    ("X4", "ARGS_DESC_REG"),
    ("X5", "IC_DATA_OR_UNLINKED_CALL"),
    ("X15", "DART_SP"),
    ("X21", "DISPATCH_TABLE_REG"),
    ("X22", "NULL_REG"),
    ("X24", "CODE_REG"),
    ("X25", "WRITE_BARRIER_MASK"),
    ("X26", "THR"),
    ("X27", "PP"),
    ("X28", "HEAP_BASE"),
];

pub struct Arm64DartLifter;

impl ArchLifter for Arm64DartLifter {
    fn name(&self) -> &'static str {
        "arm64-dart"
    }

    fn lift(&self, model: &SnapshotModel, func: &FunctionInfo) -> LiftResult {
        let timing_all = std::env::var_os("FRUITTER_TIMING").is_some();
        let t_all = std::time::Instant::now();
        let mut idioms = Vec::new();
        for ins in &func.instructions {
            idioms.extend(detect_idioms(ins, model));
        }
        if timing_all {
            eprintln!(
                "[timing] lift detect_idioms {:#x} ({} hints): {:?}",
                func.addr,
                idioms.len(),
                t_all.elapsed()
            );
        }
        idioms.sort_by(|a, b| a.addr.cmp(&b.addr).then_with(|| a.kind.cmp(&b.kind)));
        idioms.dedup();

        let timing = std::env::var_os("FRUITTER_TIMING").is_some();
        let t0 = std::time::Instant::now();
        let program = fruitter_core::ssa::var_program_from_lir(&func.instructions);
        if timing {
            eprintln!(
                "[timing] lift var_program {:#x}: {:?}",
                func.addr,
                t0.elapsed()
            );
        }
        let ssa = fruitter_core::ssa::construct_ssa(&program);
        if timing {
            eprintln!(
                "[timing] lift construct_ssa {:#x}: {:?}",
                func.addr,
                t0.elapsed()
            );
        }
        let cfg = program.cfg();
        let mut mir = build_mir_from_ssa(
            func.id,
            func.addr,
            &func.raw_name,
            &func.instructions,
            &program,
            &ssa,
        );
        if timing {
            eprintln!(
                "[timing] lift build_mir {:#x}: {:?}",
                func.addr,
                t0.elapsed()
            );
        }
        // Phase T.3: carry the owner class so `this` field names resolve
        // by (ClassId, offset) at emit time.
        mir.owner_class_id = func.class_id;
        apply_idioms(&mut mir, &idioms);
        if timing {
            eprintln!(
                "[timing] lift apply_idioms {:#x}: {:?}",
                func.addr,
                t0.elapsed()
            );
        }
        mir.sync_blocks_from_flat();
        if timing {
            eprintln!("[timing] lift sync {:#x}: {:?}", func.addr, t0.elapsed());
        }
        let opaque_count = func
            .instructions
            .iter()
            .filter(|n| matches!(n.op, fruitter_core::lir::LirOp::Opaque { .. }))
            .count();
        LiftResult {
            func_id: func.id,
            func_name: func.raw_name.clone(),
            instruction_count: func.instructions.len(),
            mir,
            idioms,
            opaque_count,
            ssa,
            cfg,
        }
    }
}

fn detect_idioms(ins: &LirInstruction, model: &SnapshotModel) -> Vec<IdiomHit> {
    let joined = format!("{} {}", ins.text, ins.asm_lines().join(" ")).to_ascii_uppercase();
    let mut out = Vec::new();
    let mut push = |kind: IdiomKind, detail: &str| {
        out.push(IdiomHit {
            addr: ins.addr,
            kind,
            detail: detail.to_owned(),
        });
    };

    if joined.contains("[X21")
        || joined.contains("DISPATCH_TABLE")
        || joined.contains("DISPATCHTABLE")
    {
        push(IdiomKind::DispatchTable, "X21 dispatch table access");
    }
    if joined.contains("UNLINKEDCALL") || joined.contains("[X24") && joined.contains("X4") {
        push(IdiomKind::SwitchableCall, "PP + X24 + X4 switchable call");
    }
    if (joined.contains("[THR") || joined.contains("X26"))
        && joined.contains("TOP")
        && joined.contains("END")
        && (joined.contains("STR") || joined.contains("STUR"))
    {
        push(IdiomKind::InlineTlab, "inline TLAB bump allocation");
    }
    if joined.contains("NULL") || joined.contains("X22") {
        push(IdiomKind::NullRegister, "X22 null register");
    }
    if joined.contains("WRITEBARRIER") || joined.contains("X25") {
        push(IdiomKind::WriteBarrier, "X25 write barrier mask");
    }
    if joined.contains("X28") || joined.contains("HEAP_BASE") {
        push(
            IdiomKind::CompressedPointer,
            "X28 heap base / compressed pointer",
        );
    } else if matches!(
        model.pointer_mode,
        fruitter_core::snapshot::PointerMode::Uncompressed64
    ) {
        push(
            IdiomKind::UncompressedPointer,
            "uncompressed 64-bit pointer mode",
        );
    }
    if joined.contains("INT64") || joined.contains("UNBOXINT") {
        push(IdiomKind::UnboxedInt64, "unboxed Int64 operation");
    }
    if joined.contains("DOUBLE") || joined.contains("UNBOXDOUBLE") {
        push(IdiomKind::UnboxedDouble, "unboxed Double operation");
    }
    if joined.contains("ARGS_DESC") || joined.contains("X4,") {
        push(IdiomKind::ArgsDescriptor, "X4 argument descriptor");
    }
    if matches!(ins.op, fruitter_core::lir::LirOp::Opaque { .. }) {
        push(IdiomKind::OpaqueAsm, "unrecognized annotation (fail-loud)");
    }
    out
}

fn apply_idioms(mir: &mut fruitter_core::mir::MirFunction, idioms: &[IdiomHit]) {
    // Group hints by addr once (Phase W): the previous per-instruction
    // linear scan over all hints was O(n^2) on giant functions.
    let mut by_addr: std::collections::HashMap<u64, Vec<usize>> = std::collections::HashMap::new();
    for (n, h) in idioms.iter().enumerate() {
        by_addr.entry(h.addr).or_default().push(n);
    }
    for instr in &mut mir.instructions {
        let addr = instr.addr.unwrap_or(0);
        let hints: Vec<&IdiomHit> = by_addr
            .get(&addr)
            .map(|idxs| idxs.iter().map(|&n| &idioms[n]).collect())
            .unwrap_or_default();
        for hit in hints {
            // Clone first: assigning `instr.op` while it is borrowed by a
            // pattern match is not allowed.
            let old = instr.op.clone();
            match hit.kind {
                IdiomKind::InlineTlab => match old {
                    MirOp::AllocObject { .. } => {
                        if let MirOp::AllocObject { fast_path_tlab, .. } = &mut instr.op {
                            *fast_path_tlab = true;
                        }
                    }
                    MirOp::CallStatic { selector, .. }
                        if selector.starts_with("Allocate") || selector.contains("Allocate") =>
                    {
                        instr.op = MirOp::AllocObject {
                            class_id: None,
                            class_hint: selector
                                .trim_start_matches("Allocate")
                                .trim_end_matches("Stub")
                                .to_owned(),
                            type_args: String::new(),
                            fast_path_tlab: true,
                        };
                    }
                    _ => {}
                },
                IdiomKind::DispatchTable => {
                    if let MirOp::CallStatic { selector, args, .. } = old {
                        // Receiver is an SSA use, NEVER the call's own def.
                        let receiver = instr.uses.first().copied();
                        instr.op = MirOp::CallDispatchTable {
                            receiver,
                            selector_offset: 0,
                            class_hint: selector,
                            args,
                        };
                    }
                }
                IdiomKind::SwitchableCall => {
                    if let MirOp::CallSwitchable {
                        receiver,
                        selector,
                        pool,
                        args_desc,
                        args,
                    } = old
                    {
                        let receiver = receiver.or_else(|| instr.uses.first().copied());
                        instr.op = MirOp::CallSwitchable {
                            receiver,
                            selector,
                            pool: pool.or_else(|| instr.addr.map(|a| PoolIdx::new(a as u32))),
                            args_desc,
                            args,
                        };
                    }
                }
                IdiomKind::OpaqueAsm => {
                    if let MirOp::OpaqueAsm { reason, .. } = &mut instr.op
                        && reason.is_empty()
                    {
                        reason.push_str(&hit.detail);
                    }
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fruitter_core::ids::FuncId;

    fn model() -> SnapshotModel {
        SnapshotModel {
            pointer_mode: fruitter_core::snapshot::PointerMode::Compressed32 {
                heap_base_reg: "X28".to_owned(),
            },
            ..Default::default()
        }
    }

    #[test]
    fn detects_all_dart_register_idioms() {
        let cases = [
            (
                "r0 = foo()",
                vec!["bl #0x10  ; [x21, #0x20]"],
                IdiomKind::DispatchTable,
            ),
            (
                "r16 = UnlinkedCall_0x7eaefc",
                vec!["ldr x24, [PP, #0x8]", "ldr x4, [PP, #0x10]"],
                IdiomKind::SwitchableCall,
            ),
            (
                "r0 = Foo()",
                vec![
                    "ldr x0, [X26, #top]",
                    "ldr xend, [X26, #end]",
                    "str x0, [X26, #top]",
                ],
                IdiomKind::InlineTlab,
            ),
            ("r0 = Null", vec!["mov x0, X22"], IdiomKind::NullRegister),
            (
                "StoreField: r1->field_8 = r0",
                vec!["str x0, [x1, #8]", "add x2, x0, X25, lsr #32"],
                IdiomKind::WriteBarrier,
            ),
            (
                "r0 = [pp+0x8] Obj",
                vec!["add x0, X28, x0, lsl #32"],
                IdiomKind::CompressedPointer,
            ),
            ("frobnicate r0", vec![], IdiomKind::OpaqueAsm),
        ];
        for (text, asm, expected) in cases {
            let ins =
                LirInstruction::new(0x100, text, asm.into_iter().map(str::to_owned).collect());
            let hints = detect_idioms(&ins, &model());
            assert!(
                hints.iter().any(|h| h.kind == expected),
                "{text} -> {hints:?}"
            );
        }
    }

    #[test]
    fn lift_is_deterministic_and_counts_opaque() {
        let mut f = FunctionInfo::new(0x1000);
        f.raw_name = "a".to_owned();
        f.instructions = vec![
            LirInstruction::new(0x1000, "r0 = \"x\"", vec![]),
            LirInstruction::new(0x1004, "frobnicate r0", vec![]),
        ];
        let a = Arm64DartLifter.lift(&model(), &f);
        let b = Arm64DartLifter.lift(&model(), &f);
        assert_eq!(
            serde_json::to_string(&a).unwrap(),
            serde_json::to_string(&b).unwrap()
        );
        assert_eq!(a.opaque_count, 1);
        assert!(a.opaque_ratio() > 0.0);
        assert_eq!(a.func_id, FuncId::new(0x1000));
    }
}
