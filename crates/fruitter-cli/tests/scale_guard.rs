//! Phase F scale guard: a synthetic >500-block function (switch-like jump
//! chain, nested diamonds, and a loop with a back edge) must lift, verify,
//! structure and HIR-verify in under 2 seconds with zero errors.

use fruitter_core::ids::FuncId;
use fruitter_core::lir::LirInstruction;
use std::time::Instant;

fn build_500_block_lir() -> Vec<LirInstruction> {
    let mut out: Vec<LirInstruction> = Vec::new();
    let base = 0x1000u64;
    let mut addr = base;
    macro_rules! push {
        ($text:expr) => {{
            out.push(LirInstruction::new(addr, $text.to_owned(), Vec::new()));
            addr += 4;
        }};
    }

    // --- Switch-like jump chain: 12 conditional branches to 12 case blocks.
    // Layout: cond chain (each falls through to the next cond), then case
    // blocks, then join falls through to the diamond section.
    let switch_start = addr;
    let n_cases = 12u32;
    // cond blocks occupy addr..addr+4*2*n_cases; case blocks follow.
    let cases_start = switch_start + 4 * 2 * n_cases as u64;
    for c in 0..n_cases {
        let case_addr = cases_start + 4 * 4 * c as u64; // 4 insns per case block
        push!("cmp r0, r0");
        push!(&format!("b.eq #0x{case_addr:x}"));
    }
    let join_addr = cases_start + 4 * 4 * n_cases as u64;
    for c in 0..n_cases {
        push!(&format!("r2 = \"case{c}\""));
        push!("StoreField: r5->field_8 = r2");
        push!(&format!("r3 = \"s{c}\""));
        push!(&format!("b #0x{join_addr:x}"));
    }
    debug_assert_eq!(addr, join_addr);
    let _ = switch_start;

    // --- Nested diamonds with one loop back edge.
    // Per iteration (10 insns = 40 bytes, 7 CFG blocks):
    //   outer cond: cmp; b.eq outer_else
    //   then:       cmp; b.eq inner_else
    //   inner_then: store; b inner_join
    //   inner_else: store; b inner_join
    //   inner_join: b outer_join
    //   outer_else: store
    //   outer_join: (fallthrough)
    // At iteration 40 the outer_else edge loops back to the section header
    // instead, forming the back edge; iteration 41+ stays reachable via
    // the then/inner paths of iteration 40.
    let loop_header_addr = addr;
    for k in 0..90u32 {
        let iter_start = addr;
        let outer_else_addr = iter_start + 9 * 4; // insn 10: outer else store
        let inner_join_addr = iter_start + 8 * 4; // insn 9: inner join branch
        let outer_join_addr = iter_start + 10 * 4;
        push!("cmp r0, r0");
        push!(&format!("b.eq #0x{outer_else_addr:x}"));
        push!("cmp r0, r0");
        push!(&format!("b.eq #0x{}", iter_start + 6 * 4));
        push!(&format!("r2 = \"t{k}\""));
        push!(&format!("b #0x{inner_join_addr:x}"));
        push!(&format!("r3 = \"e{k}\""));
        push!(&format!("b #0x{inner_join_addr:x}"));
        debug_assert_eq!(addr, inner_join_addr);
        if k == 40 {
            push!(&format!("b.ne #0x{loop_header_addr:x}"));
        } else {
            push!(&format!("b #0x{outer_join_addr:x}"));
        }
        debug_assert_eq!(addr, outer_else_addr);
        push!("StoreField: r5->field_8 = r2");
        debug_assert_eq!(addr, outer_join_addr);
    }
    push!("ret");
    let _end_addr = addr;
    out
}

#[test]
fn five_hundred_block_function_structures_fast_and_clean() {
    let lir = build_500_block_lir();
    let start = Instant::now();

    let program = fruitter_core::ssa::var_program_from_lir(&lir);
    let cfg = program.cfg();
    let ssa = fruitter_core::ssa::construct_ssa(&program);
    let ssa_errors = fruitter_core::verify_ssa(&cfg, &ssa);

    let mir = fruitter_core::mir::build_mir_from_ssa(
        FuncId::new(0x1000),
        0x1000,
        "big",
        &lir,
        &program,
        &ssa,
    );
    let mir_errors = fruitter_core::verify_mir(&mir);

    let (text, _stats, emitted) =
        fruitter_emit::structurer::emit_hir_function_ex(&mir, None, None, None, None);
    let hir_errors = fruitter_emit::hir_verify::verify_hir_output(&mir, &emitted, &text);

    let elapsed = start.elapsed();
    assert!(
        mir.blocks.len() >= 500,
        "expected >= 500 blocks, got {}",
        mir.blocks.len()
    );
    assert!(ssa_errors.is_empty(), "ssa errors: {ssa_errors:?}");
    assert!(mir_errors.is_empty(), "mir errors: {mir_errors:?}");
    assert!(hir_errors.is_empty(), "hir errors: {hir_errors:?}\n{text}");
    assert!(
        elapsed.as_secs_f64() < 2.0,
        "500-block pipeline took {elapsed:?} (>= 2s budget)"
    );
}
