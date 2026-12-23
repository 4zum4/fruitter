//! Phase F HIR structural verification (Rule 7): zero dropped reachable
//! blocks, zero undefined `vN` references, zero leaked Rust Debug dumps.

use fruitter_core::ids::BlockId;
use fruitter_core::mir::{MirFunction, MirOp, MirTerminator};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HirVerifyError {
    pub func_id: u64,
    pub addr: u64,
    pub kind: HirVerifyErrorKind,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HirVerifyErrorKind {
    DroppedReachableBlock,
    UndefinedValueRef,
    LeakedDebugDump,
    /// Rule 13: `/*cond*/ true` fallback condition in structured output.
    CondTrueFallback,
    /// Rule 13: raw `phi(...)` leaked into a structured region.
    RawPhi,
    /// Rule 13: `break;`/`continue;` outside any enclosing loop.
    BreakOutsideLoop,
    /// Rule 13: binary `MirOp::Arithmetic` missing an operand.
    DroppedArithmeticOperand,
    /// Rule 13b: handler entry emitted inside an open `try {}` brace.
    CatchInsideTry,
    /// Rule 13b: empty `} catch (e, st) { /* handler */ }` placeholder
    /// while the MIR actually contains the handler block.
    EmptyCatch,
    /// Rule 13c: `} catch` whose innermost open brace is not `Try`, or
    /// `} else` while a `Try`/`Catch` brace is innermost, or unbalanced
    /// braces at function end (Plan v10, Rule 19).
    /// Rule 13d (Plan v11, Rule 20): a `}` closing a `Brace::Try` that is
    /// not followed by `catch`/`finally` — the bare
    /// `try { ... } /* catch (e, st) */` shape is invalid Dart.
    MismatchedTryCatchBrace,
}

/// Rust Debug-dump patterns that must never appear in HIR output.
const DEBUG_PATTERNS: &[&str] = &[
    "LoadField {",
    "StoreField {",
    "CallSwitchable {",
    "CallStatic {",
    "CallDispatchTable {",
    "ValueId(",
];

/// Verify one function's HIR text against its MIR.
pub fn verify_hir_output(
    mir: &MirFunction,
    emitted_blocks: &BTreeSet<BlockId>,
    hir_text: &str,
) -> Vec<HirVerifyError> {
    let mut errors = Vec::new();
    let mk = |kind: HirVerifyErrorKind, detail: String| HirVerifyError {
        func_id: mir.func_id.get(),
        addr: mir.addr,
        kind,
        detail,
    };

    // (3) No leaked Debug dumps.
    for pat in DEBUG_PATTERNS {
        if hir_text.contains(pat) {
            errors.push(mk(
                HirVerifyErrorKind::LeakedDebugDump,
                format!("leaked Rust Debug pattern {pat:?}"),
            ));
        }
    }

    // (1) Block completeness over reachable blocks with real content.
    if !mir.blocks.is_empty() {
        let cfg = mir.cfg();
        for b in cfg.reachable() {
            let Some(block) = mir.blocks.get(&b) else {
                continue;
            };
            let has_real = block
                .instructions
                .iter()
                .any(|i| !matches!(i.op, MirOp::Nop));
            let meaningful_term = matches!(block.terminator, MirTerminator::Branch { .. });
            if (has_real || meaningful_term) && !emitted_blocks.contains(&b) {
                errors.push(mk(
                    HirVerifyErrorKind::DroppedReachableBlock,
                    format!("reachable block {b} was not emitted"),
                ));
            }
        }
    }

    // (2) Defined-variable check over comment/string-stripped text.
    // Scope semantics (Rule 7b "theo thứ tự xuất hiện hoặc scope"): a value
    // is defined if it is declared anywhere in the function (param, phi, or
    // `final vN =`). Phi incoming operands from loop back-edges legitimately
    // reference values declared in latch blocks emitted later in the text;
    // a value whose declaration was inlined away everywhere (the original
    // v4/v5 bug) is still caught because it is declared nowhere.
    let cleaned = strip_comments_and_strings(hir_text);
    let mut call_selectors: BTreeSet<&str> = BTreeSet::new();
    for ins in &mir.instructions {
        let sel = match &ins.op {
            fruitter_core::mir::MirOp::CallStatic { selector, .. }
            | fruitter_core::mir::MirOp::CallSwitchable { selector, .. } => selector.as_str(),
            fruitter_core::mir::MirOp::CallDispatchTable { class_hint, .. } => class_hint.as_str(),
            _ => continue,
        };
        if !sel.is_empty() {
            call_selectors.insert(sel);
            call_selectors.insert(sel.rsplit("::").next().unwrap_or(sel));
        }
    }
    let mut defined: BTreeSet<u64> = BTreeSet::new();
    for line in cleaned.lines() {
        if let Some(id) = final_def_token(line) {
            defined.insert(id);
        }
    }
    let mut reported_undefined: BTreeSet<u64> = BTreeSet::new();
    for line in cleaned.lines() {
        // Skip the function header line (`<name> {` after comment
        // stripping): a method literally named `v<digits>` (e.g.
        // `Uuid::v4`) is not a value reference.
        let trimmed = line.trim_end();
        if trimmed.ends_with('{') && !line.contains('(') && !line.contains('=') {
            continue;
        }
        let chars: Vec<char> = line.chars().collect();
        for (pos, id) in value_tokens(line) {
            let preceded_by_dot = pos > 0 && chars[pos - 1] == '.';
            let tok = format!("v{id}");
            let end = pos + tok.len();
            let followed_by_paren = chars.get(end) == Some(&'(');
            if preceded_by_dot || (followed_by_paren && call_selectors.contains(tok.as_str())) {
                continue;
            }
            if !defined.contains(&id) && reported_undefined.insert(id) {
                errors.push(mk(
                    HirVerifyErrorKind::UndefinedValueRef,
                    format!("use of undefined v{id}"),
                ));
            }
        }
    }

    // (4) Rule 13 semantic checks (structured functions only: scale-guard
    // linear fallbacks and flat hand-built MIR are exempt by design).
    let structured_fn =
        !mir.blocks.is_empty() && mir.blocks.len() <= crate::structurer::MAX_STRUCTURER_BLOCKS;
    if structured_fn {
        if hir_text.contains("/*cond*/ true") {
            errors.push(mk(
                HirVerifyErrorKind::CondTrueFallback,
                "structured output contains /*cond*/ true".to_owned(),
            ));
        }
        if contains_raw_phi(&cleaned) {
            errors.push(mk(
                HirVerifyErrorKind::RawPhi,
                "structured output contains raw phi(...)".to_owned(),
            ));
        }
        // break/continue must sit inside a `while` brace scope.
        // Rules 13b/13c/13d: catch markers must not appear inside an
        // open `try {}` brace; EVERY catch block without an executable
        // statement (whitespace/comments only, on the comment-stripped
        // text) is an EmptyCatch; `} catch` must match a `Brace::Try`
        // on top of the stack, `} else` must not fire while Try/Catch
        // is innermost, a `}` closing a `Brace::Try` must be followed
        // by `catch`/`finally` (Rule 13d), and braces must balance at
        // function end.
        #[derive(Clone, Copy, PartialEq, Debug)]
        enum Brace {
            Loop,
            Try,
            Catch,
            Other,
        }
        let mut brace_stack: Vec<Brace> = Vec::new();
        let mut pending_loop = false;
        let mut reported_catch_inside = false;
        let mut reported_mismatched = false;
        let mut break_outside = false;
        // Rule 13b markers (`/* catch (e, st) */`) live INSIDE comments,
        // so they must be matched on the RAW text; brace/scope tracking
        // stays on the comment-stripped text (line counts align:
        // stripping preserves every newline).
        let cleaned_chars: Vec<char> = cleaned.chars().collect();
        let starts_word = |start: usize, word: &str| -> bool {
            let w: Vec<char> = word.chars().collect();
            start + w.len() <= cleaned_chars.len()
                && cleaned_chars[start..start + w.len()] == w[..]
                && cleaned_chars
                    .get(start + w.len())
                    .is_none_or(|c| !(c.is_ascii_alphanumeric() || *c == '_'))
        };
        let mut char_pos = 0usize;
        for (raw_line, line) in hir_text.lines().zip(cleaned.lines()) {
            if break_outside {
                break;
            }
            let t = line.trim();
            let raw_t = raw_line.trim();
            if t.contains("while (") || t.contains("while(") {
                pending_loop = true;
            }
            if (t.starts_with("break;") || t.starts_with("continue;"))
                && !brace_stack.contains(&Brace::Loop)
            {
                errors.push(mk(
                    HirVerifyErrorKind::BreakOutsideLoop,
                    format!("{t} outside any loop"),
                ));
                break_outside = true;
                break;
            }
            // Rule 13d (Plan v11): the `!t.starts_with('}')` exemption
            // for fallback close lines is removed — a line such as
            // `} /* catch (e, st) */` is reported here (marker inside an
            // open try) and by the brace-close check below (try closed
            // without catch/finally) instead of being waved through.
            if !reported_catch_inside
                && raw_t.contains("/* catch (e, st) */")
                && matches!(brace_stack.last(), Some(Brace::Try))
            {
                errors.push(mk(
                    HirVerifyErrorKind::CatchInsideTry,
                    "handler entry emitted inside open try {} braces".to_owned(),
                ));
                reported_catch_inside = true;
            }
            let line_start = char_pos;
            for (ci, c) in line.chars().enumerate() {
                let pos = line_start + ci;
                match c {
                    '{' => {
                        let prefix: String = line[..line
                            .char_indices()
                            .nth(ci)
                            .map(|(b, _)| b)
                            .unwrap_or(line.len())]
                            .chars()
                            .collect();
                        // `try` must be a whole word: a function literally
                        // named e.g. `_nativeEntry`/`_deletedEntry` ends
                        // in "try" but its brace is the function brace,
                        // not a try block (13 of the first v11 audit
                        // hits were exactly this misclassification).
                        let trimmed_prefix = prefix.trim_end();
                        let is_try_keyword = trimmed_prefix.ends_with("try")
                            && trimmed_prefix[..trimmed_prefix.len() - 3]
                                .chars()
                                .last()
                                .is_none_or(|c| {
                                    !(c.is_ascii_alphanumeric() || c == '_' || c == '.')
                                });
                        let kind = if prefix.contains("catch (e, st)") || prefix.contains("catch (")
                        {
                            Brace::Catch
                        } else if is_try_keyword {
                            Brace::Try
                        } else if pending_loop {
                            Brace::Loop
                        } else {
                            Brace::Other
                        };
                        brace_stack.push(kind);
                        pending_loop = false;
                    }
                    '}' => {
                        // Look ahead past whitespace in the cleaned text.
                        let mut nxt = pos + 1;
                        while nxt < cleaned_chars.len() && cleaned_chars[nxt].is_whitespace() {
                            nxt += 1;
                        }
                        if !reported_mismatched
                            && starts_word(nxt, "catch")
                            && brace_stack.last() != Some(&Brace::Try)
                        {
                            errors.push(mk(
                                HirVerifyErrorKind::MismatchedTryCatchBrace,
                                format!("}} catch with innermost brace {:?}", brace_stack.last()),
                            ));
                            reported_mismatched = true;
                        } else if !reported_mismatched
                            && starts_word(nxt, "else")
                            && matches!(
                                brace_stack.last(),
                                Some(Brace::Try) | Some(Brace::Catch) | None
                            )
                        {
                            errors.push(mk(
                                HirVerifyErrorKind::MismatchedTryCatchBrace,
                                format!("}} else with innermost brace {:?}", brace_stack.last()),
                            ));
                            reported_mismatched = true;
                        } else if !reported_mismatched
                            && brace_stack.last() == Some(&Brace::Try)
                            && !starts_word(nxt, "catch")
                            && !starts_word(nxt, "finally")
                        {
                            // Rule 13d (Plan v11, Rule 20): a try block
                            // must close with `} catch (...) {` (or
                            // `} finally {`); `} /* catch (e, st) */`
                            // and every other bare close are invalid.
                            errors.push(mk(
                                HirVerifyErrorKind::MismatchedTryCatchBrace,
                                "try block closed without catch or finally".to_owned(),
                            ));
                            reported_mismatched = true;
                        }
                        if brace_stack.pop().is_none() && !reported_mismatched {
                            errors.push(mk(
                                HirVerifyErrorKind::MismatchedTryCatchBrace,
                                "closing brace with empty brace stack".to_owned(),
                            ));
                            reported_mismatched = true;
                        }
                    }
                    _ => {}
                }
            }
            char_pos += line.chars().count() + 1;
            if !t.contains("while (") && !t.contains("while(") {
                // `while` on its own line only opens a scope at its brace.
                pending_loop = false;
            }
        }
        if !break_outside && !brace_stack.is_empty() && !reported_mismatched {
            errors.push(mk(
                HirVerifyErrorKind::MismatchedTryCatchBrace,
                format!("unbalanced braces at function end: {brace_stack:?}"),
            ));
        }
        // EmptyCatch (Rule 13c): any `catch (...) { ... }` whose
        // comment-stripped body contains no token at all.
        {
            let mut i = 0usize;
            let mut reported = false;
            while i + 5 <= cleaned_chars.len() && !reported {
                if starts_word(i, "catch") {
                    // Find the opening brace shortly after `catch (...)`.
                    let mut j = i + 5;
                    let mut open: Option<usize> = None;
                    while j < cleaned_chars.len() && j < i + 32 {
                        if cleaned_chars[j] == '{' {
                            open = Some(j);
                            break;
                        }
                        if cleaned_chars[j] == '\n' {
                            break;
                        }
                        j += 1;
                    }
                    if let Some(open_at) = open {
                        let mut depth = 0i32;
                        let mut k = open_at;
                        let mut close_at: Option<usize> = None;
                        while k < cleaned_chars.len() {
                            match cleaned_chars[k] {
                                '{' => depth += 1,
                                '}' => {
                                    depth -= 1;
                                    if depth == 0 {
                                        close_at = Some(k);
                                        break;
                                    }
                                }
                                _ => {}
                            }
                            k += 1;
                        }
                        if let Some(close_at) = close_at {
                            let body: String =
                                cleaned_chars[open_at + 1..close_at].iter().collect();
                            if body.trim().is_empty() {
                                errors.push(mk(
                                    HirVerifyErrorKind::EmptyCatch,
                                    "catch block without any executable statement".to_owned(),
                                ));
                                reported = true;
                            }
                            i = close_at + 1;
                            continue;
                        }
                    }
                }
                i += 1;
            }
        }
        // Dropped arithmetic operands (MIR-level, precise).
        for ins in &mir.instructions {
            if let MirOp::Arithmetic { op, args } = &ins.op
                && is_binary_arith_op(op)
                && args.len() < 2
            {
                errors.push(mk(
                    HirVerifyErrorKind::DroppedArithmeticOperand,
                    format!("binary {op} has {} operand(s)", args.len()),
                ));
                break;
            }
        }
    }

    errors
}

/// Standalone `phi(` token (not a method named e.g. `_phi(`).
fn contains_raw_phi(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i + 4 <= bytes.len() {
        if &bytes[i..i + 4] == b"phi(" {
            let before_ok = i == 0 || {
                let c = bytes[i - 1] as char;
                !(c.is_ascii_alphanumeric() || c == '_' || c == '.')
            };
            if before_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn is_binary_arith_op(op: &str) -> bool {
    matches!(
        op,
        "add"
            | "adds"
            | "sub"
            | "subs"
            | "mul"
            | "madd"
            | "msub"
            | "and"
            | "ands"
            | "orr"
            | "eor"
            | "eors"
            | "lsl"
            | "lsr"
            | "asr"
            | "sdiv"
            | "udiv"
            | "srem"
            | "urem"
            | "+"
            | "-"
            | "*"
            | "/"
            | "%"
            | "&"
            | "|"
            | "^"
            | "<<"
            | ">>"
    )
}

/// Verify HIR for every MIR in a deobf result; returns formatted strings
/// suitable for `report.json` (`"0xADDR: Kind detail"`).
pub fn verify_all_mirs(mirs: &BTreeMap<String, MirFunction>) -> Vec<String> {
    let mut out = Vec::new();
    for mir in mirs.values() {
        let (text, _, emitted) =
            crate::structurer::emit_hir_function_ex(mir, None, None, None, None);
        for e in verify_hir_output(mir, &emitted, &text) {
            out.push(format!("{:x}: {:?} {}", e.addr, e.kind, e.detail));
        }
    }
    out.sort();
    out
}

fn strip_comments_and_strings(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let bytes: Vec<char> = text.chars().collect();
    let mut i = 0usize;
    let mut in_block_comment = false;
    while i < bytes.len() {
        let c = bytes[i];
        if in_block_comment {
            if c == '*' && i + 1 < bytes.len() && bytes[i + 1] == '/' {
                in_block_comment = false;
                i += 2;
            } else {
                if c == '\n' {
                    out.push('\n');
                }
                i += 1;
            }
            continue;
        }
        if c == '/' && i + 1 < bytes.len() && bytes[i + 1] == '*' {
            in_block_comment = true;
            i += 2;
            continue;
        }
        if c == '/' && i + 1 < bytes.len() && bytes[i + 1] == '/' {
            while i < bytes.len() && bytes[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if c == '"' {
            i += 1;
            while i < bytes.len() && bytes[i] != '"' {
                if bytes[i] == '\\' {
                    i += 1;
                }
                i += 1;
            }
            i += 1; // closing quote
            out.push_str("\"\"");
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

/// Positions (char index) + ids of `\bv[0-9]+\b` tokens in a line.
fn value_tokens(line: &str) -> Vec<(usize, u64)> {
    let chars: Vec<char> = line.chars().collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if c == 'v'
            && (i == 0 || !(chars[i - 1].is_ascii_alphanumeric() || chars[i - 1] == '_'))
            && i + 1 < chars.len()
            && chars[i + 1].is_ascii_digit()
        {
            let start = i;
            i += 1;
            let mut id: u64 = 0;
            while i < chars.len() && chars[i].is_ascii_digit() {
                id = id
                    .saturating_mul(10)
                    .saturating_add(chars[i] as u64 - '0' as u64);
                i += 1;
            }
            // Must end at a word boundary.
            if i >= chars.len() || !(chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                out.push((start, id));
            }
            continue;
        }
        i += 1;
    }
    out
}

fn final_def_token(line: &str) -> Option<u64> {
    if let Some((_, id)) = def_token_at(line) {
        return Some(id);
    }
    // `var vN;` declarations (phi vars, Phase Q) and bare `vN = ...`
    // assignments at line start also define the value.
    let t = line.trim_start();
    let rest = t.strip_prefix("var v").or_else(|| t.strip_prefix('v'))?;
    let digits: usize = rest.chars().take_while(|c| c.is_ascii_digit()).count();
    if digits == 0 {
        return None;
    }
    let id: u64 = rest[..digits].parse().ok()?;
    let after = rest[digits..].trim_start();
    if t.starts_with("var ") {
        if after.starts_with(';') {
            Some(id)
        } else {
            None
        }
    } else if after.starts_with('=') && !after.starts_with("==") {
        Some(id)
    } else {
        None
    }
}

/// Find `final vN =` (single equals) in a line; returns (char_pos, id).
fn def_token_at(line: &str) -> Option<(usize, u64)> {
    let needle = "final v";
    let byte_pos = line.find(needle)?;
    let after = &line[byte_pos + needle.len()..];
    let digits: usize = after.chars().take_while(|c| c.is_ascii_digit()).count();
    if digits == 0 {
        return None;
    }
    let id: u64 = after[..digits].parse().ok()?;
    let rest = after[digits..].trim_start();
    if rest.starts_with('=') && !rest.starts_with("==") {
        // char position of the 'v'
        let char_pos = line[..byte_pos + needle.len() - 1].chars().count();
        Some((char_pos, id))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fruitter_core::ids::FuncId;
    use fruitter_core::lir::LirInstruction;

    fn sample_mir() -> MirFunction {
        let lir = vec![
            LirInstruction::new(0x10, "r0 = \"a\"", vec![]),
            LirInstruction::new(0x14, "cmp r0, r0", vec![]),
            LirInstruction::new(0x18, "b.eq #0x24", vec![]),
            LirInstruction::new(0x1c, "r1 = \"b\"", vec![]),
            LirInstruction::new(0x20, "b #0x24", vec![]),
            LirInstruction::new(0x24, "r2 = \"join\"", vec![]),
            LirInstruction::new(0x28, "StoreField: r5->field_8 = r2", vec![]),
            LirInstruction::new(0x2c, "ret", vec![]),
        ];
        fruitter_core::mir::lift_lir(FuncId::new(0x10), 0x10, "f", &lir)
    }

    #[test]
    fn clean_hir_passes() {
        let mir = sample_mir();
        let (text, _, emitted) =
            crate::structurer::emit_hir_function_ex(&mir, None, None, None, None);
        let errors = verify_hir_output(&mir, &emitted, &text);
        assert!(errors.is_empty(), "{errors:?}\n{text}");
    }

    #[test]
    fn dropped_block_is_reported() {
        let mir = sample_mir();
        let (text, _, mut emitted) =
            crate::structurer::emit_hir_function_ex(&mir, None, None, None, None);
        emitted.clear();
        let errors = verify_hir_output(&mir, &emitted, &text);
        assert!(
            errors
                .iter()
                .any(|e| e.kind == HirVerifyErrorKind::DroppedReachableBlock),
            "{errors:?}"
        );
    }

    #[test]
    fn catch_inside_try_and_empty_catch_are_reported() {
        // Rule 13b regression (v9 bug: markers were matched on the
        // comment-stripped text, so they could never fire). The handler
        // body is trapped inside `try { ... }` and a placeholder empty
        // catch closes the function — the exact stress_app shape.
        let mir = sample_mir();
        let emitted: BTreeSet<BlockId> = mir.blocks.keys().copied().collect();
        let text = "try {\n  final v1 = 1;\n  /* catch (e, st) */\n  final v2 = v1;\n} catch (e, st) { /* handler */ }\n";
        let errors = verify_hir_output(&mir, &emitted, text);
        assert!(
            errors
                .iter()
                .any(|e| e.kind == HirVerifyErrorKind::CatchInsideTry),
            "CatchInsideTry not reported: {errors:?}\n{text}"
        );
        assert!(
            errors
                .iter()
                .any(|e| e.kind == HirVerifyErrorKind::EmptyCatch),
            "EmptyCatch not reported: {errors:?}\n{text}"
        );
    }

    #[test]
    fn well_formed_try_catch_passes_rule_13b() {
        let mir = sample_mir();
        let emitted: BTreeSet<BlockId> = mir.blocks.keys().copied().collect();
        let text = "try {\n  final v1 = 1;\n} catch (e, st) {\n  final v2 = v1;\n}\n";
        let errors = verify_hir_output(&mir, &emitted, text);
        assert!(
            !errors.iter().any(|e| matches!(
                e.kind,
                HirVerifyErrorKind::CatchInsideTry | HirVerifyErrorKind::EmptyCatch
            )),
            "false Rule 13b positives: {errors:?}\n{text}"
        );
    }

    #[test]
    fn rule13c_empty_catch_variants_are_reported() {
        // Plan v10: every comment/whitespace-only catch body counts,
        // not just the literal `} catch (e, st) { /* handler */ }`.
        let mir = sample_mir();
        let emitted: BTreeSet<BlockId> = mir.blocks.keys().copied().collect();
        for text in [
            "try {\n  final v1 = 1;\n} catch (e, st) {\n}\n",
            "try {\n  final v1 = 1;\n} catch (e, st) { /* handler */ }\n",
            "try {\n  final v1 = 1;\n} catch (e, st) {\n  /* catch (e, st) */\n}\n",
        ] {
            let errors = verify_hir_output(&mir, &emitted, text);
            assert!(
                errors
                    .iter()
                    .any(|e| e.kind == HirVerifyErrorKind::EmptyCatch),
                "EmptyCatch not reported for {text:?}: {errors:?}"
            );
        }
    }

    #[test]
    fn rule13c_catch_inside_if_and_unbalanced_braces_are_reported() {
        let mir = sample_mir();
        let emitted: BTreeSet<BlockId> = mir.blocks.keys().copied().collect();
        // `} catch` closing an `if` brace (compass 0x3bdd78 shape).
        let text = "try {\n  if (v1 == v2) {\n  } catch (e, st) {\n    final v3 = 1;\n  }\n}\n";
        let errors = verify_hir_output(&mir, &emitted, text);
        assert!(
            errors
                .iter()
                .any(|e| e.kind == HirVerifyErrorKind::MismatchedTryCatchBrace),
            "MismatchedTryCatchBrace not reported: {errors:?}\n{text}"
        );
        // `} else` while a try brace is innermost.
        let text2 = "if (v1 == v2) {\n  try {\n    final v3 = 1;\n  } else {\n  }\n}\n";
        let errors = verify_hir_output(&mir, &emitted, text2);
        assert!(
            errors
                .iter()
                .any(|e| e.kind == HirVerifyErrorKind::MismatchedTryCatchBrace),
            "else-inside-try not reported: {errors:?}\n{text2}"
        );
        // Unbalanced at end.
        let text3 = "try {\n  final v1 = 1;\n";
        let errors = verify_hir_output(&mir, &emitted, text3);
        assert!(
            errors
                .iter()
                .any(|e| e.kind == HirVerifyErrorKind::MismatchedTryCatchBrace),
            "unbalanced braces not reported: {errors:?}"
        );
        // Rule 13d (Plan v11, Rule 20): the formerly tolerated fallback
        // close `try { ... } /* catch (e, st) */` is invalid Dart and
        // MUST be reported as MismatchedTryCatchBrace.
        let text4 = "try {\n  final v1 = 1;\n} /* catch (e, st) */\nfinal v2 = v1;\n";
        let errors = verify_hir_output(&mir, &emitted, text4);
        assert!(
            errors
                .iter()
                .any(|e| e.kind == HirVerifyErrorKind::MismatchedTryCatchBrace
                    && e.detail
                        .contains("try block closed without catch or finally")),
            "bare try close not reported: {errors:?}\n{text4}"
        );
        // The clean downgraded form (opening retracted to a comment,
        // standalone catch marker) passes Rule 13d/13b cleanly.
        let text5 =
            "/* try 0 (pc+0x0..pc+0x8) */\nfinal v1 = 1;\n/* catch (e, st) */\nfinal v2 = v1;\n";
        let errors = verify_hir_output(&mir, &emitted, text5);
        assert!(
            !errors.iter().any(|e| matches!(
                e.kind,
                HirVerifyErrorKind::MismatchedTryCatchBrace
                    | HirVerifyErrorKind::CatchInsideTry
                    | HirVerifyErrorKind::EmptyCatch
            )),
            "downgraded try form false positive: {errors:?}\n{text5}"
        );
        // A function whose name merely ends in "try" (`_nativeEntry`)
        // must not have its function brace classified as Brace::Try.
        let text6 = "_nativeEntry {\n  final v1 = 1;\n}\n";
        let errors = verify_hir_output(&mir, &emitted, text6);
        assert!(
            !errors
                .iter()
                .any(|e| e.kind == HirVerifyErrorKind::MismatchedTryCatchBrace),
            "_nativeEntry brace misclassified as try: {errors:?}\n{text6}"
        );
    }

    #[test]
    fn undefined_ref_and_debug_dump_are_reported() {
        let mir = sample_mir();
        let emitted: BTreeSet<BlockId> = mir.blocks.keys().copied().collect();
        let text = "final v1 = v99;\nfinal v2 = LoadField { base: ValueId(1) };\n";
        let errors = verify_hir_output(&mir, &emitted, text);
        assert!(
            errors
                .iter()
                .any(|e| e.kind == HirVerifyErrorKind::UndefinedValueRef),
            "{errors:?}"
        );
        assert!(
            errors
                .iter()
                .any(|e| e.kind == HirVerifyErrorKind::LeakedDebugDump),
            "{errors:?}"
        );
    }

    #[test]
    fn v_digits_call_selector_is_not_undefined_value_ref() {
        let mut mir = sample_mir();
        let next_id = mir.instructions.len();
        mir.instructions.push(fruitter_core::mir::MirInstr {
            id: next_id,
            addr: Some(0x30),
            def: None,
            uses: vec![],
            op: fruitter_core::mir::MirOp::CallStatic {
                target: Some(FuncId::new(0x400)),
                selector: "v1".to_owned(),
                args: vec![],
            },
            ty: fruitter_core::types::DartType::bottom(),
            repr: fruitter_core::types::Representation::Unknown,
        });
        let emitted: BTreeSet<BlockId> = mir.blocks.keys().copied().collect();
        let text = "final v1 = v1();\nfinal v2 = v99;\n";
        let errors = verify_hir_output(&mir, &emitted, text);
        let undefs: Vec<&str> = errors
            .iter()
            .filter(|e| e.kind == HirVerifyErrorKind::UndefinedValueRef)
            .map(|e| e.detail.as_str())
            .collect();
        assert_eq!(undefs, vec!["use of undefined v99"]);

        let text_clean = "final v3 = v1();\nfinal v4 = obj.v4();\n";
        let errors_clean = verify_hir_output(&mir, &emitted, text_clean);
        assert!(
            !errors_clean
                .iter()
                .any(|e| e.kind == HirVerifyErrorKind::UndefinedValueRef),
            "{errors_clean:?}"
        );
    }
}
