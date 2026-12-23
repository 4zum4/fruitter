//! Readable linear pseudo-Dart with `label:` / `goto`. It preserves even
//! irregular CFGs and keeps fail-loud blocks visible in the output.

use crate::report::EmitError;
use fruitter_core::lir::LirOp;
use fruitter_core::snapshot::{FunctionInfo, SnapshotModel};
use fruitter_deobf::DeobfResult;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub fn emit_function(
    o: &FunctionInfo,
    resolved: Option<&fruitter_core::provenance::AnnotatedName>,
) -> String {
    let mut out = String::new();
    out.push_str(&format!("// uri: {}\n", o.library_uri));
    out.push_str(&format!(
        "// class: {}  addr: 0x{:x}  size: 0x{:x}\n",
        o.class_name, o.addr, o.size
    ));
    if let Some(a) = resolved {
        out.push_str(&format!(
            "// symbol: {} -> {}  [{:?}] score={:.3}\n",
            a.raw_name,
            a.resolved_name,
            a.provenance,
            a.score_millis as f32 / 1000.0
        ));
        for h in &a.hints {
            out.push_str(&format!(
                "// hint: {} ({:?}) score={:.3}\n",
                h.candidate,
                h.provenance,
                h.score_millis as f32 / 1000.0
            ));
        }
    }
    let name = resolved
        .filter(|a| a.resolved_name != a.raw_name)
        .map(|a| a.resolved_name.as_str())
        .unwrap_or(&o.raw_name);
    out.push_str(&format!(
        "\n/* 0x{:08x} */ {} {} {{\n",
        o.addr, o.class_name, name
    ));

    let branch_targets: std::collections::BTreeSet<u64> = o
        .instructions
        .iter()
        .filter_map(|ins| match &ins.op {
            LirOp::Branch { target, .. } => *target,
            _ => None,
        })
        .collect();

    for ins in &o.instructions {
        if branch_targets.contains(&ins.addr) {
            out.push_str(&format!("L_{:x}:\n", ins.addr));
        }
        let annotation = match &ins.op {
            LirOp::Opaque { reason } => {
                format!(
                    "/* [OPAQUE_ASM @ 0x{:x}] {reason} :: {} */",
                    ins.addr, ins.text
                )
            }
            LirOp::Branch { kind, target } => {
                let target = target
                    .map(|t| format!("L_{t:x}"))
                    .unwrap_or_else(|| "?".to_owned());
                format!("goto {target};  // {kind}")
            }
            LirOp::Return => "return;".to_owned(),
            LirOp::Raw => format!("/* [UNLIFTED @ 0x{:x}] {} */", ins.addr, ins.text),
            _ => ins.text.to_string(),
        };
        out.push_str(&format!("  /* 0x{:08x} */ {}\n", ins.addr, annotation));
        for asm in ins.asm_lines() {
            out.push_str(&format!("  //      {asm}\n"));
        }
    }
    out.push_str("}\n");
    out
}

pub(crate) fn dart_string(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{{{:x}}}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub(crate) fn short_type(ty: &fruitter_core::types::DartType) -> String {
    use fruitter_core::types::{CoreType, PrimitiveKind};
    match &ty.core {
        CoreType::Bottom => "bottom".to_owned(),
        CoreType::Dynamic => "dynamic".to_owned(),
        CoreType::Primitive(p) => match p {
            PrimitiveKind::Smi => "int".to_owned(),
            PrimitiveKind::Int => "int".to_owned(),
            PrimitiveKind::Double => "double".to_owned(),
            PrimitiveKind::Bool => "bool".to_owned(),
            PrimitiveKind::String => "String".to_owned(),
            PrimitiveKind::Null => "Null".to_owned(),
        },
        CoreType::ExactClass(id) => format!("Class{}", id.get()),
        CoreType::List(e) => format!("List<{}>", short_type(e)),
        CoreType::Map(k, v) => format!("Map<{}, {}>", short_type(k), short_type(v)),
        CoreType::Closure { .. } => "Function".to_owned(),
        CoreType::Union(s) => {
            let parts: Vec<String> = s
                .iter()
                .map(|c| {
                    short_type(&fruitter_core::types::DartType {
                        core: c.clone(),
                        nullability: ty.nullability,
                    })
                })
                .collect();
            parts.join(" | ")
        }
    }
}

/// True object byte offset for a raw tagged-pointer immediate
/// (Phase T.3 catalog key space).
pub(crate) fn normalized_byte_offset(offset: u32) -> i64 {
    // Plan v12: single source of truth lives in fruitter-core (shared with
    // `NameOverlay` field keys); behavior identical to the former copy.
    fruitter_core::provenance::normalized_byte_offset(offset)
}

/// Resolve a field offset to a renamed field, gated on the receiver's
/// ClassId (Phase T.3, Rule 16): a name is only borrowed when the
/// (ClassId, offset) pair matches exactly - never across classes.
/// Falls back to the catalog (same gating), then `field_0x...`.
pub(crate) fn field_display(
    offset: u32,
    class_id: Option<fruitter_core::ids::ClassId>,
    fields: Option<&BTreeMap<String, fruitter_core::provenance::AnnotatedName>>,
    catalog: Option<&[fruitter_core::snapshot::FieldCatalogEntry]>,
) -> String {
    if let Some(cid) = class_id {
        if let Some(fields) = fields {
            let key = format!("D:{:016x}:{offset:08x}", cid.get());
            if let Some(a) = fields.get(&key)
                && a.resolved_name != a.raw_name
            {
                return a.resolved_name.clone();
            }
        }
        if let Some(catalog) = catalog {
            let norm = normalized_byte_offset(offset);
            if let Some(o) = catalog
                .iter()
                .find(|o| o.owner_class_id == Some(cid) && o.byte_offset() == Some(norm))
            {
                return o.name.clone();
            }
        }
    }
    // Dart tagged-pointer correction (Phase O.4): heap-object pointers carry
    // a +1 tag, so `[obj, #-1]` is the header-tag word at byte 0 and an odd
    // immediate `k` addresses object byte `k+1`.
    if offset == u32::MAX {
        return "header_tags".to_owned();
    }
    let signed = offset as i32;
    if signed < 0 {
        let true_off = signed + 1;
        if true_off == 0 {
            return "header_tags".to_owned();
        }
        return format!("field_{true_off:#x}");
    }
    let display = if offset % 2 == 1 { offset + 1 } else { offset };
    format!("field_0x{display:x}")
}

/// Display name for a frame slot (`slot[-8]` -> `local8`); the mem2reg pass
/// rewrites most of these to SSA moves, this remains for the linear stage.
pub(crate) fn local_slot_name(offset: i64) -> String {
    if offset < 0 {
        format!("local{}", -offset)
    } else {
        format!("local{}", offset)
    }
}

pub(crate) fn mir_arg_text(
    arg: &fruitter_core::mir::MirArg,
    expr_of: &dyn Fn(u64) -> String,
) -> String {
    use fruitter_core::mir::MirArg;
    match arg {
        MirArg::Val(id) => expr_of(id.get()),
        MirArg::Imm(v) => {
            if *v < 0 {
                format!("-{:#x}", v.unsigned_abs())
            } else {
                format!("{v}")
            }
        }
    }
}

/// Dart operator for a binary ARM64 arithmetic mnemonic, if one exists.
pub(crate) fn arithmetic_binary_symbol(op: &str) -> Option<&str> {
    match op {
        "add" | "adds" => Some("+"),
        "sub" | "subs" => Some("-"),
        "mul" => Some("*"),
        "and" | "ands" => Some("&"),
        "orr" => Some("|"),
        "eor" | "eors" => Some("^"),
        "lsl" => Some("<<"),
        "lsr" | "asr" => Some(">>"),
        "sdiv" | "udiv" => Some("~/"),
        "+" | "-" | "*" | "/" | "%" | "&" | "|" | "^" | "<<" | ">>" => Some(op),
        _ => None,
    }
}

/// True when the arithmetic op renders as call-like `op(a, b)` (no
/// Dart binary operator applies) — i.e. it is an ARM64 instruction
/// that merely *looks* like a function call in the HIR.
pub(crate) fn arithmetic_is_call_like(op: &str, arg_count: usize) -> bool {
    if arg_count == 3 && matches!(op, "msub" | "madd") {
        return false;
    }
    !(arg_count == 2 && arithmetic_binary_symbol(op).is_some())
}

/// Receiver class from inferred type info (ExactClass), if known.
/// Phase T.3 completion: when the receiver is `this` — the
/// `FpSlot(-8)` receiver param, possibly reached through copy-prop
/// Move/LocalLoad chains from the original `ldur [x29, #-8]` — fall
/// back to the function's owner class (`MirFunction.owner_class_id`,
/// from `FunctionInfo.class_id` at lift time).
/// ValueId -> flat instruction index, built once per function by the
/// emitters so `receiver_class_id` chain walks stay O(1) per hop
/// instead of rescanning the flat list for every field access
/// (measured: the scan dominated streaming compute on giant dump
/// functions).
pub(crate) fn def_index(
    mir: &fruitter_core::mir::MirFunction,
) -> BTreeMap<fruitter_core::ids::ValueId, usize> {
    mir.instructions
        .iter()
        .enumerate()
        .filter_map(|(i, ins)| ins.def.map(|d| (d, i)))
        .collect()
}

pub(crate) fn receiver_class_id(
    mir: &fruitter_core::mir::MirFunction,
    base: fruitter_core::ids::ValueId,
    def_idx: Option<&BTreeMap<fruitter_core::ids::ValueId, usize>>,
) -> Option<fruitter_core::ids::ClassId> {
    use fruitter_core::lir::RegOrSlot;
    use fruitter_core::types::CoreType;
    if let Some(info) = mir.value_info.get(&base)
        && let CoreType::ExactClass(cid) = info.hard_type.core
    {
        return Some(cid);
    }
    if mir.owner_class_id.is_none() && mir.this_value.is_none() {
        return None;
    }
    let mut cur = base;
    for _ in 0..16 {
        if Some(cur) == mir.this_value {
            return mir.owner_class_id;
        }
        let ins = match def_idx {
            Some(idx) => mir.instructions.get(*idx.get(&cur)?)?,
            None => mir.instructions.iter().find(|i| i.def == Some(cur))?,
        };
        match &ins.op {
            fruitter_core::mir::MirOp::Move(src) => cur = *src,
            fruitter_core::mir::MirOp::LocalLoad { offset: -8 } => {
                return mir.owner_class_id;
            }
            fruitter_core::mir::MirOp::LocalLoad { .. } => {
                cur = *ins.uses.first()?;
            }
            fruitter_core::mir::MirOp::Param(RegOrSlot::FpSlot(-8)) => {
                return mir.owner_class_id;
            }
            _ => return None,
        }
    }
    None
}

pub(crate) fn bare_selector(selector: &str) -> String {
    let last = selector.rsplit("::").next().unwrap_or(selector).trim();
    let last = last.split(' ').next().unwrap_or(last).trim();
    last.trim_end_matches(['<', '>']).to_owned()
}

/// Format one MIR instruction as readable Pseudo-Dart (no Debug dumps).
/// `expr_of` renders a ValueId (possibly inlined by the HIR structurer).
pub(crate) fn format_instr(
    ins: &fruitter_core::mir::MirInstr,
    mir: &fruitter_core::mir::MirFunction,
    model: Option<&SnapshotModel>,
    fields: Option<&BTreeMap<String, fruitter_core::provenance::AnnotatedName>>,
    expr_of: &dyn Fn(u64) -> String,
) -> Option<String> {
    format_instr_idx(ins, mir, model, fields, expr_of, None)
}

/// [`format_instr`] with a prebuilt def->instruction index (see
/// [`def_index`]) for the receiver-class chain walk.
pub(crate) fn format_instr_idx(
    ins: &fruitter_core::mir::MirInstr,
    mir: &fruitter_core::mir::MirFunction,
    model: Option<&SnapshotModel>,
    fields: Option<&BTreeMap<String, fruitter_core::provenance::AnnotatedName>>,
    expr_of: &dyn Fn(u64) -> String,
    def_idx: Option<&BTreeMap<fruitter_core::ids::ValueId, usize>>,
) -> Option<String> {
    format_instr_ctx(ins, mir, model, fields, expr_of, def_idx, None)
}

/// Plan v12 overlay-aware variant: `ctx == None` is exactly the v11 CLI
/// rendering (Rule 21); a GUI passes its `EmitContext` so function/class/
/// field renames land at call sites, allocs and field accesses.
#[allow(clippy::too_many_arguments)]
pub(crate) fn format_instr_ctx(
    ins: &fruitter_core::mir::MirInstr,
    mir: &fruitter_core::mir::MirFunction,
    model: Option<&SnapshotModel>,
    fields: Option<&BTreeMap<String, fruitter_core::provenance::AnnotatedName>>,
    expr_of: &dyn Fn(u64) -> String,
    def_idx: Option<&BTreeMap<fruitter_core::ids::ValueId, usize>>,
    ctx: Option<&crate::doc::EmitContext>,
) -> Option<String> {
    use fruitter_core::mir::MirOp;
    let v = |id: fruitter_core::ids::ValueId| expr_of(id.get());
    let def_prefix = match ins.def {
        Some(d) if !matches!(ins.op, MirOp::Return(_) | MirOp::Branch { .. }) => {
            format!("final {} = ", v(d))
        }
        _ => String::new(),
    };
    let text = match &ins.op {
        // A Nop may still carry an SSA def (e.g. SetupParameters' first def):
        // it must declare the value or later uses dangle (hir_verify Rule 7).
        MirOp::Nop => match ins.def {
            Some(_) => format!("{def_prefix}/*value*/ null"),
            None => return None,
        },
        MirOp::Param(slot) => {
            use fruitter_core::lir::RegOrSlot;
            // Dart AOT fixed registers read as their semantic names, not as
            // fake parameters (Phase O.4).
            let special = match slot {
                RegOrSlot::Named(n) if &*fruitter_core::lir::named_str(*n) == "thr" => Some("THR"),
                RegOrSlot::Named(n) if &*fruitter_core::lir::named_str(*n) == "null" => {
                    Some("null")
                }
                RegOrSlot::Named(n) if &*fruitter_core::lir::named_str(*n) == "heap" => {
                    Some("HEAP_BASE")
                }
                RegOrSlot::Named(n) if &*fruitter_core::lir::named_str(*n) == "pp" => Some("PP"),
                RegOrSlot::Reg(26) => Some("THR"),
                RegOrSlot::Reg(22) => Some("null"),
                RegOrSlot::Reg(28) => Some("HEAP_BASE"),
                RegOrSlot::Reg(27) => Some("PP"),
                _ => None,
            };
            match special {
                Some(s) => format!("{def_prefix}{s}"),
                // The receiver param renders as `this`, not a fake
                // `/*param Reg(1)*/ null` (Phase T.3/U exit gate).
                None if mir.this_value.is_some() && ins.def == mir.this_value => {
                    format!("{def_prefix}this")
                }
                // Remaining entry params are genuine incoming values:
                // name them by register/slot instead of a fake null.
                None => match slot {
                    RegOrSlot::Reg(n) => format!("{def_prefix}x{n}"),
                    RegOrSlot::FpSlot(off) => {
                        format!("{def_prefix}{}", local_slot_name((*off).into()))
                    }
                    _ => format!("{def_prefix}/*param {slot:?}*/ null"),
                },
            }
        }
        MirOp::Phi { incoming } => {
            let parts: Vec<String> = incoming.iter().map(|(_, val)| v(*val)).collect();
            format!("{def_prefix}phi({})", parts.join(", "))
        }
        MirOp::ConstNull => format!("{def_prefix}null"),
        MirOp::ConstString { value } => format!("{def_prefix}{}", dart_string(value)),
        MirOp::ConstInt { value } => format!("{def_prefix}{value}"),
        MirOp::ConstDouble { bits } => format!("{def_prefix}{}", f64::from_bits(*bits)),
        MirOp::ConstBool { value } => format!("{def_prefix}{value}"),
        MirOp::UnresolvedRegister(r) => format!("{def_prefix}/* unresolved register: {r} */ null"),
        MirOp::DecompressPointer(src) => format!("{def_prefix}decompress({})", v(*src)),
        MirOp::LoadClassId(src) => format!("{def_prefix}{}.classId", v(*src)),
        MirOp::LocalLoad { offset } => {
            format!("{def_prefix}{}", local_slot_name(*offset))
        }
        // LocalStore carries the slot's SSA def: declare it or later phi/load
        // uses of that ValueId dangle (Rule 7).
        MirOp::LocalStore { value, offset } => {
            format!("{def_prefix}{} = {}", local_slot_name(*offset), v(*value))
        }
        MirOp::LoadStaticField { field } => {
            format!("{def_prefix}/*static {field}*/ null")
        }
        MirOp::StoreStaticField { field, value } => {
            format!("/*static {field}*/ = {}", v(*value))
        }
        MirOp::InitLateFinalStaticField { field } => {
            format!("{def_prefix}/*late-init {field}*/ null")
        }
        MirOp::LoadGlobal { name } => format!("{def_prefix}/*global {name}*/ null"),
        MirOp::DispatchLoad { offset } => {
            format!("{def_prefix}/*dispatch[{offset}]*/ null")
        }
        MirOp::IndirectCall(callee) => format!("{def_prefix}{}()", v(*callee)),
        MirOp::Arithmetic { op, args } => {
            let a: Vec<String> = args.iter().map(|x| mir_arg_text(x, expr_of)).collect();
            // ARM64 mnemonic -> Dart operator for binary forms (Phase O.1:
            // immediates are real operands now, e.g. `add(v12, 0x10)`).
            let sym = arithmetic_binary_symbol(op);
            if op == "msub" && a.len() == 3 {
                format!("{def_prefix}{} - ({} * {})", a[2], a[0], a[1])
            } else if op == "madd" && a.len() == 3 {
                format!("{def_prefix}{} + ({} * {})", a[2], a[0], a[1])
            } else if a.len() == 2
                && let Some(sym) = sym
            {
                format!("{def_prefix}{} {sym} {}", a[0], a[1])
            } else if a.len() == 1 {
                format!("{def_prefix}{op}({})", a[0])
            } else {
                format!("{def_prefix}{op}({})", a.join(", "))
            }
        }
        MirOp::LoadPool { pool, note } => {
            // Plan v10 Phase Z.2: render decoded pool entries by kind
            // (scalar literals directly; objects/classes/closures as
            // typed comments) instead of an opaque `/*pool ...*/ null`.
            let resolved = model.and_then(|m| m.pool.get(pool)).map(|e| {
                use fruitter_core::snapshot::PoolEntry;
                match e {
                    PoolEntry::String(s) => dart_string(s),
                    PoolEntry::Smi(n) | PoolEntry::Mint(n) => n.to_string(),
                    PoolEntry::Double(bits) => f64::from_bits(*bits).to_string(),
                    PoolEntry::Bool(b) => b.to_string(),
                    PoolEntry::Null => "null".to_owned(),
                    PoolEntry::TypeArgs(t) => format!("/*TypeArgs {t}*/ null"),
                    PoolEntry::ImmutableList(_) => "/*ImmutableList*/ null".to_owned(),
                    PoolEntry::ImmutableMap(_) => "/*ImmutableMap*/ null".to_owned(),
                    PoolEntry::Closure { owner, .. } => {
                        format!("/*closure {owner}*/ null")
                    }
                    PoolEntry::ClassRef(name) => format!("/*class {name}*/ null"),
                    PoolEntry::FieldRef(name) => format!("/*field {name}*/ null"),
                    PoolEntry::FunctionRef { name, .. } => {
                        format!("/*function {name}*/ null")
                    }
                    PoolEntry::Object { class_name, .. } => {
                        format!("/*{class_name} instance*/ null")
                    }
                    PoolEntry::UnlinkedCall { selector, .. } => {
                        format!("/*unlinked-call {selector}*/ null")
                    }
                    PoolEntry::SubtypeTestCache => "/*SubtypeTestCache*/ null".to_owned(),
                    PoolEntry::Unknown(raw) => format!("/*pool-entry {raw}*/ null"),
                }
            });
            match resolved {
                Some(s) => format!("{def_prefix}{s}"),
                None => format!(
                    "{def_prefix}/*pool 0x{:x}: {}*/ null",
                    pool.get(),
                    note.trim()
                ),
            }
        }
        MirOp::LoadField { base, offset } => {
            let cid = receiver_class_id(mir, *base, def_idx);
            let catalog = model.map(|m| m.field_catalog.as_slice());
            let fname = cid
                .and_then(|c| {
                    ctx.and_then(|x| x.overlay)
                        .and_then(|o| o.field_name(c, *offset))
                })
                .map(str::to_owned)
                .unwrap_or_else(|| field_display(*offset, cid, fields, catalog));
            format!("{def_prefix}{}.{}", v(*base), fname)
        }
        MirOp::StoreField {
            base,
            offset,
            value,
        } => {
            let cid = receiver_class_id(mir, *base, def_idx);
            let catalog = model.map(|m| m.field_catalog.as_slice());
            let fname = cid
                .and_then(|c| {
                    ctx.and_then(|x| x.overlay)
                        .and_then(|o| o.field_name(c, *offset))
                })
                .map(str::to_owned)
                .unwrap_or_else(|| field_display(*offset, cid, fields, catalog));
            format!("{}.{} = {}", v(*base), fname, v(*value))
        }
        MirOp::ArrayLoad { base, index } => {
            format!("{def_prefix}{}[{}]", v(*base), v(*index))
        }
        MirOp::ArrayStore { base, index, value } => {
            format!("{}[{}] = {}", v(*base), v(*index), v(*value))
        }
        MirOp::AllocObject {
            class_id,
            class_hint,
            fast_path_tlab,
            ..
        } => {
            let hint_owned;
            let hint = match (
                class_id.and_then(|c| ctx.and_then(|x| x.overlay).and_then(|o| o.class_name(c))),
                class_hint.is_empty(),
            ) {
                (Some(n), _) => {
                    hint_owned = n.to_owned();
                    hint_owned.as_str()
                }
                (None, true) => "Object",
                (None, false) => class_hint.as_str(),
            };
            let tlab = if *fast_path_tlab { " /*tlab*/" } else { "" };
            format!("{def_prefix}new {hint}(){tlab}")
        }
        MirOp::CallStatic {
            target,
            selector,
            args,
        } => {
            let sel = bare_selector(selector);
            // Statically-classified `[]`/`[]=` (Blutter notes make them
            // CallStatic): args layout is [receiver, key, value?].
            if sel == "[]" {
                let rec = args.first().map(|x| v(*x)).unwrap_or_else(|| "this".into());
                let key = args.get(1).map(|x| v(*x)).unwrap_or_else(|| "?".into());
                format!("{def_prefix}{rec}[{key}]")
            } else if sel == "[]=" {
                let rec = args.first().map(|x| v(*x)).unwrap_or_else(|| "this".into());
                let key = args.get(1).map(|x| v(*x)).unwrap_or_else(|| "?".into());
                let val = args.get(2).map(|x| v(*x)).unwrap_or_else(|| "?".into());
                format!("{def_prefix}{rec}[{key}] = {val}")
            } else {
                let a: Vec<String> = args.iter().map(|x| v(*x)).collect();
                // Plan v12: GUI overlay/resolved callee name wins over the
                // raw selector at direct call sites.
                let renamed = target.and_then(|t| ctx.and_then(|x| x.func_display(t)));
                if let Some(name) = renamed {
                    format!("{def_prefix}{name}({})", a.join(", "))
                } else if sel.is_empty() || sel.contains(' ') || sel.contains('[') {
                    // Plan v13 #1 (GUI path only, `ctx.is_some()`): DWARF
                    // `sub_...` callees carry no selector, so the v11
                    // anonymous `call(...)` would leave the HIR line with
                    // no jumpable Func span. Fall back to the snapshot
                    // raw name, then `sub_{addr:x}`. With `ctx.is_none()`
                    // (CLI) the byte-exact v11 `call(...)` is preserved.
                    let gui_name = if ctx.is_some() {
                        target.and_then(|t| {
                            let raw = model
                                .and_then(|m| m.functions.get(&t))
                                .map(|f| f.raw_name.as_str())
                                .filter(|s| !s.is_empty());
                            Some(match raw {
                                Some(r) => r.to_owned(),
                                None => format!("sub_{:x}", t.get()),
                            })
                        })
                    } else {
                        None
                    };
                    match gui_name {
                        Some(name) => format!("{def_prefix}{name}({})", a.join(", ")),
                        None => format!("{def_prefix}call({})", a.join(", ")),
                    }
                } else {
                    format!("{def_prefix}{sel}({})", a.join(", "))
                }
            }
        }
        MirOp::CallDispatchTable {
            receiver,
            selector_offset,
            args,
            ..
        } => {
            let a: Vec<String> = args.iter().map(|x| v(*x)).collect();
            match receiver {
                Some(r) => format!(
                    "{def_prefix}{}.dispatch_{selector_offset:x}({})",
                    v(*r),
                    a.join(", ")
                ),
                None => format!("{def_prefix}dispatch_{selector_offset:x}({})", a.join(", ")),
            }
        }
        MirOp::CallSwitchable {
            receiver,
            selector,
            args,
            ..
        } => {
            let rec = receiver.map(v);
            let sel = bare_selector(selector);
            if sel == "[]" {
                let key = args.first().map(|x| v(*x)).unwrap_or_else(|| "?".into());
                match rec {
                    Some(r) => format!("{def_prefix}{r}[{key}]"),
                    None => format!("{def_prefix}this[{key}]"),
                }
            } else if sel == "[]=" {
                let key = args.first().map(|x| v(*x)).unwrap_or_else(|| "?".into());
                let val = args.get(1).map(|x| v(*x)).unwrap_or_else(|| "?".into());
                match rec {
                    Some(r) => format!("{def_prefix}{r}[{key}] = {val}"),
                    None => format!("{def_prefix}this[{key}] = {val}"),
                }
            } else {
                let a: Vec<String> = args.iter().map(|x| v(*x)).collect();
                match rec {
                    Some(r) if !sel.is_empty() => {
                        format!("{def_prefix}{r}.{sel}({})", a.join(", "))
                    }
                    Some(r) => format!("{def_prefix}{r}.call({})", a.join(", ")),
                    None => format!("{def_prefix}{sel}({})", a.join(", ")),
                }
            }
        }
        MirOp::CallClosure { closure, args } => {
            let a: Vec<String> = args.iter().map(|x| v(*x)).collect();
            format!("{def_prefix}{}({})", v(*closure), a.join(", "))
        }
        MirOp::CallRuntimeStub { stub, .. } => {
            format!("{def_prefix}/*stub {stub}*/ null")
        }
        MirOp::SmiTag(src) => format!("{def_prefix}smiTag({})", v(*src)),
        MirOp::SmiUntag(src) => format!("{def_prefix}smiUntag({})", v(*src)),
        MirOp::BoxInt64(src) => format!("{def_prefix}box({})", v(*src)),
        MirOp::UnboxInt64(src) => format!("{def_prefix}unbox({})", v(*src)),
        MirOp::BoxDouble(src) => format!("{def_prefix}boxDouble({})", v(*src)),
        MirOp::UnboxDouble(src) => format!("{def_prefix}unboxDouble({})", v(*src)),
        MirOp::Compare { lhs, rhs } => format!("/* cmp {}, {} */", v(*lhs), v(*rhs)),
        MirOp::Branch { kind, target } => {
            let t = target
                .map(|t| format!("L_{t:x}"))
                .unwrap_or_else(|| "?".to_owned());
            if kind == "b" {
                format!("goto {t};")
            } else {
                format!("if (/*{kind}*/) goto {t};")
            }
        }
        MirOp::Return(Some(val)) => format!("return {};", v(*val)),
        MirOp::Return(None) => "return;".to_owned(),
        MirOp::Move(src) => format!("{def_prefix}{}", v(*src)),
        MirOp::OpaqueAsm {
            addr,
            reason,
            disasm,
        } => {
            format!(
                "/* [OPAQUE_ASM @ 0x{addr:x}] {reason}: {} */",
                disasm.trim()
            )
        }
    };
    let ty_suffix = ins.def.and_then(|d| {
        let mut parts = Vec::new();
        if !matches!(ins.ty.core, fruitter_core::types::CoreType::Bottom) {
            parts.push(format!("ty={}", short_type(&ins.ty)));
        }
        if let Some(info) = mir.value_info.get(&d)
            && let Some(hint) = info.soft_hints.first()
        {
            parts.push(format!("soft-hint: {}", short_type(&hint.suggested_type)));
        }
        if parts.is_empty() {
            None
        } else {
            Some(parts.join(", "))
        }
    });
    Some(match ty_suffix {
        Some(s) => {
            if text.starts_with("//") || text.starts_with("/*") || text.ends_with(';') {
                format!("{text} // {s}")
            } else {
                format!("{text}; // {s}")
            }
        }
        None => {
            if text.starts_with("//") || text.starts_with("/*") || text.ends_with(';') {
                text
            } else {
                format!("{text};")
            }
        }
    })
}

/// Emit from the typed, normalized MIR as readable Pseudo-Dart.
pub fn emit_mir_function(
    mir: &fruitter_core::mir::MirFunction,
    o: Option<&FunctionInfo>,
    model: Option<&SnapshotModel>,
    fields: Option<&BTreeMap<String, fruitter_core::provenance::AnnotatedName>>,
    resolved: Option<&fruitter_core::provenance::AnnotatedName>,
) -> String {
    emit_mir_function_ctx(mir, o, model, fields, resolved, None)
}

/// Overlay-aware variant of [`emit_mir_function`] (Plan v12): header name,
/// local `v<id>` tokens (declaration + uses via `expr_of`), call targets,
/// fields, classes and per-address user comments follow the overlay.
pub fn emit_mir_function_ctx(
    mir: &fruitter_core::mir::MirFunction,
    o: Option<&FunctionInfo>,
    model: Option<&SnapshotModel>,
    fields: Option<&BTreeMap<String, fruitter_core::provenance::AnnotatedName>>,
    resolved: Option<&fruitter_core::provenance::AnnotatedName>,
    ctx: Option<&crate::doc::EmitContext>,
) -> String {
    use fruitter_core::mir::MirOp;
    let mut out = String::new();
    if let Some(o) = o {
        out.push_str(&format!(
            "// uri: {}\n// class: {}\n",
            o.library_uri, o.class_name
        ));
    }
    if let Some(a) = resolved {
        out.push_str(&format!(
            "// symbol: {} -> {} [{:?}] score={:.3}\n",
            a.raw_name,
            a.resolved_name,
            a.provenance,
            a.score_millis as f32 / 1000.0
        ));
    }
    let header_name = ctx
        .and_then(|x| x.overlay)
        .and_then(|o| o.func_name(mir.func_id))
        .map(str::to_owned)
        .unwrap_or_else(|| mir.name.clone());
    out.push_str(&format!("\n/* 0x{:08x} */ {} {{\n", mir.addr, header_name));
    let targets: std::collections::BTreeSet<u64> = mir
        .instructions
        .iter()
        .filter_map(|i| match &i.op {
            MirOp::Branch {
                target: Some(t), ..
            } => Some(*t),
            _ => None,
        })
        .collect();
    let def_idx = def_index(mir);
    for ins in &mir.instructions {
        let addr = ins.addr.unwrap_or(0);
        if targets.contains(&addr) {
            out.push_str(&format!("L_{addr:x}:\n"));
        }
        let expr_of = |id: u64| -> String {
            ctx.and_then(|x| x.local_display(mir.func_id, fruitter_core::ids::ValueId::new(id)))
                .unwrap_or_else(|| format!("v{id}"))
        };
        if let Some(text) = format_instr_ctx(ins, mir, model, fields, &expr_of, Some(&def_idx), ctx)
        {
            let comment = ctx
                .and_then(|x| x.overlay)
                .and_then(|o| o.comment(mir.func_id, addr));
            let suffix = comment.map(|c| format!(" // {c}")).unwrap_or_default();
            out.push_str(&format!(
                "  /* 0x{addr:08x} */ {}{}\n",
                text.replace(['\n', '\r'], " "),
                suffix
            ));
        }
    }
    out.push_str("}\n");
    out
}

pub fn write_linear(
    out_dir: &Path,
    model: &SnapshotModel,
    result: &DeobfResult,
) -> Result<Vec<PathBuf>, EmitError> {
    let mut groups: BTreeMap<String, Vec<&FunctionInfo>> = BTreeMap::new();
    for o in model.functions.values().filter(|o| !o.is_stub) {
        groups.entry(o.library_uri.clone()).or_default().push(o);
    }
    for funcs in groups.values_mut() {
        funcs.sort_by_key(|o| o.addr);
    }

    // Rule 18 (zero-loss emission): collision-free names per subdir group.
    let subdir_of = |uri: &str| {
        let is_app =
            !uri.starts_with("package:flutter/") && !uri.starts_with("dart:") && !uri.is_empty();
        if is_app { "app" } else { "packages" }
    };
    let file_names =
        crate::naming::assign_file_names(groups.keys().map(|u| (u.as_str(), subdir_of(u))), false);
    let manifest: BTreeMap<String, String> = groups
        .keys()
        .map(|uri| {
            (
                uri.clone(),
                format!("{}/{}", subdir_of(uri), file_names[uri]),
            )
        })
        .collect();
    std::fs::create_dir_all(out_dir.join("linear"))?;
    std::fs::write(
        out_dir.join("linear").join("manifest.json"),
        serde_json::to_string_pretty(&manifest)?,
    )?;

    let mut written = Vec::new();
    for (uri, funcs) in &groups {
        let subdir = subdir_of(uri);
        let dir = out_dir.join("linear").join(subdir);
        std::fs::create_dir_all(&dir)?;
        let path = dir.join(&file_names[uri]);
        let mut text = String::new();
        text.push_str(&format!(
            "// Fruitter linear pseudo-Dart\n// library: {uri}\n\n"
        ));
        for &o in funcs {
            let key = format!("{:08x}", o.addr);
            let resolved = result.functions.get(&key);
            if let Some(mir) = result.mirs.get(&key) {
                text.push_str(&emit_mir_function(
                    mir,
                    Some(o),
                    Some(model),
                    Some(&result.fields),
                    resolved,
                ));
            } else {
                text.push_str(&emit_function(o, resolved));
            }
            text.push('\n');
        }
        std::fs::write(&path, text)?;
        written.push(path);
    }
    written.sort();
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fruitter_core::lir::LirInstruction;

    #[test]
    fn emits_labels_gotos_and_opaque_blocks() {
        let mut o = FunctionInfo::new(0x1000);
        o.raw_name = "a".to_owned();
        o.instructions = vec![
            LirInstruction::new(0x1000, "r0 = Null", vec![]),
            LirInstruction::new(0x1004, "b #0x1000", vec![]),
            LirInstruction::new(0x1008, "frobnicate r0", vec![]),
        ];
        let text = emit_function(&o, None);
        assert!(text.contains("goto L_1000"));
        assert!(text.contains("L_1000:"));
        assert!(text.contains("OPAQUE_ASM"));
    }

    #[test]
    fn field_display_never_borrows_name_across_classes() {
        use fruitter_core::ids::ClassId;
        use fruitter_core::provenance::AnnotatedName;
        let mut fields = BTreeMap::new();
        // Class 0xb5 has a renamed field at offset 0xc.
        let mut a = AnnotatedName::original("xYz");
        a.resolved_name = "displayName".to_owned();
        fields.insert(format!("D:{:016x}:0000000c", 0xb5u64), a);
        // Receiver class 0xb4 (VU.total): must NOT borrow displayName.
        let got = field_display(0xc, Some(ClassId::new(0xb4)), Some(&fields), None);
        assert_eq!(got, "field_0xc", "cross-class borrow: {got}");
        // Unknown receiver class: also fallback.
        let got = field_display(0xc, None, Some(&fields), None);
        assert_eq!(got, "field_0xc");
        // Matching class: name resolves.
        let got = field_display(0xc, Some(ClassId::new(0xb5)), Some(&fields), None);
        assert_eq!(got, "displayName");
    }

    #[test]
    fn static_index_assign_renders_as_indexing_not_call() {
        use fruitter_core::ids::ValueId;
        use fruitter_core::mir::{MirFunction, MirInstr, MirOp};
        let mir = MirFunction {
            func_id: Default::default(),
            addr: 0x1000,
            name: "o".to_owned(),
            entry: Default::default(),
            params: Vec::new(),
            blocks: BTreeMap::new(),
            instructions: Vec::new(),
            value_info: BTreeMap::new(),
            owner_class_id: None,
            this_value: None,
            opaque_count: 0,
            unresolved_reg_count: 0,
        };
        let ins = MirInstr {
            id: 0,
            addr: Some(0x1000),
            op: MirOp::CallStatic {
                target: None,
                selector: "[Phd] eV::[]=".to_owned(),
                args: vec![ValueId::new(1), ValueId::new(2), ValueId::new(3)],
            },
            def: None,
            uses: vec![ValueId::new(1), ValueId::new(2), ValueId::new(3)],
            ty: Default::default(),
            repr: Default::default(),
        };
        let text = format_instr(&ins, &mir, None, None, &|id| format!("v{id}")).unwrap();
        assert_eq!(text, "v1[v2] = v3;");
    }

    #[test]
    fn msub_and_madd_render_ternary_expressions() {
        use fruitter_core::ids::ValueId;
        use fruitter_core::mir::{MirArg, MirFunction, MirInstr, MirOp};
        let mir = MirFunction {
            func_id: Default::default(),
            addr: 0x1000,
            name: "f".to_owned(),
            entry: Default::default(),
            params: Vec::new(),
            blocks: BTreeMap::new(),
            instructions: Vec::new(),
            value_info: BTreeMap::new(),
            owner_class_id: None,
            this_value: None,
            opaque_count: 0,
            unresolved_reg_count: 0,
        };
        let msub = MirInstr {
            id: 0,
            addr: Some(0x1000),
            op: MirOp::Arithmetic {
                op: "msub".to_owned(),
                args: vec![
                    MirArg::Val(ValueId::new(4)),
                    MirArg::Val(ValueId::new(2)),
                    MirArg::Val(ValueId::new(1)),
                ],
            },
            def: Some(ValueId::new(3)),
            uses: vec![ValueId::new(4), ValueId::new(2), ValueId::new(1)],
            ty: Default::default(),
            repr: Default::default(),
        };
        let text = format_instr(&msub, &mir, None, None, &|id| format!("v{id}")).unwrap();
        assert_eq!(text, "final v3 = v1 - (v4 * v2);");
        assert!(!arithmetic_is_call_like("msub", 3));
        assert!(!arithmetic_is_call_like("madd", 3));
    }
}
