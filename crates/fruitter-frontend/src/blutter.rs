//! Blutter output parser (`pp.txt`, `objs.txt`, `asm/**/*.dart`).
//!
//! The parser is intentionally textual and conservative: it never guesses a
//! semantic name for an obfuscated symbol. It records raw names, addresses,
//! annotations and pool entries exactly as Blutter printed them.

use crate::{FrontendError, SnapshotFrontend};
use fruitter_core::ids::{ClassId, FuncId, LibraryId, PoolIdx};
use fruitter_core::lir::LirOp;
use fruitter_core::snapshot::{
    ClassInfo, FunctionInfo, Library, PointerMode, PoolEntry, SnapshotModel,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

const SYNTHETIC_POOL_BASE: u32 = 0x8000_0000;

pub struct BlutterFrontend;

impl SnapshotFrontend for BlutterFrontend {
    fn name(&self) -> &'static str {
        "blutter"
    }

    fn parse(&self, dir: &Path) -> Result<SnapshotModel, FrontendError> {
        let pp = dir.join("pp.txt");
        let objs = dir.join("objs.txt");
        let asm = dir.join("asm");
        if !pp.is_file() && !asm.is_dir() {
            return Err(FrontendError::Invalid(format!(
                "{} is not a Blutter output directory (no pp.txt / asm/)",
                dir.display()
            )));
        }

        let mut model = SnapshotModel::default();
        let mut synthetic = 0u32;

        if pp.is_file() {
            let text = fs::read_to_string(&pp)?;
            parse_pp_text(&text, &mut model.pool, &mut synthetic);
        }
        if objs.is_file() {
            let text = fs::read_to_string(&objs)?;
            parse_objs_text(&text, &mut model.pool, &mut synthetic);
        }
        if asm.is_dir() {
            let mut files = Vec::new();
            collect_dart_files(&asm, &mut files)?;
            files.sort();
            for file in files {
                let text = fs::read_to_string(&file)?;
                parse_asm_text(&text, &mut model);
            }
        }

        // Obfuscated builds print `[pp+0x...]` offsets but suppress the string
        // literal in the annotation. Resolve pool offsets back to literals so
        // the anchor and selector passes still see the same constants.
        resolve_pool_strings(&mut model);

        // Optional Dart version evidence (Blutter dumps usually lack it;
        // a sidecar version.txt/snapshot_version.txt is honored when present).
        for name in ["version.txt", "snapshot_version.txt", "dart_version.txt"] {
            if let Ok(v) = fs::read_to_string(dir.join(name)) {
                let v = v.trim().to_owned();
                if !v.is_empty() {
                    model.dart_version = Some(v);
                    break;
                }
            }
        }

        model.pointer_mode = detect_pointer_mode(&model);
        deduplicate_libraries(&mut model);
        link_classes(&mut model);
        Ok(model)
    }
}

fn parse_int(s: &str) -> Option<i64> {
    let s = s.trim().trim_end_matches(',').trim();
    if let Some(hex) = s.strip_prefix("0x") {
        i64::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<i64>().ok()
    }
}

pub fn quoted_strings(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            let mut j = i + 1;
            let mut value = String::new();
            while j < bytes.len() {
                if bytes[j] == b'\\' && j + 1 < bytes.len() {
                    let c = bytes[j + 1];
                    value.push(match c {
                        b'n' => '\n',
                        b't' => '\t',
                        b'r' => '\r',
                        other => other as char,
                    });
                    j += 2;
                    continue;
                }
                if bytes[j] == b'"' {
                    break;
                }
                value.push(bytes[j] as char);
                j += 1;
            }
            if j < bytes.len() && !value.is_empty() {
                out.push(value);
            }
            i = j + 1;
        } else {
            i += 1;
        }
    }
    out.sort();
    out.dedup();
    out
}

fn synthetic_string(s: &str, pool: &mut BTreeMap<PoolIdx, PoolEntry>, next: &mut u32) {
    if !pool
        .values()
        .any(|e| matches!(e, PoolEntry::String(v) if v == s))
    {
        pool.insert(
            PoolIdx::new(SYNTHETIC_POOL_BASE + *next),
            PoolEntry::String(s.to_owned()),
        );
        *next += 1;
    }
}

/// Parse every `[pp+0x..] ...` block, including multi-line object dumps.
pub fn parse_pp_text(text: &str, pool: &mut BTreeMap<PoolIdx, PoolEntry>, synthetic: &mut u32) {
    let lines: Vec<&str> = text.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i].trim_end();
        if let Some(rest) = line.strip_prefix("[pp+")
            && let Some(end) = rest.find(']')
        {
            let hex = &rest[..end];
            let idx = u32::from_str_radix(hex.trim_start_matches("0x"), 16).unwrap_or(0);
            let mut block = String::new();
            block.push_str(rest[end + 1..].trim());
            i += 1;
            while i < lines.len() {
                let next = lines[i];
                if next.trim_start().starts_with("[pp+") {
                    break;
                }
                block.push('\n');
                block.push_str(next.trim_end());
                i += 1;
            }
            let entry = parse_pool_block(block.trim());
            for s in quoted_strings(block.trim()) {
                if !matches!(entry, PoolEntry::String(ref v) if v == &s) {
                    synthetic_string(&s, pool, synthetic);
                }
            }
            pool.insert(PoolIdx::new(idx), entry);
            continue;
        }
        i += 1;
    }
}

fn parse_pool_block(block: &str) -> PoolEntry {
    let first = block.lines().next().unwrap_or("").trim();
    let (kind, value) = match first.split_once(':') {
        Some((k, v)) => (k.trim(), v.trim()),
        None => (first, ""),
    };
    match kind {
        "String" => PoolEntry::String(
            quoted_strings(value)
                .into_iter()
                .next()
                .unwrap_or_else(|| value.to_owned()),
        ),
        "Smi" => PoolEntry::Smi(parse_int(value).unwrap_or(0)),
        "Mint" | "Int64" => PoolEntry::Mint(parse_int(value).unwrap_or(0)),
        "Double" => PoolEntry::Double(
            value
                .parse::<f64>()
                .unwrap_or_else(|_| parse_int(value).unwrap_or(0) as f64)
                .to_bits(),
        ),
        "Bool" => PoolEntry::Bool(value.starts_with("true")),
        "Null" | "Sentinel" => PoolEntry::Null,
        "TypeArguments" | "TypeArguments:" => PoolEntry::TypeArgs(value.to_owned()),
        "Class" => PoolEntry::ClassRef(value.to_owned()),
        "Field" => PoolEntry::FieldRef(value.to_owned()),
        "Function" => {
            let addr = value
                .rsplit_once("(0x")
                .and_then(|(_, v)| v.strip_suffix(')'))
                .and_then(|v| u64::from_str_radix(v, 16).ok())
                .unwrap_or(0);
            PoolEntry::FunctionRef {
                name: value.to_owned(),
                addr,
            }
        }
        "Closure" | "AnonymousClosure" => {
            let addr = value
                .rsplit_once("(0x")
                .and_then(|(_, v)| v.strip_suffix(')'))
                .and_then(|v| u64::from_str_radix(v, 16).ok())
                .unwrap_or(0);
            PoolEntry::Closure {
                addr,
                owner: value.to_owned(),
            }
        }
        "Stub" => PoolEntry::Unknown(first.to_owned()),
        _ if first.starts_with("List(") => PoolEntry::ImmutableList(Vec::new()),
        _ if first.starts_with("Map(") => PoolEntry::ImmutableMap(Vec::new()),
        _ if first.starts_with("Obj!") => {
            let (class_name, addr) = parse_obj_header(first);
            let mut fields = Vec::new();
            for line in block.lines().skip(1) {
                let t = line.trim();
                if let Some((k, v)) = t.split_once(':')
                    && k.starts_with("off_")
                    && !v.trim().is_empty()
                {
                    fields.push((k.trim().to_owned(), v.trim().to_owned()));
                }
            }
            fields.sort();
            PoolEntry::Object {
                class_name,
                addr,
                fields,
            }
        }
        _ => PoolEntry::Unknown(first.to_owned()),
    }
}

pub fn parse_obj_header(header: &str) -> (String, u64) {
    let h = header.trim().trim_end_matches(':').trim();
    let rest = h.strip_prefix("Obj!").unwrap_or(h);
    if let Some((name, addr)) = rest.split_once('@') {
        let addr = u64::from_str_radix(addr.trim(), 16).unwrap_or(0);
        (name.to_owned(), addr)
    } else {
        (rest.to_owned(), 0)
    }
}

type ObjFields = Vec<(String, String)>;
type CurrentObj = Option<(String, u64, ObjFields)>;

/// Parse `objs.txt` object dumps and fold their fields into the pool.
pub fn parse_objs_text(text: &str, pool: &mut BTreeMap<PoolIdx, PoolEntry>, synthetic: &mut u32) {
    let mut current: CurrentObj = None;
    for line in text.lines() {
        let t = line.trim_end();
        if t.starts_with("Obj!") && t.contains(": {") {
            if let Some((name, addr, fields)) = current.take() {
                insert_object(name, addr, fields, pool, synthetic);
            }
            let (name, addr) = parse_obj_header(t);
            current = Some((name, addr, Vec::new()));
            continue;
        }
        if t.trim() == "}" {
            if let Some((name, addr, fields)) = current.take() {
                insert_object(name, addr, fields, pool, synthetic);
            }
            continue;
        }
        if let Some((_, _, fields)) = current.as_mut() {
            let trimmed = t.trim();
            if let Some((k, v)) = trimmed.split_once(':')
                && k.starts_with("off_")
                && !v.trim().is_empty()
                && !v.trim().ends_with('{')
            {
                fields.push((k.to_owned(), v.trim().to_owned()));
                for s in quoted_strings(v) {
                    synthetic_string(&s, pool, synthetic);
                }
            }
        }
    }
    if let Some((name, addr, fields)) = current.take() {
        insert_object(name, addr, fields, pool, synthetic);
    }
}

fn insert_object(
    name: String,
    addr: u64,
    mut fields: Vec<(String, String)>,
    pool: &mut BTreeMap<PoolIdx, PoolEntry>,
    synthetic: &mut u32,
) {
    fields.sort();
    let idx = PoolIdx::new(SYNTHETIC_POOL_BASE + 0x4000_0000 + (*synthetic % 0x3fff_ffff));
    *synthetic += 1;
    pool.insert(
        idx,
        PoolEntry::Object {
            class_name: name,
            addr,
            fields,
        },
    );
}

fn collect_dart_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), FrontendError> {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            collect_dart_files(&path, out)?;
        } else if path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("dart"))
        {
            out.push(path);
        }
    }
    Ok(())
}

fn parse_hex(s: &str) -> Option<u64> {
    let s = s.trim();
    let s = s.strip_prefix("0x").or_else(|| s.strip_prefix("#0x"))?;
    let end = s.find(|c: char| !c.is_ascii_hexdigit()).unwrap_or(s.len());
    u64::from_str_radix(&s[..end], 16).ok()
}

fn library_id(uri: &str) -> LibraryId {
    let mut hash = 2166136261u32;
    for b in uri.bytes() {
        hash ^= b as u32;
        hash = hash.wrapping_mul(16777619);
    }
    LibraryId::new(hash)
}

fn header_name(line: &str) -> Option<(String, bool)> {
    let t = line.trim();
    if t.is_empty()
        || t.starts_with("//")
        || t.starts_with("class ")
        || !t.ends_with('{')
        || t.starts_with('}')
    {
        return None;
    }
    let before = t.trim_end_matches('{').trim_end();
    let open = before.rfind('(')?;
    if before[open + 1..].contains('(') {
        // Not a function header (e.g. a generic initializer).
    }
    let name_part = before[..open].trim();
    if name_part.ends_with("<anonymous closure>") {
        return Some(("<anonymous closure>".to_owned(), true));
    }
    let name_part = strip_trailing_type_params(name_part);
    let name = name_part.split_whitespace().last()?;
    if name.is_empty() || name.contains(['{', '}', '"']) {
        return None;
    }
    Some((name.to_owned(), t.starts_with("[closure]")))
}

/// Strip a balanced trailing `<...>` generic type parameter list from a
/// method name (`_invokeMethod<T, Y1>` -> `_invokeMethod`).
fn strip_trailing_type_params(s: &str) -> &str {
    let t = s.trim_end();
    if !t.ends_with('>') {
        return t;
    }
    let mut depth = 0i32;
    for (idx, ch) in t.char_indices().rev() {
        match ch {
            '>' => depth += 1,
            '<' => {
                depth -= 1;
                if depth == 0 {
                    let prefix = t[..idx].trim_end();
                    return if prefix.is_empty() { t } else { prefix };
                }
            }
            _ => {}
        }
    }
    t
}

fn parse_asm_text(text: &str, model: &mut SnapshotModel) {
    // Windows PowerShell writes UTF-8 with a BOM; never let it break the
    // `// lib:` directive on the first line.
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let lines: Vec<&str> = text.lines().collect();
    let mut uri = String::new();
    let mut class_name = String::new();
    let mut class_id: Option<ClassId> = None;
    let mut i = 0;
    while i < lines.len() {
        let raw = lines[i];
        let t = raw.trim();

        if let Some(rest) = t.strip_prefix("// lib:") {
            if let Some(pos) = rest.find("url:") {
                uri = rest[pos + 4..].trim().to_owned();
                if !uri.is_empty() && !model.libraries.values().any(|l| l.uri == uri) {
                    let id = library_id(&uri);
                    model.libraries.insert(
                        id,
                        Library {
                            id,
                            uri: uri.clone(),
                            source_file: uri.rsplit('/').next().unwrap_or("").to_owned(),
                            is_app: uri.starts_with("package:")
                                && !uri.starts_with("package:flutter/")
                                && !uri.starts_with("package:dart"),
                        },
                    );
                }
            }
            i += 1;
            continue;
        }
        if let Some(rest) = t.strip_prefix("// class id:") {
            class_id = rest
                .split(',')
                .next()
                .and_then(parse_int)
                .map(|v| ClassId::new(v as u64));
            i += 1;
            continue;
        }
        if t.starts_with("class ") && t.ends_with('{') {
            let decl = t
                .trim_start_matches("class ")
                .trim_end_matches('{')
                .trim()
                .to_owned();
            let parse_names = |kw: &str, decl: &str| -> Vec<String> {
                decl.split(&format!(" {kw} "))
                    .nth(1)
                    .map(|rest| {
                        rest.split(['{', '\n'])
                            .next()
                            .unwrap_or(rest)
                            .split(',')
                            .map(|s| {
                                s.trim()
                                    .trim_end_matches(|c: char| c == '{' || c.is_whitespace())
                                    .split('<')
                                    .next()
                                    .unwrap_or("")
                                    .trim()
                                    .to_owned()
                            })
                            .filter(|s| !s.is_empty() && !s.contains(' '))
                            .collect()
                    })
                    .unwrap_or_default()
            };
            let super_name = parse_names("extends", &decl).into_iter().next();
            let interfaces = parse_names("implements", &decl);
            let mixins = parse_names("with", &decl);
            class_name = decl
                .split([' ', '<'])
                .next()
                .unwrap_or(&decl)
                .trim()
                .to_owned();
            if let Some(cid) = class_id {
                model.classes.entry(cid).or_insert_with(|| ClassInfo {
                    id: cid,
                    name: class_name.clone(),
                    library_uri: uri.clone(),
                    super_name,
                    interfaces,
                    mixins,
                    size: None,
                    source_file: uri.rsplit('/').next().unwrap_or("").to_owned(),
                    fields: BTreeSet::new(),
                    function_ids: BTreeSet::new(),
                });
            }
            i += 1;
            continue;
        }

        if let Some((name, is_closure)) = header_name(raw) {
            let mut addr = 0u64;
            let mut size = 0u64;
            // Buffer asm lines FIRST: classify() needs the asm (call targets,
            // notes, TLAB shapes) at construction time.
            let mut pending: Vec<(u64, String, Vec<String>)> = Vec::new();
            let mut depth = 1i32;
            let mut j = i + 1;
            while j < lines.len() {
                let body = lines[j];
                let trimmed = body.trim_start();
                if !trimmed.starts_with("//") {
                    for c in trimmed.chars() {
                        if c == '{' {
                            depth += 1;
                        } else if c == '}' {
                            depth -= 1;
                        }
                    }
                    if depth == 0 {
                        break;
                    }
                }
                if let Some(rest) = trimmed.strip_prefix("// ** addr:") {
                    let rest = rest.trim();
                    addr = rest.split(',').next().and_then(parse_hex).unwrap_or(addr);
                    size = rest
                        .split_once("size:")
                        .and_then(|(_, v)| parse_hex(v))
                        .unwrap_or(size);
                } else if let Some(rest) = trimmed.strip_prefix("// 0x") {
                    if let Some((hex, text)) = rest.split_once(':') {
                        let ins_addr = u64::from_str_radix(hex.trim(), 16).unwrap_or(0);
                        pending.push((ins_addr, text.trim().to_owned(), Vec::new()));
                    }
                } else if trimmed.starts_with("//") && !pending.is_empty() {
                    let asm = trimmed.trim_start_matches("//").trim();
                    if let Some(last) = pending.last_mut() {
                        last.2.push(asm.to_owned());
                    }
                }
                j += 1;
            }

            if addr != 0 {
                let mut f = FunctionInfo::new(addr);
                f.raw_name = name;
                f.class_name = class_name.clone();
                f.class_id = class_id;
                f.library_uri = uri.clone();
                f.source_file = uri.rsplit('/').next().unwrap_or("").to_owned();
                f.modifiers = String::new();
                f.params = String::new();
                f.size = size;
                f.is_closure = is_closure;
                f.is_stub = f.library_uri.is_empty()
                    || f.raw_name.ends_with("Stub")
                    || f.raw_name.starts_with("Allocate");
                f.instructions = fruitter_core::lir::split_pair_ops(
                    pending
                        .into_iter()
                        .map(|(a, t, asm)| fruitter_core::lir::LirInstruction::new(a, t, asm))
                        .collect(),
                );

                for ins in &f.instructions {
                    for s in ins.strings() {
                        f.constants.insert(s);
                    }
                    for p in ins.pool_refs() {
                        f.pool_refs.insert(p);
                    }
                    let mut callee_from_note = None;
                    for asm_line in ins.asm_lines() {
                        if let Some(pos) = asm_line.find('#')
                            && let Some(target) = parse_hex(&asm_line[pos..])
                        {
                            f.callees.insert(FuncId::new(target));
                        }
                        if let Some(pos) = asm_line.find("::") {
                            let tail = &asm_line[pos + 2..];
                            if let Some((_, hex)) = tail.rsplit_once("(0x")
                                && let Some(target) = parse_hex(hex)
                            {
                                callee_from_note = Some(FuncId::new(target));
                                f.callees.insert(FuncId::new(target));
                            }
                        }
                    }
                    if let Some(target) = callee_from_note {
                        let _ = target;
                    }
                    // `bl #addr ; [package:...] Class::method (0xaddr)` is a
                    // selector anchor even when Blutter did not print a
                    // separate high-level `rX = method()` annotation.
                    for asm_line in ins.asm_lines() {
                        if let Some(pos) = asm_line.find("::") {
                            let tail = asm_line[pos + 2..]
                                .split([' ', '(', ','].as_slice())
                                .next()
                                .unwrap_or("");
                            if !tail.is_empty() && !tail.contains("0x") {
                                f.selector_calls.insert(tail.to_owned());
                            }
                        }
                    }
                    match &ins.op {
                        LirOp::Call(c) => {
                            if !c.selector.is_empty() {
                                f.selector_calls.insert(c.selector.to_string());
                            }
                            if let Some((_, method)) = c.target_name.rsplit_once("::") {
                                let method = method.split(" (0x").next().unwrap_or(method);
                                if !method.is_empty() {
                                    f.selector_calls.insert(method.to_owned());
                                }
                            }
                        }
                        LirOp::AllocObject { class, .. } => {
                            f.constants.insert(format!("alloc:{class}"));
                        }
                        _ => {}
                    }
                }
                model.call_graph.insert(f.id, f.callees.clone());
                if let Some(cid) = class_id
                    && let Some(c) = model.classes.get_mut(&cid)
                {
                    c.function_ids.insert(f.id);
                }
                model.functions.entry(f.id).or_insert(f);
            }
            i = j + 1;
            continue;
        }
        i += 1;
    }
}

pub fn entry_strings(entry: &PoolEntry) -> Vec<String> {
    match entry {
        PoolEntry::String(s) => vec![s.clone()],
        PoolEntry::Object { fields, .. } => fields
            .iter()
            .flat_map(|(_, value)| quoted_strings(value))
            .collect(),
        PoolEntry::Unknown(raw) => quoted_strings(raw),
        PoolEntry::UnlinkedCall { selector, .. } => vec![selector.clone()],
        PoolEntry::Closure { owner, .. } | PoolEntry::FunctionRef { name: owner, .. } => {
            quoted_strings(owner)
        }
        _ => Vec::new(),
    }
}

fn resolve_pool_strings(model: &mut SnapshotModel) {
    let pool = &model.pool;
    for f in model.functions.values_mut() {
        for ins in &f.instructions {
            for idx in ins.pool_refs() {
                if let Some(entry) = pool.get(&idx) {
                    for s in entry_strings(entry) {
                        f.constants.insert(s);
                    }
                }
            }
        }
    }
}

fn detect_pointer_mode(model: &SnapshotModel) -> PointerMode {
    let mut compressed = false;
    let mut uncompressed = false;
    for f in model.functions.values() {
        for ins in &f.instructions {
            for s in std::iter::once(&*ins.text).chain(ins.asm_lines().iter().map(|s| s.as_str())) {
                let upper = s.to_ascii_uppercase();
                if upper.contains("HEAP_BASE") || upper.contains("X28") {
                    compressed = true;
                }
                if upper.contains("UNCOMPRESSED") || upper.contains("COMPRESSED_POINTERS: FALSE") {
                    uncompressed = true;
                }
            }
        }
    }
    if compressed && !uncompressed {
        PointerMode::Compressed32 {
            heap_base_reg: "X28".to_owned(),
        }
    } else if uncompressed && !compressed {
        PointerMode::Uncompressed64
    } else {
        PointerMode::Unknown
    }
}

fn deduplicate_libraries(model: &mut SnapshotModel) {
    // `library_id` is content-based; a collision would overwrite a library,
    // so keep both by re-hashing deterministically.
    let mut seen: BTreeMap<String, LibraryId> = BTreeMap::new();
    let mut duplicates = Vec::new();
    for lib in model.libraries.values() {
        if let Some(existing) = seen.get(&lib.uri) {
            if *existing != lib.id {
                duplicates.push(lib.id);
            }
        } else {
            seen.insert(lib.uri.clone(), lib.id);
        }
    }
    for d in duplicates {
        model.libraries.remove(&d);
    }
}

fn link_classes(model: &mut SnapshotModel) {
    for f in model.functions.values_mut() {
        if let Some(cid) = f.class_id
            && let Some(c) = model.classes.get(&cid)
        {
            f.class_name = c.name.clone();
            f.library_uri = if f.library_uri.is_empty() {
                c.library_uri.clone()
            } else {
                f.library_uri.clone()
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_pp_sample() {
        let text = r#"[pp+0x10] Stub: Subtype3TestCache (0x7ea294)
[pp+0x58] String: "file:///a/main.dart"
[pp+0x68] Obj!MethodChannel@119f901 : {
  off_8: "plugins.flutter.io/firebase_messaging_background",
  off_c_Obj!StandardMethodCodec@119fd81
}
[pp+0x80] List(5) [0x1, 0x2, 0x2, 0x2, Null]
[pp+0x90] TypeArguments: <void?>
"#;
        let mut pool = BTreeMap::new();
        let mut synthetic = 0;
        parse_pp_text(text, &mut pool, &mut synthetic);
        assert!(matches!(
            pool.get(&PoolIdx::new(0x10)),
            Some(PoolEntry::Unknown(_))
        ));
        assert!(
            matches!(pool.get(&PoolIdx::new(0x58)), Some(PoolEntry::String(s)) if s.contains("main.dart"))
        );
        assert!(matches!(
            pool.get(&PoolIdx::new(0x80)),
            Some(PoolEntry::ImmutableList(_))
        ));
        assert!(
            pool.values()
                .any(|e| matches!(e, PoolEntry::String(s) if s.contains("firebase_messaging")))
        );
    }

    #[test]
    fn parse_asm_sample() {
        let text = r#"// lib: , url: package:demo/main.dart

// class id: 100, size: 0x8
class Demo {

  static String fromJson(/* No info */) async {
    // ** addr: 0x1000, size: 0x10
    // 0x1000: EnterFrame
    //     0x1004: stp fp, lr, [SP, #-0x10]!
    // 0x1008: r0 = "name"
    //     0x100c: ldr x0, [PP, #0x8]  ; [pp+0x8] "name"
    // 0x1010: StoreField: r1->field_10 = r0
    //     0x1014: bl #0x2000  ; [package:flutter/src/services/platform_channel.dart] MethodChannel::invokeMethod
  }
}
"#;
        let mut model = SnapshotModel::default();
        parse_asm_text(text, &mut model);
        assert_eq!(model.functions.len(), 1);
        let f = &model.functions[&FuncId::new(0x1000)];
        assert_eq!(f.raw_name, "fromJson");
        assert_eq!(f.library_uri, "package:demo/main.dart");
        assert_eq!(f.class_name, "Demo");
        assert_eq!(f.instructions.len(), 3);
        assert!(f.selector_calls.contains("invokeMethod"));
        assert!(f.callees.contains(&FuncId::new(0x2000)));
    }

    #[test]
    fn header_name_handles_closures_and_generic_params() {
        assert_eq!(
            header_name("  [closure] dynamic <anonymous closure>(/* No info */) {"),
            Some(("<anonymous closure>".to_owned(), true))
        );
        assert_eq!(
            header_name("  Future<T> _invokeMethod<T, Y1>(/* No info */) {"),
            Some(("_invokeMethod".to_owned(), false))
        );
    }
}
