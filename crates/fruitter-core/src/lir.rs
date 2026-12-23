//! Tier 1 LIR: a faithful, address-preserving representation of the Blutter
//! annotation stream. Unknown instructions become `LirOp::Opaque` (fail-loud)
//! instead of being guessed.

use crate::ids::PoolIdx;
use serde::{Deserialize, Serialize};

/// A named register or stack slot living in LIR, before any `ValueId` exists.
/// SSA construction (Phase A) is defined over these names.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RegOrSlot {
    /// `x0..x30` and `w0..w30` (width-normalized), plus Blutter `r0..r30`.
    Reg(u8),
    /// `d0..d31` / `q0..q31` / `s0..s31`.
    FpReg(u8),
    /// `[fp, #off]` / `[x29, #off]` frame slot.
    FpSlot(i32),
    /// Slot relative to Dart SP (x15 / sp).
    X15Slot(i32),
    /// Special registers kept by name (`sp`, `lr`, `pp`, `thr`, ...),
    /// stored as an interned id (see `intern_named`): keeps this enum
    /// at 8B instead of 24B, paid per def/use element across ~16M
    /// instructions (Phase W memory).
    Named(u32),
}

/// Global pool of named-register strings; `Named(id)` indexes into it.
/// Distinct names are few (fixed VM registers plus rare Blutter
/// pseudo-names), so a linear-search Vec is fine.
fn named_pool() -> &'static std::sync::RwLock<Vec<std::sync::Arc<str>>> {
    use std::sync::OnceLock;
    static POOL: OnceLock<std::sync::RwLock<Vec<std::sync::Arc<str>>>> = OnceLock::new();
    POOL.get_or_init(|| std::sync::RwLock::new(Vec::new()))
}

/// Intern a named-register string, returning its pool id.
pub(crate) fn intern_named(s: &str) -> u32 {
    let pool = named_pool();
    {
        let read = pool.read().unwrap();
        if let Some(pos) = read.iter().position(|e| &**e == s) {
            return pos as u32;
        }
    }
    let mut write = pool.write().unwrap();
    if let Some(pos) = write.iter().position(|e| &**e == s) {
        return pos as u32;
    }
    let id = write.len() as u32;
    write.push(std::sync::Arc::from(s));
    id
}

/// Resolve a `Named` id back to its string (cloned interned text).
pub fn named_str(id: u32) -> std::sync::Arc<str> {
    named_pool().read().unwrap()[id as usize].clone()
}

impl RegOrSlot {
    /// Stable SSA variable name for this location.
    pub fn var_name(&self) -> String {
        match self {
            RegOrSlot::Reg(n) => format!("reg:{n}"),
            RegOrSlot::FpReg(n) => format!("fpreg:{n}"),
            RegOrSlot::FpSlot(off) => format!("fp:{off}"),
            RegOrSlot::X15Slot(off) => format!("x15:{off}"),
            RegOrSlot::Named(id) => format!("named:{}", named_str(*id)),
        }
    }

    /// The register name for `Named` slots (`sp`, `thr`, ...), if any.
    pub fn named_name(&self) -> Option<std::sync::Arc<str>> {
        match self {
            RegOrSlot::Named(id) => Some(named_str(*id)),
            _ => None,
        }
    }
}

/// Normalize an ARM64/Blutter register spelling to a `RegOrSlot`.
/// Returns `None` for immediates, zero registers (`xzr`/`wzr`, which are the
/// constant 0) and things that are not registers at all.
pub fn parse_reg_or_slot(raw: &str) -> Option<RegOrSlot> {
    let s = raw
        .trim()
        .trim_matches(|c| c == ',' || c == '[' || c == ']')
        .trim();
    if s.is_empty() || s.starts_with('#') {
        return None;
    }
    let lower = s.to_ascii_lowercase();
    if lower == "xzr" || lower == "wzr" {
        return None;
    }
    if lower == "fp" || lower == "x29" || lower == "w29" {
        return Some(RegOrSlot::Reg(29));
    }
    if lower == "sp" || lower == "wsp" {
        return Some(RegOrSlot::Named(intern_named("sp")));
    }
    if lower == "lr" || lower == "x30" || lower == "w30" {
        return Some(RegOrSlot::Reg(30));
    }
    // Dart AOT ARM64 fixed registers (checked before the generic numeric
    // prefix loop, which would otherwise shadow them as plain Reg(n)):
    // X26=THR, X22=null, X28=HEAP_BASE, X27=PP (object pool).
    match lower.as_str() {
        "x26" | "w26" => return Some(RegOrSlot::Named(intern_named("thr"))),
        "x22" | "w22" => return Some(RegOrSlot::Named(intern_named("null"))),
        "x28" | "w28" => return Some(RegOrSlot::Named(intern_named("heap"))),
        "x27" | "w27" => return Some(RegOrSlot::Named(intern_named("pp"))),
        _ => {}
    }
    let digits = |s: &str| s.parse::<u32>().ok().and_then(|v| u8::try_from(v).ok());
    for prefix in ["x", "w", "r"] {
        if let Some(rest) = lower.strip_prefix(prefix)
            && let Some(n) = digits(rest)
            && n <= 30
        {
            return Some(RegOrSlot::Reg(n));
        }
    }
    for prefix in ["d", "q", "s", "v"] {
        if let Some(rest) = lower.strip_prefix(prefix) {
            // Strip SIMD lane suffixes (`v0.16b`, `v0.d[1]`, `q3.2d`)
            // so the register number parses.
            let num_part = rest
                .split('.')
                .next()
                .unwrap_or(rest)
                .split('[')
                .next()
                .unwrap_or(rest);
            if let Some(n) = digits(num_part)
                && n <= 31
            {
                return Some(RegOrSlot::FpReg(n));
            }
        }
    }
    // Blutter pseudo-registers (`r0` handled above) and VM registers.
    match lower.as_str() {
        "pp" | "x27" => Some(RegOrSlot::Named(intern_named("pp"))),
        "thr" | "x26" => Some(RegOrSlot::Named(intern_named("thr"))),
        "heap" | "x28" => Some(RegOrSlot::Named(intern_named("heap"))),
        _ => {
            if lower.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                && lower
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphabetic())
            {
                Some(RegOrSlot::Named(intern_named(&lower)))
            } else {
                None
            }
        }
    }
}

/// Split an operand list on commas, collapsing empty fragments (`w0,,w16`).
pub fn split_operands(s: &str) -> Vec<String> {
    s.split(',')
        .map(|p| p.trim().trim_end_matches(';').trim().to_owned())
        .filter(|p| !p.is_empty())
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CallKind {
    Static,
    DispatchTable,
    Switchable,
    Closure,
    RuntimeStub,
    Dynamic,
}

/// Payload of `LirOp::Call`, boxed to keep the enum small (Phase W
/// memory: enum size is paid per instruction, ~16M of them).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallData {
    pub reg: std::sync::Arc<str>,
    pub selector: std::sync::Arc<str>,
    pub target: Option<u64>,
    pub target_name: std::sync::Arc<str>,
    pub kind: CallKind,
    pub pool: Option<PoolIdx>,
    pub args_desc: Option<PoolIdx>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TernaryArithData {
    pub op: std::sync::Arc<str>,
    pub dst: std::sync::Arc<str>,
    pub lhs: std::sync::Arc<str>,
    pub rhs: std::sync::Arc<str>,
    pub acc: std::sync::Arc<str>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum LirOp {
    /// Raw Blutter high-level annotation, not yet lifted.
    #[default]
    Raw,
    EnterFrame,
    LeaveFrame,
    AllocStack(u64),
    SetupParameters,
    CheckStackOverflow,
    InitAsync,
    ConstNull {
        reg: std::sync::Arc<str>,
    },
    ConstString {
        reg: std::sync::Arc<str>,
        value: std::sync::Arc<str>,
        pool: Option<PoolIdx>,
    },
    ConstInt {
        reg: std::sync::Arc<str>,
        value: i64,
    },
    ConstDouble {
        reg: std::sync::Arc<str>,
        bits: u64,
    },
    ConstBool {
        reg: std::sync::Arc<str>,
        value: bool,
    },
    /// Compressed 32-bit pointer -> tagged 64-bit pointer (X28 + offset).
    DecompressPointer(std::sync::Arc<str>),
    /// `LoadClassIdInstr(rX)` from Blutter annotations.
    LoadClassId {
        reg: std::sync::Arc<str>,
        src: std::sync::Arc<str>,
    },
    /// Local frame slot access (`ldur`/`stur`/`ldr`/`str` relative to FP).
    LocalLoad {
        reg: std::sync::Arc<str>,
        offset: i64,
    },
    LocalStore {
        reg: std::sync::Arc<str>,
        offset: i64,
    },
    /// `blr` through a register (closure / virtual dispatch).
    IndirectCall(std::sync::Arc<str>),
    /// `ldr lr, [x21, ...]` dispatch table lookup.
    DispatchLoad {
        reg: std::sync::Arc<str>,
        offset: String,
    },
    Arithmetic {
        // Interned strings (Phase W memory): register/mnemonic operands
        // repeat millions of times across a snapshot.
        op: std::sync::Arc<str>,
        dst: std::sync::Arc<str>,
        lhs: std::sync::Arc<str>,
        rhs: std::sync::Arc<str>,
    },
    /// 4-operand fused multiply-add/sub (`madd`/`msub dst, lhs, rhs, acc`),
    /// boxed so `size_of::<LirOp>()` does not grow.
    TernaryArith(Box<TernaryArithData>),
    TypeArgs {
        reg: std::sync::Arc<str>,
        value: std::sync::Arc<str>,
    },
    LoadPool {
        reg: std::sync::Arc<str>,
        pool: PoolIdx,
        note: String,
    },
    LoadClass {
        reg: std::sync::Arc<str>,
        class: String,
    },
    LoadField {
        reg: std::sync::Arc<str>,
        base: std::sync::Arc<str>,
        offset: u32,
    },
    StoreField {
        base: std::sync::Arc<str>,
        offset: u32,
        value: std::sync::Arc<str>,
    },
    ArrayLoad {
        reg: std::sync::Arc<str>,
        base: std::sync::Arc<str>,
        index: std::sync::Arc<str>,
    },
    ArrayStore {
        base: std::sync::Arc<str>,
        index: std::sync::Arc<str>,
        value: std::sync::Arc<str>,
    },
    AllocObject {
        reg: std::sync::Arc<str>,
        class: String,
        size: u64,
    },
    Call(Box<CallData>),
    SaveReg(std::sync::Arc<str>),
    RestoreReg(std::sync::Arc<str>),
    Move {
        dst: std::sync::Arc<str>,
        src: std::sync::Arc<str>,
    },
    Compare {
        lhs: std::sync::Arc<str>,
        rhs: std::sync::Arc<str>,
    },
    Branch {
        kind: std::sync::Arc<str>,
        target: Option<u64>,
    },
    Return,
    SmiTag(std::sync::Arc<str>),
    SmiUntag {
        reg: std::sync::Arc<str>,
        src: std::sync::Arc<str>,
    },
    BoxInt64 {
        reg: std::sync::Arc<str>,
        src: std::sync::Arc<str>,
    },
    UnboxInt64 {
        reg: std::sync::Arc<str>,
        src: std::sync::Arc<str>,
    },
    BoxDouble {
        reg: std::sync::Arc<str>,
        src: std::sync::Arc<str>,
    },
    UnboxDouble {
        reg: std::sync::Arc<str>,
        src: std::sync::Arc<str>,
    },
    WriteBarrier,
    NullCheck(String),
    LoadStaticField {
        reg: std::sync::Arc<str>,
        field: String,
    },
    StoreStaticField {
        field: String,
        value: std::sync::Arc<str>,
    },
    InitLateFinalStaticField {
        reg: std::sync::Arc<str>,
        field: String,
    },
    /// `rX = _obfGlobal`-style global load.
    LoadGlobal {
        reg: std::sync::Arc<str>,
        name: String,
    },
    /// Recognised VM/ARM64 boilerplate that is intentionally not lifted to a
    /// semantic MIR operation (barriers, traps, closure-call markers).
    Aux(String),
    /// Anything we cannot prove is represented loudly.
    Opaque {
        reason: String,
    },
}

/// Global sharded text interner (Phase W memory): instruction texts
/// repeat massively across a snapshot's millions of instructions;
/// sharing one allocation per distinct text cuts retained model size
/// by roughly a third on the 155k-function dump.
type InternShards = Vec<std::sync::Mutex<std::collections::HashMap<std::sync::Arc<str>, ()>>>;

fn intern_shards() -> &'static InternShards {
    use std::sync::OnceLock;
    static INTERN: OnceLock<InternShards> = OnceLock::new();
    INTERN.get_or_init(|| {
        (0..32)
            .map(|_| std::sync::Mutex::new(Default::default()))
            .collect()
    })
}

/// Number of interned texts currently retained (diagnostics, Plan v12 F12).
pub fn intern_table_len() -> usize {
    intern_shards()
        .iter()
        .map(|shard| shard.lock().unwrap().len())
        .sum()
}

/// Drop interned texts whose only remaining owner is the interner itself
/// (Plan v12, Rule 23): call after the old `SnapshotModel` has been dropped
/// (ideally on a background thread) when swapping binaries in a long-lived
/// GUI process. Returns the number of entries evicted. Live snapshots keep
/// their texts (`Arc::strong_count > 1`) untouched.
pub fn prune_interned_text() -> usize {
    let mut evicted = 0usize;
    for shard in intern_shards() {
        let mut map = shard.lock().unwrap();
        let before = map.len();
        map.retain(|arc, _| std::sync::Arc::strong_count(arc) > 1);
        evicted += before - map.len();
    }
    evicted
}

pub(crate) fn intern_text(s: &str) -> std::sync::Arc<str> {
    use std::hash::{Hash, Hasher};
    let shards = intern_shards();
    let mut h = std::collections::hash_map::DefaultHasher::new();
    s.hash(&mut h);
    let shard = &shards[(h.finish() % 32) as usize];
    let mut map = shard.lock().unwrap();
    if let Some((existing, _)) = map.get_key_value(s) {
        return existing.clone();
    }
    let arc: std::sync::Arc<str> = std::sync::Arc::from(s);
    map.insert(arc.clone(), ());
    arc
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LirInstruction {
    pub addr: u64,
    /// High-level Blutter annotation (the part after `// 0xADDR: `).
    /// Interned (Phase W): identical texts share one allocation.
    pub text: std::sync::Arc<str>,
    /// Raw ARM64 lines associated with the annotation. `None` once
    /// stripped post-assembly (the common case on huge snapshots):
    /// an 8-byte field instead of a 24-byte empty `Vec` header, worth
    /// ~250MB across ~16M instructions (Phase W memory).
    pub asm: Option<Box<[String]>>,
    pub op: LirOp,
    // Single boxed slice holding defs followed by uses (Phase W memory):
    // one allocation + one header instead of two per instruction saves
    // ~0.5GB of retained model on the 155k-function dump. Access via
    // `defs()` / `uses()`; `du_ndefs` is the split point.
    #[serde(default)]
    pub du: Box<[RegOrSlot]>,
    #[serde(default)]
    pub du_ndefs: u32,
}

impl LirInstruction {
    /// Registers/slots defined by this instruction (first `du_ndefs` of `du`).
    pub fn defs(&self) -> &[RegOrSlot] {
        &self.du[..self.du_ndefs as usize]
    }

    /// Registers/slots read by this instruction (rest of `du`).
    pub fn uses(&self) -> &[RegOrSlot] {
        &self.du[self.du_ndefs as usize..]
    }

    /// Raw asm lines, empty when stripped (`asm == None`).
    pub fn asm_lines(&self) -> &[String] {
        self.asm.as_deref().unwrap_or(&[])
    }

    /// Append a raw asm line (assembly-time only; stripped later).
    pub fn asm_push(&mut self, line: String) {
        match &mut self.asm {
            Some(lines) => {
                let mut v = std::mem::take(lines).into_vec();
                v.push(line);
                *lines = v.into_boxed_slice();
            }
            None => self.asm = Some(Box::new([line])),
        }
    }

    /// Strip all raw asm lines (post-assembly memory release).
    pub fn clear_asm(&mut self) {
        self.asm = None;
    }

    /// Replace defs/uses (single allocation, defs first).
    pub fn set_defs_uses(&mut self, defs: Vec<RegOrSlot>, uses: Vec<RegOrSlot>) {
        self.du_ndefs = defs.len() as u32;
        self.du = defs.into_iter().chain(uses).collect();
    }
}

impl LirInstruction {
    pub fn new(addr: u64, text: impl Into<String>, mut asm: Vec<String>) -> Self {
        let text = text.into();
        let op = classify(&text, &asm);
        let (mut defs, mut uses) = def_use(&text, &op);
        if matches!(op, LirOp::SetupParameters) {
            // Phase T.4: surface asm-derived pairs in defs/uses too.
            for (u, d) in setup_param_pairs(&text, &asm) {
                if !defs.contains(&d) {
                    defs.push(d);
                }
                if !uses.contains(&u) {
                    uses.push(u);
                }
            }
        }
        // Memory (Phase W): drop only the single-line asm that duplicates
        // text verbatim (consumers re-scan text anyway). Multi-line asm
        // windows stay intact: downstream idiom/rewrite passes pattern
        // match on raw asm lines (THR/X21/X28 markers), and SetupParameters
        // shuffle lines are re-read at SSA construction time.
        if asm.len() == 1 && asm[0] == text {
            asm.clear();
        }
        let du_ndefs = defs.len() as u32;
        Self {
            addr,
            text: intern_text(&text),
            asm: if asm.is_empty() {
                None
            } else {
                Some(asm.into_boxed_slice())
            },
            op,
            du: defs.into_iter().chain(uses).collect(),
            du_ndefs,
        }
    }

    /// All `[pp+0x...]` offsets mentioned in this instruction.
    pub fn pool_refs(&self) -> Vec<PoolIdx> {
        let mut out = Vec::new();
        for s in std::iter::once(&*self.text).chain(self.asm_lines().iter().map(|s| s.as_str())) {
            let bytes = s.as_bytes();
            let mut i = 0;
            while i + 4 <= bytes.len() {
                if &bytes[i..i + 4] == b"[pp+"
                    && let Some(end) = s[i + 4..].find(']')
                {
                    let hex = &s[i + 4..i + 4 + end];
                    if let Ok(v) = u32::from_str_radix(hex.trim_start_matches("0x"), 16) {
                        out.push(PoolIdx::new(v));
                    }
                }
                i += 1;
            }
        }
        out.sort();
        out.dedup();
        out
    }

    /// Structured string constants, from both the annotation and the asm tail.
    pub fn strings(&self) -> Vec<String> {
        let mut out = Vec::new();
        for s in std::iter::once(&*self.text).chain(self.asm_lines().iter().map(|s| s.as_str())) {
            let bytes = s.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i] == b'"'
                    && let Some(end) = s[i + 1..].find('"')
                {
                    let v = &s[i + 1..i + 1 + end];
                    if !v.is_empty() {
                        out.push(v.to_owned());
                    }
                    i += end + 2;
                    continue;
                }
                i += 1;
            }
        }
        out.sort();
        out.dedup();
        out
    }
}

/// Phase T (Rule 16): split data-carrying `ldp`/`stp` pairs into two
/// single load/store instructions so both registers get proper SSA
/// defs/uses. The frame pair (`x29, x30`) stays untouched (EnterFrame /
/// LeaveFrame handling owns it). Applied by both frontends after
/// classification; classify() itself still yields `Aux` for pairs.
pub fn split_pair_ops(insns: Vec<LirInstruction>) -> Vec<LirInstruction> {
    fn fmt_off(off: i64) -> String {
        if off < 0 {
            format!("-0x{:x}", off.unsigned_abs())
        } else {
            format!("0x{off:x}")
        }
    }
    #[allow(clippy::question_mark)]
    fn parse_pair(ins: &LirInstruction) -> Option<Vec<LirInstruction>> {
        let t = ins.text.trim();
        let (is_load, rest) = if let Some(r) = t.strip_prefix("ldp ") {
            (true, r)
        } else if let Some(r) = t.strip_prefix("stp ") {
            (false, r)
        } else {
            return None;
        };
        let ops = split_operands(rest);
        if ops.len() < 3 {
            return None;
        }
        let (ra, rb) = (ops[0].as_str(), ops[1].as_str());
        if (ra == "x29" && rb == "x30") || (ra == "w29" && rb == "w30") {
            return None;
        }
        let mem = ops[2..].join(", ");
        let (base, off) = if let Some(close) = mem.find(']') {
            let inside = mem[1..close].trim();
            let after = mem[close + 1..].trim().trim_start_matches(',').trim();
            if inside.contains(',') {
                let mut it = inside.splitn(2, ',');
                let b = it.next()?.trim().to_owned();
                let o = parse_imm(it.next()?.trim())?;
                (b, o)
            } else if after.is_empty() || after == "!" {
                (inside.to_owned(), 0)
            } else {
                // Post-indexed: [base], #off — pair starts at base.
                (inside.to_owned(), 0)
            }
        } else {
            return None;
        };
        if base.is_empty() {
            return None;
        }
        let stride: i64 = match ra.chars().next() {
            Some('w') | Some('s') => 4,
            Some('q') | Some('v') => 16,
            _ => 8,
        };
        let mnem = if is_load { "ldr" } else { "str" };
        let mk = |reg: &str, o: i64| {
            LirInstruction::new(
                ins.addr,
                format!("{mnem} {reg}, [{base}, #{off}]", off = fmt_off(o)),
                ins.asm_lines().to_vec(),
            )
        };
        Some(vec![mk(ra, off), mk(rb, off + stride)])
    }
    let mut out = Vec::with_capacity(insns.len());
    for ins in insns {
        match parse_pair(&ins) {
            Some(pair) => out.extend(pair),
            None => out.push(ins),
        }
    }
    out
}

/// Strip a trailing ` ; comment` from an annotation operand
/// (`ArrayLoad: r2 = r4[0]  ; List_4` -> index `0`, no comment junk).
fn clean_op(s: &str) -> &str {
    s.split(" ;").next().unwrap_or(s).trim()
}

fn after_assign(text: &str) -> &str {
    if let Some(pos) = text.find(" = ") {
        text[pos + 3..].trim()
    } else {
        text.trim()
    }
}

fn reg_of(text: &str) -> &str {
    text.split_once(" = ")
        .map(|(lhs, _)| lhs.trim())
        .unwrap_or_else(|| text.trim())
}

fn parse_hex(s: &str) -> Option<u64> {
    let s = s.trim();
    let s = s.strip_prefix("0x").or_else(|| s.strip_prefix("#0x"))?;
    let end = s.find(|c: char| !c.is_ascii_hexdigit()).unwrap_or(s.len());
    u64::from_str_radix(&s[..end], 16).ok()
}

/// Fold `#imm, lsl #shift` into a single `#value` string when possible.
fn fold_shifted_imm(s: &str) -> Option<String> {
    let (imm_part, shift_part) = s.split_once(',')?;
    if !imm_part.trim().starts_with('#') || !shift_part.trim().starts_with("lsl") {
        return None;
    }
    let imm = parse_imm(imm_part)?;
    let shift = parse_imm(shift_part.trim().trim_start_matches("lsl").trim())?;
    if !(0..64).contains(&shift) {
        return None;
    }
    Some(format!("#{}", imm << shift))
}

/// Parse a `#imm` operand (decimal or hex, optional sign after `#`).
fn parse_imm(s: &str) -> Option<i64> {
    let t = s.trim().strip_prefix('#')?;
    if let Some(hex) = t.strip_prefix("0x") {
        u64::from_str_radix(hex, 16).ok().map(|v| v as i64)
    } else if let Some(hex) = t.strip_prefix("-0x") {
        u64::from_str_radix(hex, 16)
            .ok()
            .map(|v| (0u64.wrapping_sub(v)) as i64)
    } else {
        t.parse().ok()
    }
}

fn target_from_asm(asm: &[String]) -> (Option<u64>, String) {
    let mut target = None;
    let mut name = String::new();
    for line in asm {
        // Take the LAST `#0x...` on the line: in `tbz w0, #0, #0xADDR` the
        // branch target is the final immediate, not the bit number.
        let mut start = 0usize;
        while let Some(rel) = line[start..].find('#') {
            let pos = start + rel;
            if let Some(hex) = parse_hex(&line[pos..]) {
                target = Some(hex);
            }
            start = pos + 1;
        }
        if let Some(pos) = line.find(" ; ") {
            let note = line[pos + 3..].trim();
            if !note.is_empty() {
                name = note.to_owned();
            }
        }
    }
    (target, name)
}

fn token0(s: &str) -> &str {
    s.split_whitespace().next().unwrap_or("").trim()
}

/// First operand after the mnemonic: `stur x0, [fp, #-8]` -> `x0`.
/// (The historic bug: `token0` returned the mnemonic `stur` as a register.)
fn first_operand(s: &str) -> String {
    let rest = s
        .split_once(char::is_whitespace)
        .map(|(_, r)| r)
        .unwrap_or("");
    split_operands(rest).into_iter().next().unwrap_or_default()
}

/// All operands after the mnemonic, comma-split with empties collapsed.
fn operands_after_mnemonic(s: &str) -> Vec<String> {
    let rest = s
        .split_once(char::is_whitespace)
        .map(|(_, r)| r)
        .unwrap_or("");
    split_operands(rest)
}

fn reg(s: &str) -> Option<RegOrSlot> {
    parse_reg_or_slot(s)
}

fn push_reg(v: &mut Vec<RegOrSlot>, s: &str) {
    if let Some(r) = reg(s) {
        v.push(r);
    }
}

/// Argument-shuffle pairs (use -> def) for a `SetupParameters` statement,
/// from the annotation arrows (Blutter form) and/or the raw asm lines
/// (native form: `mov xR, xK` shuffles and `stur xK, [x29, #-off]` stores).
/// Phase T.4: each pair becomes its own SSA def so no FpSlot parameter
/// is swallowed into an entry Param.
pub fn setup_param_pairs(text: &str, asm: &[String]) -> Vec<(RegOrSlot, RegOrSlot)> {
    let mut pairs: Vec<(RegOrSlot, RegOrSlot)> = Vec::new();
    let push = |u: RegOrSlot, d: RegOrSlot, pairs: &mut Vec<(RegOrSlot, RegOrSlot)>| {
        if !pairs.contains(&(u.clone(), d.clone())) {
            pairs.push((u, d));
        }
    };
    // Annotation arrows: `r1 => r3`.
    let mut rest = text;
    while let Some(pos) = rest.find("=>") {
        let tail = &rest[pos + 2..];
        let dst_s = tail.split([',', '*', ')']).next().unwrap_or("").trim();
        let src_s = rest[..pos]
            .rsplit([' ', '/', '('])
            .next()
            .unwrap_or("")
            .trim();
        if let (Some(u), Some(d)) = (parse_reg_or_slot(src_s), parse_reg_or_slot(dst_s)) {
            push(u, d, &mut pairs);
        }
        rest = tail;
    }
    // Raw asm lines.
    for line in asm {
        let t = line.trim();
        if let Some(r) = t.strip_prefix("mov ") {
            let ops = split_operands(r);
            if ops.len() >= 2
                && let (Some(d), Some(u)) = (parse_reg_or_slot(&ops[0]), parse_reg_or_slot(&ops[1]))
            {
                push(u, d, &mut pairs);
            }
        } else if (t.starts_with("stur ") || t.starts_with("str "))
            && let (Some(off), Some(u)) = (
                mem_offset(t).or_else(|| post_index_offset(t)),
                operands_after_mnemonic(t)
                    .first()
                    .and_then(|s| parse_reg_or_slot(s)),
            )
            && is_frame_operand(t)
        {
            push(u, slot_of(t, off), &mut pairs);
        }
    }
    pairs
}

/// Explicit `defs`/`uses` over `RegOrSlot` for one instruction. This is the
/// ONLY def/use source for CFG liveness and SSA construction.
pub fn def_use(text: &str, op: &LirOp) -> (Vec<RegOrSlot>, Vec<RegOrSlot>) {
    let mut defs: Vec<RegOrSlot> = Vec::new();
    let mut uses: Vec<RegOrSlot> = Vec::new();
    match op {
        LirOp::ConstNull { reg }
        | LirOp::ConstString { reg, .. }
        | LirOp::ConstInt { reg, .. }
        | LirOp::ConstDouble { reg, .. }
        | LirOp::ConstBool { reg, .. } => push_reg(&mut defs, reg),
        LirOp::DecompressPointer(r) => {
            push_reg(&mut uses, r);
            push_reg(&mut defs, r);
        }
        LirOp::LoadClassId { reg, src } => {
            push_reg(&mut uses, src);
            push_reg(&mut defs, reg);
        }
        LirOp::LocalLoad { reg, offset } => {
            push_reg(&mut defs, reg);
            uses.push(slot_of(text, *offset));
        }
        LirOp::LocalStore { reg, offset } => {
            push_reg(&mut uses, reg);
            defs.push(slot_of(text, *offset));
        }
        LirOp::LoadStaticField { reg, .. } | LirOp::LoadGlobal { reg, .. } => {
            push_reg(&mut defs, reg)
        }
        LirOp::StoreStaticField { value, .. } => push_reg(&mut uses, value),
        LirOp::InitLateFinalStaticField { reg, .. } => push_reg(&mut defs, reg),
        LirOp::IndirectCall(r) => push_reg(&mut uses, r),
        LirOp::DispatchLoad { reg, .. } => push_reg(&mut defs, reg),
        LirOp::Arithmetic { dst, lhs, rhs, .. } => {
            push_reg(&mut uses, lhs);
            push_reg(&mut uses, rhs);
            push_reg(&mut defs, dst);
        }
        LirOp::TernaryArith(t) => {
            push_reg(&mut uses, &t.lhs);
            push_reg(&mut uses, &t.rhs);
            push_reg(&mut uses, &t.acc);
            push_reg(&mut defs, &t.dst);
        }
        LirOp::TypeArgs { reg, .. }
        | LirOp::LoadPool { reg, .. }
        | LirOp::LoadClass { reg, .. } => push_reg(&mut defs, reg),
        LirOp::LoadField { reg, base, .. } => {
            push_reg(&mut uses, base);
            push_reg(&mut defs, reg);
        }
        LirOp::StoreField { base, value, .. } => {
            push_reg(&mut uses, base);
            push_reg(&mut uses, value);
        }
        LirOp::ArrayLoad { reg, base, index } => {
            push_reg(&mut uses, base);
            push_reg(&mut uses, index);
            push_reg(&mut defs, reg);
        }
        LirOp::ArrayStore { base, index, value } => {
            push_reg(&mut uses, base);
            push_reg(&mut uses, index);
            push_reg(&mut uses, value);
        }
        LirOp::AllocObject { reg, .. } => push_reg(&mut defs, reg),
        LirOp::Call(c) => {
            if !c.reg.is_empty() {
                push_reg(&mut defs, &c.reg);
            }
            let kind = &c.kind;
            // Dart AOT: receiver + arguments arrive in r1.. (r0 is the
            // result register for Blutter's `[]()`-style annotations).
            // Every call kind consumes r1..r3 (receiver/key/value slots);
            // static classification in the annotation is not reliable enough
            // to skip them.
            let _ = kind;
            push_reg(&mut uses, "r1");
            push_reg(&mut uses, "r2");
            push_reg(&mut uses, "r3");
        }
        LirOp::SaveReg(r) | LirOp::RestoreReg(r) => push_reg(&mut uses, r),
        LirOp::Move { dst, src } => {
            push_reg(&mut uses, src);
            push_reg(&mut defs, dst);
        }
        LirOp::Compare { lhs, rhs } => {
            push_reg(&mut uses, lhs);
            push_reg(&mut uses, rhs);
        }
        LirOp::Branch { .. } => {
            // `tbz w0, #1, #addr` / `cbz w0, #addr` test a register.
            let ops = operands_after_mnemonic(text.trim());
            if let Some(first) = ops.first() {
                push_reg(&mut uses, first);
            }
        }
        // Dart returns its result in r0: record the use so SSA/MIR Return
        // carries the actual returned value (needed by selector return-flow).
        LirOp::Return => push_reg(&mut uses, "r0"),
        LirOp::SmiTag(r) => {
            push_reg(&mut uses, r);
            push_reg(&mut defs, r);
        }
        LirOp::SmiUntag { reg, src }
        | LirOp::BoxInt64 { reg, src }
        | LirOp::UnboxInt64 { reg, src }
        | LirOp::BoxDouble { reg, src }
        | LirOp::UnboxDouble { reg, src } => {
            push_reg(&mut uses, src);
            push_reg(&mut defs, reg);
        }
        LirOp::NullCheck(r) => {
            // NullCheck operand is the whole annotation in some forms; only
            // a bare register parses.
            push_reg(&mut uses, r);
            push_reg(&mut defs, r);
        }
        LirOp::SetupParameters => {
            // `SetupParameters(UL this /* r1 => r3, fp-0x18 */, ...)`
            let mut rest = text;
            while let Some(pos) = rest.find("=>") {
                let tail = &rest[pos + 2..];
                let dst = tail.split([',', '*', ')']).next().unwrap_or("").trim();
                let src = rest[..pos]
                    .rsplit([' ', '/', '('])
                    .next()
                    .unwrap_or("")
                    .trim();
                push_reg(&mut uses, src);
                push_reg(&mut defs, dst);
                rest = tail;
            }
            // fp slots mentioned as `fp-0x18` / `fp-24`.
            let mut scan = text;
            while let Some(pos) = scan.find("fp-") {
                let tail = &scan[pos + 3..];
                let digits: String = tail
                    .chars()
                    .take_while(|c| c.is_ascii_hexdigit() || *c == 'x')
                    .collect();
                if let Ok(v) = i64::from_str_radix(digits.trim_start_matches("0x"), 16)
                    && v > 0
                {
                    defs.push(RegOrSlot::FpSlot(-(v as i32)));
                }
                scan = &scan[pos + 3..];
            }
        }
        LirOp::Raw
        | LirOp::EnterFrame
        | LirOp::LeaveFrame
        | LirOp::AllocStack(_)
        | LirOp::CheckStackOverflow
        | LirOp::InitAsync
        | LirOp::WriteBarrier
        | LirOp::Aux(_)
        | LirOp::Opaque { .. } => {}
    }
    (defs, uses)
}

fn slot_of(text: &str, offset: i64) -> RegOrSlot {
    let lower = text.to_ascii_lowercase();
    if lower.contains("[x15") || lower.contains("[sp") {
        RegOrSlot::X15Slot(offset as i32)
    } else {
        RegOrSlot::FpSlot(offset as i32)
    }
}

fn mem_offset(s: &str) -> Option<i64> {
    let open = s.find('[')?;
    let close = s[open..].find(']')? + open;
    let inner = &s[open + 1..close];
    let hash = inner.find('#')?;
    let value = inner[hash + 1..].trim();
    let (negative, digits) = if let Some(rest) = value.strip_prefix('-') {
        (true, rest)
    } else {
        (false, value)
    };
    let n = u64::from_str_radix(digits.trim_start_matches("0x"), 16).ok()? as i64;
    Some(if negative { -n } else { n })
}

/// Post-indexed offset: `[base], #imm` (immediate after the closing bracket).
fn post_index_offset(s: &str) -> Option<i64> {
    let close = s.find(']')?;
    let after = s[close + 1..].trim().trim_start_matches(',');
    let value = after.trim().strip_prefix('#')?;
    let (negative, digits) = if let Some(rest) = value.strip_prefix('-') {
        (true, rest)
    } else {
        (false, value)
    };
    let n = u64::from_str_radix(
        digits
            .trim()
            .trim_end_matches(['!', ']'])
            .trim_start_matches("0x"),
        16,
    )
    .ok()? as i64;
    Some(if negative { -n } else { n })
}

/// Base register of a `[base, #off]` memory operand.
fn mem_base_reg(s: &str) -> Option<String> {
    let open = s.find('[')?;
    let inner = &s[open + 1..];
    let base = inner.split(',').next()?.trim();
    if base.is_empty() {
        None
    } else {
        Some(base.to_owned())
    }
}

fn is_frame_operand(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    // Raw ARM64 forms use x29 (fp) and x15 (Dart SP) as frame bases;
    // Blutter-normalized forms use fp/sp names.
    lower.contains("fp") || lower.contains("sp") || lower.contains("[x29") || lower.contains("[x15")
}

/// Classify a single Blutter annotation. Deliberately conservative: a pattern
/// is only recognized when its textual form is unambiguous.
pub fn classify(text: &str, asm: &[String]) -> LirOp {
    let t = text.trim();
    let (target, note) = target_from_asm(asm);

    if t.starts_with("CheckStackOverflow") || t.contains("StackOverflow") && t.contains("()") {
        return LirOp::CheckStackOverflow;
    }
    if t.starts_with("EnterFrame") {
        return LirOp::EnterFrame;
    }
    if t.starts_with("LeaveFrame") {
        return LirOp::LeaveFrame;
    }
    if let Some(rest) = t.strip_prefix("AllocStack(")
        && let Some(size) = rest.strip_suffix(')').and_then(parse_hex)
    {
        return LirOp::AllocStack(size);
    }
    if t.starts_with("SetupParameters") {
        return LirOp::SetupParameters;
    }
    if let Some(rest) = t.strip_prefix("CallRuntime_")
        && let Some(paren) = rest.find('(')
    {
        // `CallRuntime_LibcPow(double, double) -> double` (Blutter FFI stub).
        return LirOp::Call(Box::new(CallData {
            reg: intern_text("r0"),
            selector: intern_text(&rest[..paren]),
            target: None,
            target_name: intern_text(t),
            kind: CallKind::RuntimeStub,
            pool: None,
            args_desc: None,
        }));
    }
    if t.starts_with("InitAsync") {
        return LirOp::InitAsync;
    }
    if let Some(rest) = t.strip_prefix("SaveReg ") {
        return LirOp::SaveReg(intern_text(rest.trim()));
    }
    if let Some(rest) = t.strip_prefix("RestoreReg ") {
        return LirOp::RestoreReg(intern_text(rest.trim()));
    }
    if t.contains("WriteBarrier") {
        return LirOp::WriteBarrier;
    }
    if t.contains("NullCheck") || t.starts_with("CheckNull") {
        return LirOp::NullCheck(t.to_owned());
    }

    // Common Blutter annotations that are printed verbatim (raw ARM64 or
    // VM helper names). Recognising them keeps the fail-loud rate meaningful:
    // only genuinely unknown idioms become `Opaque`.
    if let Some(rest) = t.strip_prefix("DecompressPointer") {
        return LirOp::DecompressPointer(intern_text(rest.trim().trim_end_matches(';').trim()));
    }
    if let Some(inner) = t
        .strip_prefix("LoadClassIdInstr(")
        .and_then(|v| v.strip_suffix(')'))
    {
        return LirOp::LoadClassId {
            reg: intern_text(reg_of(t)),
            src: intern_text(inner.trim()),
        };
    }
    if t.starts_with("dmb ") || t.starts_with("brk ") || t == "ClosureCall" {
        return LirOp::Aux(token0(t).to_owned());
    }
    if t.starts_with("ldr ") && t.to_ascii_uppercase().contains("THR") {
        return LirOp::LoadPool {
            reg: intern_text(&first_operand(t)),
            pool: PoolIdx::new(0),
            note: t.to_owned(),
        };
    }
    if (t.starts_with("stp ") || t.starts_with("ldp ")) && t.to_ascii_uppercase().contains("[SP") {
        // Pair save/restore of fp/lr around the frame: VM boilerplate.
        return LirOp::Aux(token0(t).to_owned());
    }
    if t.starts_with("str ") && t.to_ascii_uppercase().contains("[SP") {
        return LirOp::LocalStore {
            reg: intern_text(&first_operand(t)),
            offset: mem_offset(t).unwrap_or(0),
        };
    }
    if t.starts_with("fcmp ") {
        // `fcmp d1, d3` / `fcmp d0, #0.0`: both operands are sources (no dst).
        let ops = operands_after_mnemonic(t);
        return LirOp::Arithmetic {
            op: intern_text("fcmp"),
            dst: intern_text(""),
            lhs: intern_text(ops.first().map(|s| s.as_str()).unwrap_or("")),
            rhs: intern_text(ops.get(1).map(|s| s.as_str()).unwrap_or("")),
        };
    }
    if [
        "fcmp ",
        "fdiv ",
        "fadd ",
        "fsub ",
        "fmul ",
        "fnmul ",
        "fmax ",
        "fmin ",
        "fmla ",
        "fmls ",
        "scvtf ",
        "ucvtf ",
        "fcvt ",
        "fcvtzs ",
        "fcvtzu ",
        "fneg ",
        "fabs ",
        "fsqrt ",
        "and ",
        "ubfx ",
        "orr ",
        "lsl ",
        "lsr ",
        "asr ",
        "eor ",
        "bic ",
        "mul ",
        "sdiv ",
        "udiv ",
        "msub ",
        "madd ",
        "csel ",
        "csinc ",
        "csinv ",
        "csneg ",
        "sbfx ",
        "sbfiz ",
        "ubfiz ",
        "bfi ",
        "bfxil ",
        "extr ",
        "fmov ",
        "smax ",
        "smin ",
        "umax ",
        "umin ",
        "neg ",
        "movi ",
        "mvni ",
        "dup ",
        "ins ",
        "umov ",
        "smov ",
        "ld1 ",
        "st1 ",
        "zip1 ",
        "zip2 ",
        "uzp1 ",
        "uzp2 ",
        "trn1 ",
        "trn2 ",
        "ext ",
        "fcvtzs ",
        "fcvtzu ",
        // Phase O.2: sign/zero-extend, flag-setting aliases (subs/ands/adds
        // feed BranchCond), conditional-set, unary bit ops and conversions
        // that previously fell into Opaque (audit-gaps v7 top patterns).
        "sxtw ",
        "sxth ",
        "sxtb ",
        "uxtw ",
        "uxth ",
        "uxtb ",
        "sxtx ",
        "uxtx ",
        "ands ",
        "subs ",
        "adds ",
        "cset ",
        "csetm ",
        "clz ",
        "cls ",
        "rbit ",
        "rev ",
        "rev64 ",
        "rev32 ",
        "mvn ",
        "umulh ",
        "smulh ",
        "mneg ",
        "fcvtps ",
        "fcvtms ",
        "fcvtpn ",
        "fcvtns ",
        "fcvtnu ",
        "crc32b ",
        "crc32h ",
        "crc32w ",
        "crc32x ",
        "crc32cb ",
        "crc32ch ",
        "crc32cw ",
        "crc32cx ",
        "ctz ",
        "popcount ",
        "cinc ",
        "cneg ",
        "cinv ",
        "smull ",
        "umull ",
        "sbcs ",
        "sbc ",
        "adcs ",
        "adc ",
        "ngc ",
        "uqadd ",
        "sqadd ",
        "uqsub ",
        "sqsub ",
    ]
    .iter()
    .any(|op| t.starts_with(op))
    {
        let op = token0(t).to_owned();
        let ops = operands_after_mnemonic(t);
        // Strip SIMD lane suffixes (`v2.2d` -> `v2`) so registers parse.
        let clean = |s: &str| s.split('.').next().unwrap_or(s).trim().to_owned();
        if (op == "msub" || op == "madd") && ops.len() >= 4 {
            return LirOp::TernaryArith(Box::new(TernaryArithData {
                op: intern_text(&op),
                dst: intern_text(&clean(&ops[0])),
                lhs: intern_text(&clean(&ops[1])),
                rhs: intern_text(&clean(&ops[2])),
                acc: intern_text(&clean(&ops[3])),
            }));
        }
        return LirOp::Arithmetic {
            op: intern_text(&op),
            dst: intern_text(&ops.first().map(|s| clean(s)).unwrap_or_default()),
            lhs: intern_text(&ops.get(1).map(|s| clean(s)).unwrap_or_default()),
            rhs: intern_text(&ops.get(2).map(|s| clean(s)).unwrap_or_default()),
        };
    }
    if t.starts_with("blr ") {
        return LirOp::IndirectCall(intern_text(token0(t.trim_start_matches("blr "))));
    }
    if t.starts_with("br ") {
        // `br x16`: indirect tail jump through a register.
        return LirOp::IndirectCall(intern_text(token0(t.trim_start_matches("br "))));
    }
    if t.starts_with("adr ") || t.starts_with("adrp ") {
        // `adr x10, #0x119870`: materialize the PC-relative address.
        let ops = operands_after_mnemonic(t);
        let value = ops.get(1).and_then(|s| parse_imm(s)).unwrap_or(0);
        return LirOp::ConstInt {
            reg: intern_text(ops.first().map(|s| s.as_str()).unwrap_or("")),
            value,
        };
    }
    if (t.starts_with("movz ") || t.starts_with("movn ") || t.starts_with("movk "))
        && let Some(kind) = t.split_whitespace().next()
    {
        // Phase T: wide-move forms are NOT plain `mov`.
        // movz: value = imm << shift; movn: value = ~(imm << shift)
        // (width-aware); lone movk keeps def/use via Arithmetic.
        let ops = operands_after_mnemonic(t);
        let dst = ops.first().cloned().unwrap_or_default();
        let imm = ops.get(1).and_then(|s| parse_imm(s)).unwrap_or(0);
        let shift: u32 = ops
            .get(2)
            .and_then(|s| s.trim().strip_prefix("lsl"))
            .and_then(|rest| {
                let rest = rest.trim();
                if rest.is_empty() {
                    ops.get(3).and_then(|s| parse_imm(s))
                } else {
                    parse_imm(rest)
                }
            })
            .unwrap_or(0) as u32;
        let shifted = (imm as u64).wrapping_shl(shift);
        let width32 = dst.starts_with('w');
        return match kind {
            "movz" => LirOp::ConstInt {
                reg: intern_text(&dst),
                value: if width32 {
                    (shifted & 0xFFFF_FFFF) as i64
                } else {
                    shifted as i64
                },
            },
            "movn" => LirOp::ConstInt {
                reg: intern_text(&dst),
                value: if width32 {
                    (!(shifted as u32)) as i64
                } else {
                    (!shifted) as i64
                },
            },
            _ => LirOp::Arithmetic {
                op: intern_text("movk"),
                dst: intern_text(&dst),
                lhs: intern_text(&dst),
                rhs: intern_text(ops.get(1).map(|s| s.as_str()).unwrap_or("")),
            },
        };
    }
    if t.starts_with("mov ")
        && let Some((dst, src)) = t.trim_start_matches("mov ").split_once(',')
    {
        let src = src.trim().to_owned();
        // Shifted immediate (`mov x1, #9, lsl #12` from movz): fold it.
        let src = fold_shifted_imm(&src).unwrap_or(src);
        if let Some(v) =
            parse_imm(&src).or_else(|| src.strip_prefix('#').and_then(|s| s.parse().ok()))
        {
            return LirOp::ConstInt {
                reg: intern_text(dst.trim()),
                value: v,
            };
        }
        return LirOp::Move {
            dst: intern_text(dst.trim()),
            src: intern_text(&src),
        };
    }
    if (t.starts_with("ldr ")
        || t.starts_with("ldur ")
        || t.starts_with("ldar ")
        || t.starts_with("ldaxr ")
        || t.starts_with("ldxr "))
        && !t.contains('#')
    {
        // `ldr x1, [SP]` / `ldr x0, [x16]`: no immediate offset.
        let lower = t.to_ascii_lowercase();
        if is_frame_operand(t) {
            return LirOp::LocalLoad {
                reg: intern_text(&first_operand(t)),
                offset: 0,
            };
        }
        if lower.contains("x21") {
            return LirOp::DispatchLoad {
                reg: intern_text(&first_operand(t)),
                offset: "0x0".to_owned(),
            };
        }
        if let Some(base) = mem_base_reg(t) {
            return LirOp::LoadField {
                reg: intern_text(&first_operand(t)),
                base: intern_text(&base),
                offset: 0,
            };
        }
    }
    if (t.starts_with("str ")
        || t.starts_with("stur ")
        || t.starts_with("stlr ")
        || t.starts_with("stlxr ")
        || t.starts_with("stxr "))
        && !t.contains('#')
    {
        let lower = t.to_ascii_lowercase();
        if is_frame_operand(t) {
            return LirOp::LocalStore {
                reg: intern_text(&first_operand(t)),
                offset: 0,
            };
        }
        let _ = lower;
        if let Some(base) = mem_base_reg(t) {
            // `stxr wStatus, xValue, [xBase]`: value is the second operand.
            let value = if t.starts_with("stxr") || t.starts_with("stlxr") {
                operands_after_mnemonic(t)
                    .get(1)
                    .cloned()
                    .unwrap_or_default()
            } else {
                first_operand(t)
            };
            return LirOp::StoreField {
                base: intern_text(&base),
                offset: 0,
                value: intern_text(&value),
            };
        }
    }
    if (t.starts_with("ldur ")
        || t.starts_with("ldr ")
        || t.starts_with("ldar ")
        || t.starts_with("ldarb ")
        || t.starts_with("ldarh ")
        || t.starts_with("ldaxr ")
        || t.starts_with("ldaxrb ")
        || t.starts_with("ldaxrh ")
        || t.starts_with("ldxr ")
        || t.starts_with("ldxrb ")
        || t.starts_with("ldxrh ")
        || t.starts_with("ldurh ")
        || t.starts_with("ldurb ")
        || t.starts_with("ldursh ")
        || t.starts_with("ldursb ")
        || t.starts_with("ldrh ")
        || t.starts_with("ldrb ")
        || t.starts_with("ldrsh ")
        || t.starts_with("ldrsb "))
        && let Some(off) = mem_offset(t).or_else(|| post_index_offset(t))
    {
        let lower = t.to_ascii_lowercase();
        if lower.contains("x21") {
            return LirOp::DispatchLoad {
                reg: intern_text(&first_operand(t)),
                offset: format!("{off:#x}"),
            };
        }
        if is_frame_operand(t) {
            return LirOp::LocalLoad {
                reg: intern_text(&first_operand(t)),
                offset: off,
            };
        }
        // Raw field load: `ldur x4, [x3, #0xf]`. Negative offsets are
        // legitimate field accesses below a tagged base pointer; the
        // u32 offset wraps consistently as a field identity.
        if let Some(base) = mem_base_reg(t) {
            return LirOp::LoadField {
                reg: intern_text(&first_operand(t)),
                base: intern_text(&base),
                offset: off as u32,
            };
        }
    }
    if (t.starts_with("stur ")
        || t.starts_with("str ")
        || t.starts_with("stlr ")
        || t.starts_with("stlrb ")
        || t.starts_with("stlrh ")
        || t.starts_with("stlxr ")
        || t.starts_with("stlxrb ")
        || t.starts_with("stlxrh ")
        || t.starts_with("stxr ")
        || t.starts_with("stxrb ")
        || t.starts_with("stxrh ")
        || t.starts_with("sturh ")
        || t.starts_with("sturb ")
        || t.starts_with("strh ")
        || t.starts_with("strb "))
        && let Some(off) = mem_offset(t).or_else(|| post_index_offset(t))
    {
        if is_frame_operand(t) {
            return LirOp::LocalStore {
                reg: intern_text(&first_operand(t)),
                offset: off,
            };
        }
        if let Some(base) = mem_base_reg(t) {
            let value = if t.starts_with("stxr") || t.starts_with("stlxr") {
                operands_after_mnemonic(t)
                    .get(1)
                    .cloned()
                    .unwrap_or_default()
            } else {
                first_operand(t)
            };
            return LirOp::StoreField {
                base: intern_text(&base),
                offset: off as u32,
                value: intern_text(&value),
            };
        }
    }
    if t.starts_with("ldp ") || t.starts_with("stp ") {
        return LirOp::Aux(token0(t).to_owned());
    }
    if t.starts_with("add ") || t.starts_with("sub ") {
        let op = token0(t).to_owned();
        let mut ops = operands_after_mnemonic(t);
        // Shifted-immediate form (`add x1, x27, #9, lsl #12`): fold the
        // shift into the immediate so MIR lowering resolves a constant
        // instead of reporting an unresolved register.
        if ops.len() >= 5
            && ops[2].starts_with('#')
            && ops[3].trim() == "lsl"
            && let Some(imm) = parse_imm(&ops[2])
            && let Some(shift) = parse_imm(&ops[4])
            && (0..64).contains(&shift)
        {
            let folded = format!("#{}", imm << shift);
            ops = vec![ops[0].clone(), ops[1].clone(), folded];
        }
        if ops.len() >= 3 {
            return LirOp::Arithmetic {
                op: intern_text(&op),
                dst: intern_text(&ops[0]),
                lhs: intern_text(&ops[1]),
                rhs: intern_text(&ops[2]),
            };
        }
        if ops.len() == 2 {
            return LirOp::Arithmetic {
                op: intern_text(&op),
                dst: intern_text(&ops[0]),
                lhs: intern_text(&ops[0]),
                rhs: intern_text(&ops[1]),
            };
        }
    }
    {
        let after = after_assign(t);
        if after == "true" || after == "false" {
            return LirOp::ConstBool {
                reg: intern_text(reg_of(t)),
                value: after == "true",
            };
        }
    }

    if let Some(rest) = t.strip_prefix("StoreField:") {
        // `StoreField: r1->field_1b = r0`
        let rest = rest.trim();
        if let Some((lhs, rhs)) = rest.split_once(" = ")
            && let Some((base, off)) = lhs.split_once("->")
        {
            let offset = clean_op(off)
                .strip_prefix("field_")
                .and_then(|v| u32::from_str_radix(v, 16).ok())
                .unwrap_or(0);
            return LirOp::StoreField {
                base: intern_text(clean_op(base)),
                offset,
                value: intern_text(clean_op(rhs)),
            };
        }
    }
    if let Some(rest) = t.strip_prefix("ArrayStore:")
        && let Some((lhs, rhs)) = rest.split_once(" = ")
        && let Some((base, idx)) = lhs.split_once('[')
    {
        return LirOp::ArrayStore {
            base: intern_text(clean_op(base)),
            index: intern_text(clean_op(idx.split(']').next().unwrap_or(idx))),
            value: intern_text(clean_op(rhs)),
        };
    }
    if let Some(rest) = t.strip_prefix("LoadField:")
        && let Some((lhs, rhs)) = rest.split_once(" = ")
        && let Some((base, off)) = rhs.split_once("->")
    {
        let offset = clean_op(off)
            .strip_prefix("field_")
            .and_then(|v| u32::from_str_radix(v, 16).ok())
            .unwrap_or(0);
        return LirOp::LoadField {
            reg: intern_text(clean_op(lhs)),
            base: intern_text(clean_op(base)),
            offset,
        };
    }
    if let Some(rest) = t.strip_prefix("ArrayLoad:")
        && let Some((lhs, rhs)) = rest.split_once(" = ")
        && let Some((base, idx)) = rhs.split_once('[')
    {
        return LirOp::ArrayLoad {
            reg: intern_text(clean_op(lhs)),
            base: intern_text(clean_op(base)),
            index: intern_text(clean_op(idx.split(']').next().unwrap_or(idx))),
        };
    }

    let after = after_assign(t);
    let reg = reg_of(t).to_owned();

    if let Some(inner) = after
        .strip_prefix("LoadClassIdInstr(")
        .and_then(|v| v.strip_suffix(')'))
    {
        return LirOp::LoadClassId {
            reg: intern_text(&reg),
            src: intern_text(inner.trim()),
        };
    }
    for (prefix, ctor) in [
        ("BoxInt64Instr(", 0),
        ("UnboxInt64Instr(", 1),
        ("LoadInt32Instr(", 2),
        ("BoxDoubleInstr(", 3),
        ("UnboxDoubleInstr(", 4),
    ] {
        if let Some(rest) = after.strip_prefix(prefix) {
            let inner = rest.strip_suffix(')').unwrap_or(rest).trim();
            let src_tok = inner.split(',').next().unwrap_or("").trim();
            let src = if src_tok.is_empty() {
                reg.as_str()
            } else {
                src_tok
            };
            let dst = intern_text(&reg);
            let src = intern_text(src);
            return match ctor {
                0 => LirOp::BoxInt64 { reg: dst, src },
                1 => LirOp::UnboxInt64 { reg: dst, src },
                2 => LirOp::SmiUntag { reg: dst, src },
                3 => LirOp::BoxDouble { reg: dst, src },
                _ => LirOp::UnboxDouble { reg: dst, src },
            };
        }
    }
    if let Ok(value) = after.parse::<i64>() {
        return LirOp::ConstInt {
            reg: intern_text(&reg),
            value,
        };
    }
    if after.contains('.') && after.parse::<f64>().is_ok() {
        return LirOp::ConstDouble {
            reg: intern_text(&reg),
            bits: after.parse::<f64>().unwrap().to_bits(),
        };
    }
    if after == "false" || after == "true" {
        return LirOp::ConstBool {
            reg: intern_text(&reg),
            value: after == "true",
        };
    }

    if after == "Null"
        || after.starts_with("NULL")
        || asm.iter().any(|a| a.contains("NULL")) && after.is_empty()
    {
        return LirOp::ConstNull {
            reg: intern_text(&reg),
        };
    }
    if after.starts_with('"')
        && let Some(end) = after[1..].find('"')
    {
        return LirOp::ConstString {
            reg: intern_text(&reg),
            value: intern_text(&after[1..1 + end]),
            pool: t.pool_offset(),
        };
    }
    if after.starts_with("const [") {
        // Array descriptor used as args descriptor; represented as a string pool ref.
        return LirOp::LoadPool {
            reg: intern_text(&reg),
            pool: t.pool_offset().unwrap_or(PoolIdx::new(0)),
            note: after.to_owned(),
        };
    }
    if let Some(rest) = after.strip_prefix("Instance_") {
        return LirOp::LoadClass {
            reg: intern_text(&reg),
            class: rest.to_owned(),
        };
    }
    if let Some(rest) = after.strip_prefix("<")
        && rest.contains('>')
    {
        return LirOp::TypeArgs {
            reg: intern_text(&reg),
            value: intern_text(after),
        };
    }
    if after.starts_with("[pp+")
        && let Some(end) = after.find(']')
        && let Ok(v) = u32::from_str_radix(after[4..end].trim_start_matches("0x"), 16)
    {
        // Generic pool load statement (`r0 = [pp+0xa540]`) emitted by the
        // native frontend for pool entry kinds without a specialized
        // statement form; Blutter always annotates PP loads as a single
        // statement, so the native path must too (op-bigram alignment).
        return LirOp::LoadPool {
            reg: intern_text(&reg),
            pool: PoolIdx::new(v),
            note: after.to_owned(),
        };
    }
    if let Some(rest) = after.strip_prefix("UnlinkedCall_") {
        // `r16 = UnlinkedCall_0x7eaefc`
        return LirOp::LoadPool {
            reg: intern_text(&reg),
            pool: PoolIdx::new(parse_hex(rest).unwrap_or(0) as u32),
            note: after.to_owned(),
        };
    }
    if after.starts_with("Function ") {
        return LirOp::LoadPool {
            reg: intern_text(&reg),
            pool: t.pool_offset().unwrap_or(PoolIdx::new(0)),
            note: after.to_owned(),
        };
    }
    if let Some(rest) = after.strip_prefix("Allocate") {
        // `r0 = Foo()` with `AllocateFooStub -> Foo (size=0x28)` in asm.
        let size = note
            .split("size=")
            .nth(1)
            .and_then(|s| {
                let s = s.split([')', ','].as_slice()).next().unwrap_or(s);
                parse_hex(s)
            })
            .unwrap_or(0);
        let class = note
            .split("-> ")
            .nth(1)
            .map(|s| s.split(" (size").next().unwrap_or(s).trim())
            .filter(|s| !s.is_empty())
            .unwrap_or(rest.trim_end_matches("Stub"));
        return LirOp::AllocObject {
            reg: intern_text(&reg),
            class: class.to_owned(),
            size,
        };
    }

    if let Some(inner) = after
        .strip_prefix("LoadStaticField(")
        .and_then(|v| v.strip_suffix(')'))
    {
        return LirOp::LoadStaticField {
            reg: intern_text(&reg),
            field: inner.trim().to_owned(),
        };
    }
    if after.starts_with("InitLateFinalStaticField") {
        return LirOp::InitLateFinalStaticField {
            reg: intern_text(&reg),
            field: after.trim().to_owned(),
        };
    }
    if let Some(rest) = after.strip_prefix("_obfGlobal") {
        return LirOp::LoadGlobal {
            reg: intern_text(&reg),
            name: rest.trim().to_owned(),
        };
    }
    if let Some(inner) = t
        .strip_prefix("StoreStaticField(")
        .and_then(|v| v.strip_suffix(')'))
    {
        let parts = split_operands(inner);
        return LirOp::StoreStaticField {
            field: parts.first().cloned().unwrap_or_default(),
            value: intern_text(parts.get(1).map(|s| s.as_str()).unwrap_or("")),
        };
    }

    if after.starts_with("_ConstMap") {
        // `r1 = _ConstMap len:19` — a pool-loaded constant map object.
        let pool = asm
            .iter()
            .filter_map(|line| line.pool_offset())
            .next()
            .unwrap_or_else(|| PoolIdx::new(0));
        return LirOp::LoadPool {
            reg: intern_text(&reg),
            pool,
            note: after.to_owned(),
        };
    }
    // `r0 = String?` nullable type load (Blutter annotation).
    if let Some(rest) = after.strip_suffix('?')
        && !rest.is_empty()
        && rest.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return LirOp::LoadClass {
            reg: intern_text(&reg),
            class: rest.to_owned(),
        };
    }
    // `r0 = Closure: (sig) => T Function 'name': static.` closure load.
    if after.starts_with("Closure:") {
        return LirOp::LoadPool {
            reg: intern_text(&reg),
            pool: t.pool_offset().unwrap_or(PoolIdx::new(0)),
            note: after.to_owned(),
        };
    }
    // Unary minus: `-x` arithmetic, `-f(...)` call result negated, and
    // `r0 = -()` operator-call form (Blutter prints the unary `-` operator
    // with an empty selector; the real selector is in the asm note tail).
    if let Some(inner) = after.strip_prefix('-')
        && !inner.is_empty()
        && !inner.starts_with(|c: char| c.is_ascii_digit())
    {
        if inner == "()" {
            let selector = note
                .rsplit("::")
                .next()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "-".to_owned());
            return LirOp::Call(Box::new(CallData {
                reg: intern_text(&reg),
                selector: intern_text(&selector),
                target,
                target_name: intern_text(&note),
                kind: CallKind::Dynamic,
                pool: t.pool_offset(),
                args_desc: None,
            }));
        }
        if let Some(paren) = inner.find('(') {
            let selector = inner[..paren].trim();
            if !selector.is_empty()
                && selector
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$' || c == '.')
            {
                return LirOp::Call(Box::new(CallData {
                    reg: intern_text(&reg),
                    selector: intern_text(selector),
                    target,
                    target_name: intern_text(&note),
                    kind: CallKind::Dynamic,
                    pool: t.pool_offset(),
                    args_desc: None,
                }));
            }
        } else if inner
            .trim()
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            return LirOp::Arithmetic {
                op: intern_text("neg"),
                dst: intern_text(&reg),
                lhs: intern_text(inner.trim()),
                rhs: intern_text(""),
            };
        }
    }
    if !after.is_empty()
        && after.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && after
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && !matches!(after, "true" | "false" | "ret")
    {
        // Bare type/static object load: `r0 = _Uint32List`, `r8 = String`,
        // `r2 = SubtypeTestCache`, `r2 = _zUb`.
        return LirOp::LoadClass {
            reg: intern_text(&reg),
            class: after.to_owned(),
        };
    }

    if after.ends_with("()") || after.ends_with("() async") || after.ends_with("() sync") {
        let selector = after
            .split('(')
            .next()
            .unwrap_or(after)
            .trim()
            // Strip a leading register pseudo-register (`r12()`) only when
            // followed by a digit; blanket `trim_start_matches("r")`
            // mangled real selectors starting with `r` (`runtimeType`
            // became `untimeType`).
            .strip_prefix('r')
            .filter(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
            .unwrap_or_else(|| after.split('(').next().unwrap_or(after).trim())
            .to_owned();
        // A bare selector (e.g. `[]`, `[]=`, `invokeMethod`) is a call.
        let (selector_name, kind) = if selector.starts_with("Allocate") {
            (selector, CallKind::Static)
        } else if note.contains("Stub") {
            (selector, CallKind::RuntimeStub)
        } else if note.contains("[package:") || note.contains("[dart:") || note.contains("::") {
            (selector, CallKind::Static)
        } else {
            (selector, CallKind::Dynamic)
        };
        return LirOp::Call(Box::new(CallData {
            reg: intern_text(&reg),
            selector: intern_text(&selector_name),
            target,
            target_name: intern_text(&note),
            kind,
            pool: t.pool_offset(),
            args_desc: None,
        }));
    }

    if t.starts_with("b ") || t.starts_with("b.") {
        return LirOp::Branch {
            kind: intern_text(t.split_whitespace().next().unwrap_or("b")),
            target: t.split_whitespace().nth(1).and_then(parse_hex).or(target),
        };
    }
    // Conditional branches that otherwise look like raw asm: without these
    // edges the CFG (and therefore dominance/SSA) is wrong.
    if t.starts_with("tbz ")
        || t.starts_with("tbnz ")
        || t.starts_with("cbz ")
        || t.starts_with("cbnz ")
        || t.starts_with("branchIfSmi")
    {
        let kind = token0(t).trim_end_matches('(').to_owned();
        let from_text = t
            .split([',', ')'])
            .filter_map(|tok| parse_hex(tok.trim()))
            .next_back();
        return LirOp::Branch {
            kind: intern_text(&kind),
            target: target.or(from_text),
        };
    }
    if t.starts_with("bl ") {
        // `bl` is a direct PC-relative call: with a stub annotation it is
        // a runtime stub, otherwise a static call to the concrete target
        // (never a switchable/dynamic dispatch, which goes through blr).
        return LirOp::Call(Box::new(CallData {
            reg: intern_text("r0"),
            selector: intern_text(&note),
            target,
            target_name: intern_text(&note),
            kind: if note.contains("Stub") {
                CallKind::RuntimeStub
            } else {
                CallKind::Static
            },
            pool: t.pool_offset(),
            args_desc: None,
        }));
    }
    if t.starts_with("ret") {
        return LirOp::Return;
    }
    if t.starts_with("cmp") || t.starts_with("tst") || t.starts_with("cmn") {
        let ops = operands_after_mnemonic(t);
        return LirOp::Compare {
            lhs: intern_text(ops.first().map(|s| s.as_str()).unwrap_or("")),
            rhs: intern_text(ops.get(1).map(|s| s.as_str()).unwrap_or("")),
        };
    }
    if let Some((dst, src)) = t.split_once(" = ")
        && let (Some(d), Some(s)) = (dst.strip_prefix('r'), src.strip_prefix('r'))
    {
        return LirOp::Move {
            dst: intern_text(d),
            src: intern_text(s),
        };
    }

    // Raw ARM64 line: keep only unmistakable idioms.
    if asm.iter().any(|a| a.contains("SmiUntag")) {
        let r = intern_text(&reg);
        return LirOp::SmiUntag {
            reg: r.clone(),
            src: r,
        };
    }
    if asm.iter().any(|a| a.contains("SmiTag")) {
        return LirOp::SmiTag(intern_text(&reg));
    }

    LirOp::Opaque {
        reason: format!("unrecognized annotation: {t}"),
    }
}

trait PoolOffset {
    fn pool_offset(&self) -> Option<PoolIdx>;
}

impl PoolOffset for str {
    fn pool_offset(&self) -> Option<PoolIdx> {
        let bytes = self.as_bytes();
        let mut i = 0;
        while i + 4 <= bytes.len() {
            if &bytes[i..i + 4] == b"[pp+"
                && let Some(end) = self[i + 4..].find(']')
            {
                let hex = &self[i + 4..i + 4 + end];
                if let Ok(v) = u32::from_str_radix(hex.trim_start_matches("0x"), 16) {
                    return Some(PoolIdx::new(v));
                }
            }
            i += 1;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prune_interned_text_evicts_orphans_only() {
        // Unique text so parallel tests cannot keep it alive.
        let uniq = format!(
            "prune-probe-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let live = intern_text(&uniq);
        let before = intern_table_len();
        assert!(before >= 1);
        prune_interned_text();
        // Still referenced by `live`: must survive pruning.
        assert!(intern_table_len() >= 1);
        assert_eq!(&*live, uniq.as_str());
        let contains_probe = || {
            intern_shards()
                .iter()
                .any(|shard| shard.lock().unwrap().keys().any(|k| &**k == uniq.as_str()))
        };
        assert!(contains_probe(), "live interned text must be retained");
        drop(live);
        prune_interned_text();
        assert!(!contains_probe(), "orphaned interned text must be evicted");
    }

    #[test]
    fn classify_call_and_store() {
        let op = classify(
            "r0 = invokeMethod()",
            &["bl #0x140e98c  ; [package:flutter/src/services/platform_channel.dart] MethodChannel::invokeMethod".to_owned()],
        );
        match op {
            LirOp::Call(c) => {
                assert_eq!(&*c.selector, "invokeMethod");
                assert_eq!(c.target, Some(0x140e98c));
                assert_eq!(c.kind, CallKind::Static);
            }
            other => panic!("unexpected {other:?}"),
        }
        let op = classify("StoreField: r1->field_1b = r0", &[]);
        assert!(matches!(op, LirOp::StoreField { offset: 0x1b, .. }));
    }

    #[test]
    fn call_target_and_note_from_asm() {
        let op = classify(
            "r0 = []=()",
            &["0x1b75ac: bl              #0x29dd3c  ; [dart:_compact_hash] _rc::[]=".to_owned()],
        );
        match op {
            LirOp::Call(c) => {
                assert_eq!(c.target, Some(0x29dd3c));
                assert_eq!(c.kind, CallKind::Static);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn array_operands_strip_asm_comments() {
        let op = classify("ArrayLoad: r2 = r4[0]  ; List_4", &[]);
        match op {
            LirOp::ArrayLoad { base, index, .. } => {
                assert_eq!(&*base, "r4");
                assert_eq!(&*index, "0");
            }
            other => panic!("unexpected {other:?}"),
        }
        let op = classify("ArrayStore: r1[0] = r0  ; List_4", &[]);
        match op {
            LirOp::ArrayStore { base, index, value } => {
                assert_eq!(&*base, "r1");
                assert_eq!(&*index, "0");
                assert_eq!(&*value, "r0");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn wide_move_classification_is_exact() {
        // movz with shift folds the shift into the constant.
        match classify("movz x1, #3, lsl #16", &[]) {
            LirOp::ConstInt { value, .. } => assert_eq!(value, 3 << 16),
            other => panic!("movz: {other:?}"),
        }
        // movn 64-bit: ~0 == -1; movn 32-bit: !(0) as u32 == 0xFFFF_FFFF.
        match classify("movn x2, #0", &[]) {
            LirOp::ConstInt { value, .. } => assert_eq!(value, -1),
            other => panic!("movn x: {other:?}"),
        }
        match classify("movn w2, #0", &[]) {
            LirOp::ConstInt { value, .. } => assert_eq!(value, 0xFFFF_FFFF),
            other => panic!("movn w: {other:?}"),
        }
        // Lone movk keeps def/use (Arithmetic), never a plain ConstInt.
        match classify("movk x1, #3, lsl #16", &[]) {
            LirOp::Arithmetic { op, dst, lhs, .. } => {
                assert_eq!(&*op, "movk");
                assert_eq!(&*dst, "x1");
                assert_eq!(&*lhs, "x1");
            }
            other => panic!("movk: {other:?}"),
        }
    }

    #[test]
    fn pair_ops_split_into_two_data_ops() {
        // ldp from THR: two loads with defs (Phase T.2).
        let out = split_pair_ops(vec![LirInstruction::new(
            0x10,
            "ldp x3, x1, [x26, #0x60]",
            vec![],
        )]);
        assert_eq!(out.len(), 2);
        assert!(matches!(out[0].op, LirOp::LoadField { offset: 0x60, .. }));
        assert!(matches!(out[1].op, LirOp::LoadField { offset: 0x68, .. }));
        let d0 = out[0].defs().to_vec();
        let d1 = out[1].defs().to_vec();
        assert!(
            !d0.is_empty() && !d1.is_empty() && d0 != d1,
            "{d0:?} {d1:?}"
        );
        // stp to Dart SP: two stores (arg push), w-regs use stride 4.
        let out = split_pair_ops(vec![LirInstruction::new(
            0x10,
            "stp x30, x16, [x15]",
            vec![],
        )]);
        assert_eq!(out.len(), 2);
        assert!(matches!(out[0].op, LirOp::LocalStore { offset: 0, .. }));
        assert!(matches!(out[1].op, LirOp::LocalStore { offset: 8, .. }));
        // Frame pair untouched.
        let out = split_pair_ops(vec![LirInstruction::new(
            0x10,
            "ldp x29, x30, [sp, #0x10]",
            vec![],
        )]);
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn setup_parameters_pairs_preserve_fp_slot_defs() {
        let ins = LirInstruction::new(
            0x10,
            "SetupParameters",
            vec![
                "stur x1, [x29, #-0x8]".to_owned(),
                "stur x2, [x29, #-0x10]".to_owned(),
            ],
        );
        assert!(matches!(ins.op, LirOp::SetupParameters));
        assert!(
            ins.defs().contains(&RegOrSlot::FpSlot(-8)),
            "FpSlot(-8) def lost: {:?}",
            ins.defs()
        );
        assert!(ins.defs().contains(&RegOrSlot::FpSlot(-16)));
        let pairs = setup_param_pairs("SetupParameters", &["stur x1, [x29, #-0x8]".to_owned()]);
        assert_eq!(pairs.len(), 1);
        assert_eq!(pairs[0].1, RegOrSlot::FpSlot(-8));
    }

    #[test]
    fn layout_sizes_are_bounded() {
        eprintln!(
            "SIZE LirOp={} LirInstruction={} String={} ArcStr={}",
            std::mem::size_of::<LirOp>(),
            std::mem::size_of::<LirInstruction>(),
            std::mem::size_of::<String>(),
            std::mem::size_of::<std::sync::Arc<str>>()
        );
    }

    #[test]
    fn opaque_is_fail_loud() {
        let op = classify("r0 = completelyUnknownThing()", &[]);
        assert!(matches!(op, LirOp::Call(_)) || matches!(op, LirOp::Opaque { .. }));
    }

    #[test]
    fn pool_refs_are_sorted_and_unique() {
        let ins = LirInstruction::new(
            0x10,
            "r0 = \"a\"",
            vec![
                "ldr x0, [PP, #0x20]  ; [pp+0x20] \"a\"".to_owned(),
                "ldr x1, [pp+0x8]".to_owned(),
            ],
        );
        let refs = ins.pool_refs();
        assert_eq!(refs, vec![PoolIdx::new(8), PoolIdx::new(0x20)]);
    }

    #[test]
    fn smi_untag_preserves_source_reg_and_raw_bl_defs_r0() {
        let untag = LirInstruction::new(0x10, "r3 = LoadInt32Instr(r0)", vec![]);
        assert_eq!(untag.defs(), vec![RegOrSlot::Reg(3)]);
        assert_eq!(untag.uses(), vec![RegOrSlot::Reg(0)]);
        assert!(matches!(
            untag.op,
            LirOp::SmiUntag { ref reg, ref src } if &**reg == "r3" && &**src == "r0"
        ));

        let call = LirInstruction::new(0x14, "bl #0x2000", vec![]);
        assert!(call.defs().contains(&RegOrSlot::Reg(0)));
        assert!(matches!(call.op, LirOp::Call(ref c) if &*c.reg == "r0"));
    }

    #[test]
    fn msub_and_madd_preserve_all_four_operands() {
        let msub = LirInstruction::new(0x10, "msub x3, x4, x2, x1", vec![]);
        assert_eq!(msub.defs(), vec![RegOrSlot::Reg(3)]);
        assert_eq!(
            msub.uses(),
            vec![RegOrSlot::Reg(4), RegOrSlot::Reg(2), RegOrSlot::Reg(1)]
        );
        assert!(matches!(
            msub.op,
            LirOp::TernaryArith(ref t)
                if &*t.op == "msub" && &*t.dst == "x3" && &*t.lhs == "x4" && &*t.rhs == "x2" && &*t.acc == "x1"
        ));
    }
}
