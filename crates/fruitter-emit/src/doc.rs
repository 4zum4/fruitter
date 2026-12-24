//! Line-indexed annotated HIR document + emit context (Plan v12, Rules
//! 21/24). The CLI hot path never touches this module's types: it renders
//! through `StringSink` into a plain `String` with zero extra allocation.
//! The GUI renders exactly one function at a time through
//! `AnnotatedDocSink`, producing a [`HirDocument`] whose spans are
//! **relative to their own line**, so retraction of a `try {` line
//! (`downgrade_try_line`) can never shift offsets on following lines.

use fruitter_core::ids::{BlockId, ClassId, FuncId, PoolIdx, ValueId};
use fruitter_core::provenance::{AnnotatedName, NameOverlay};
use fruitter_core::types::DartType;
use std::collections::BTreeMap;
use std::ops::Range;

/// Overlay/resolved tables threaded through the emitters (Plan v12 §4).
/// `None` everywhere = exact v11 CLI behaviour.
#[derive(Debug, Clone, Default)]
pub struct EmitContext<'a> {
    pub overlay: Option<&'a NameOverlay>,
    pub resolved_funcs: Option<&'a BTreeMap<FuncId, AnnotatedName>>,
    pub return_types: Option<&'a BTreeMap<FuncId, DartType>>,
}

impl<'a> EmitContext<'a> {
    pub fn new(overlay: &'a NameOverlay) -> Self {
        Self {
            overlay: Some(overlay),
            resolved_funcs: None,
            return_types: None,
        }
    }

    pub fn func_display(&self, id: FuncId) -> Option<String> {
        if let Some(o) = self.overlay
            && let Some(n) = o.func_name(id)
        {
            return Some(n.to_owned());
        }
        self.resolved_funcs
            .and_then(|m| m.get(&id))
            .filter(|a| a.resolved_name != a.raw_name)
            .map(|a| a.resolved_name.clone())
    }

    pub fn local_display(&self, func: FuncId, value: ValueId) -> Option<String> {
        self.overlay
            .and_then(|o| o.local_name(func, value))
            .map(str::to_owned)
    }
}

/// Destination for rendered HIR text. Static dispatch only — never
/// `dyn HirSink` on the CLI hot path (Rule 21). The structurer's
/// `Emitter<S: HirSink>` drives both sinks through this trait
/// (v12.2 #5): `StringSink` is monomorphized to the exact v11 byte
/// operations (0% overhead), while `AnnotatedDocSink` tracks rendered
/// lines so a `try {` retraction can target `open_line_idx` directly
/// (Rule 24) instead of a byte span.
pub trait HirSink {
    fn push_str(&mut self, s: &str);
    fn finish(self) -> String;
    /// Current byte length of rendered output.
    fn len(&self) -> usize;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Index the *next* line will occupy (= completed lines so far).
    fn current_line_idx(&self) -> usize;
    fn contains(&self, needle: &str) -> bool;
    /// Retract the rendered line at `open_pos..open_pos+open_len` /
    /// `open_line_idx` (expected to equal `expected`) to `replacement`.
    /// Returns false (no-op) when the recorded line no longer matches.
    fn downgrade_line(
        &mut self,
        open_pos: usize,
        open_len: usize,
        open_line_idx: usize,
        expected: &str,
        replacement: &str,
    ) -> bool;
}

/// CLI sink: appends straight into the caller's buffer (0% overhead).
pub struct StringSink<'a>(pub &'a mut String);

impl HirSink for StringSink<'_> {
    #[inline]
    fn push_str(&mut self, s: &str) {
        self.0.push_str(s);
    }
    fn finish(self) -> String {
        std::mem::take(self.0)
    }
    #[inline]
    fn len(&self) -> usize {
        self.0.len()
    }
    fn current_line_idx(&self) -> usize {
        // Only consulted when a `try {` brace is flushed (GUI line
        // bookkeeping); the byte-for-byte CLI text is unaffected.
        self.0.matches('\n').count()
    }
    #[inline]
    fn contains(&self, needle: &str) -> bool {
        self.0.contains(needle)
    }
    fn downgrade_line(
        &mut self,
        open_pos: usize,
        open_len: usize,
        _open_line_idx: usize,
        expected: &str,
        replacement: &str,
    ) -> bool {
        // Exact v11 retraction semantics (Rule 20).
        let span = open_pos..open_pos.saturating_add(open_len);
        if open_len > 0 && span.end <= self.0.len() && self.0.get(span.clone()) == Some(expected) {
            self.0.replace_range(span, replacement);
            true
        } else {
            false
        }
    }
}

/// GUI sink: accumulates one function's text plus its rendered lines,
/// then converts it into a line-indexed [`HirDocument`] (see
/// [`build_document`]). Retraction replaces the tracked line at
/// `open_line_idx` in place (Rule 24) and rebuilds the flat buffer
/// from the lines, so no other line's offsets ever shift.
#[derive(Default)]
pub struct AnnotatedDocSink {
    buf: String,
    /// Rendered lines (`split_inclusive('\n')` pieces) in order.
    lines: Vec<String>,
}

impl AnnotatedDocSink {
    pub fn new() -> Self {
        Self::default()
    }

    /// Rendered lines (with trailing `\n` except possibly the last).
    pub fn lines(&self) -> &[String] {
        &self.lines
    }
}

impl HirSink for AnnotatedDocSink {
    fn push_str(&mut self, s: &str) {
        self.buf.push_str(s);
        for piece in s.split_inclusive('\n') {
            match self.lines.last_mut() {
                Some(last) if !last.ends_with('\n') => last.push_str(piece),
                _ => self.lines.push(piece.to_owned()),
            }
        }
    }
    fn finish(self) -> String {
        self.buf
    }
    #[inline]
    fn len(&self) -> usize {
        self.buf.len()
    }
    fn current_line_idx(&self) -> usize {
        self.lines.iter().filter(|l| l.ends_with('\n')).count()
    }
    #[inline]
    fn contains(&self, needle: &str) -> bool {
        self.buf.contains(needle)
    }
    fn downgrade_line(
        &mut self,
        _open_pos: usize,
        _open_len: usize,
        open_line_idx: usize,
        expected: &str,
        replacement: &str,
    ) -> bool {
        match self.lines.get_mut(open_line_idx) {
            Some(line) if line.as_str() == expected => {
                *line = replacement.to_owned();
                self.buf = self.lines.concat();
                true
            }
            _ => false,
        }
    }
}

/// Interactive target behind a span of HIR text (GUI click/hover/rename).
/// Plan v13 #1: `Copy` is dropped for the owned `Selector(String)` variant;
/// call sites clone instead of dereferencing.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SpanTarget {
    Func(FuncId),
    Class(ClassId),
    /// Raw MIR field offset (overlay normalizes internally). `None` when
    /// the receiver's class could not be inferred — still navigable to
    /// offset-based field xrefs/diagnostics.
    Field(Option<ClassId>, u32),
    Local(ValueId),
    Pool(PoolIdx),
    Block(BlockId),
    Addr(u64),
    /// Switchable/dispatch selector name (NOT a proven call target):
    /// double-click/X opens the selector xrefs (candidate users).
    Selector(String),
    /// ARM64 arithmetic mnemonic or compiler pseudo-op rendered in
    /// call-like syntax (`sbfiz(v12, 1)`, `smiTag(v4)`). Interactive for
    /// tooltip/highlight, but NOT a function call or xref target.
    Op(String),
}

/// Deterministic span priority (plan v13 #1): `Func > Field > Class >
/// Pool > Selector > Op > Local > Addr` (Block sits with Addr).
fn span_priority(target: &SpanTarget) -> u8 {
    match target {
        SpanTarget::Func(_) => 0,
        SpanTarget::Field(..) => 1,
        SpanTarget::Class(_) => 2,
        SpanTarget::Pool(_) => 3,
        SpanTarget::Selector(_) => 4,
        SpanTarget::Op(_) => 5,
        SpanTarget::Local(_) => 6,
        SpanTarget::Block(_) | SpanTarget::Addr(_) => 7,
    }
}

/// Sort spans deterministically by `(byte_range.start, priority_rank,
/// Reverse(len))` and drop every span that overlaps an already-kept,
/// higher-priority one (plan v13 #1). The result is re-sorted by range
/// for rendering. Overlapping spans otherwise corrupt `span_rects`
/// hit-testing and the GUI token-geometry resolution in `render_hir_line`.
pub fn prune_overlapping_spans(spans: &mut Vec<InteractiveSpan>) {
    spans.sort_by(|a, b| {
        (a.byte_range.start, span_priority(&a.target))
            .cmp(&(b.byte_range.start, span_priority(&b.target)))
            .then_with(|| b.byte_range.len().cmp(&a.byte_range.len()))
            .then_with(|| a.byte_range.end.cmp(&b.byte_range.end))
    });
    let mut kept: Vec<InteractiveSpan> = Vec::with_capacity(spans.len());
    for span in spans.drain(..) {
        let overlaps = kept.iter().any(|k| {
            span.byte_range.start < k.byte_range.end && k.byte_range.start < span.byte_range.end
        });
        if !overlaps {
            kept.push(span);
        }
    }
    kept.sort_by_key(|s| (s.byte_range.start, s.byte_range.end));
    kept.dedup();
    *spans = kept;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InteractiveSpan {
    /// Byte range **within [`HirLine::text`]** (Rule 24).
    pub byte_range: Range<usize>,
    pub target: SpanTarget,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HirLine {
    pub text: String,
    pub block_id: Option<BlockId>,
    pub addr: Option<u64>,
    pub instr_ids: Vec<usize>,
    pub spans: Vec<InteractiveSpan>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HirDocument {
    pub lines: Vec<HirLine>,
}

impl HirDocument {
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        for (i, l) in self.lines.iter().enumerate() {
            if i > 0 {
                out.push('\n');
            }
            out.push_str(&l.text);
        }
        if !self.lines.is_empty() {
            out.push('\n');
        }
        out
    }

    /// Line indices whose spans reference `target`.
    pub fn lines_for_target(&self, target: SpanTarget) -> Vec<usize> {
        self.lines
            .iter()
            .enumerate()
            .filter(|(_, l)| l.spans.iter().any(|s| s.target == target))
            .map(|(i, _)| i)
            .collect()
    }

    /// Retract the `try {` line at `line_idx` in place (Rule 24): only
    /// that line's text/spans change; every other line keeps its own
    /// line-relative byte ranges untouched.
    pub fn downgrade_try_line(&mut self, line_idx: usize, replacement: &str) {
        if let Some(line) = self.lines.get_mut(line_idx) {
            line.text = replacement.to_owned();
            line.spans.clear();
        }
    }
}

fn find_word(text: &str, needle: &str, from: usize) -> Option<Range<usize>> {
    if needle.is_empty() {
        return None;
    }
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'$';
    let bytes = text.as_bytes();
    let needle_bytes = needle.as_bytes();
    let mut i = from;
    while i + needle_bytes.len() <= bytes.len() {
        if &bytes[i..i + needle_bytes.len()] == needle_bytes
            && (i == 0 || !is_word(bytes[i - 1]))
            && (i + needle_bytes.len() >= bytes.len()
                || !is_word(bytes[i + needle_bytes.len()]))
        {
            return Some(i..i + needle_bytes.len());
        }
        i += 1;
    }
    None
}

/// `/* 0x........ */` prefix address used by linear emission lines.
fn leading_addr(text: &str) -> Option<u64> {
    let t = text.trim_start();
    let hex = t.strip_prefix("/* 0x")?.split_whitespace().next()?;
    let hex = hex.trim_end_matches("*/").trim();
    u64::from_str_radix(hex, 16).ok()
}

/// Build the line-indexed document for one already-rendered function.
/// Matching is deliberately conservative: spans are only attached where a
/// token unambiguously matches a MIR operand (locals by `v<id>` token or
/// overlay name, call targets by selector/display name, fields by display
/// name, classes by alloc hint, pool refs by their `0x..` comment).
#[allow(clippy::too_many_arguments)]
pub fn build_document(
    text: &str,
    mir: &fruitter_core::mir::MirFunction,
    model: Option<&fruitter_core::snapshot::SnapshotModel>,
    fields: Option<&BTreeMap<String, AnnotatedName>>,
    ctx: &EmitContext,
) -> HirDocument {
    use fruitter_core::mir::MirOp;
    // addr -> instr ids / block id
    let mut instrs_at: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    let mut block_of_addr: BTreeMap<u64, BlockId> = BTreeMap::new();
    for (bid, block) in &mir.blocks {
        for ins in &block.instructions {
            if let Some(a) = ins.addr {
                instrs_at.entry(a).or_default().push(ins.id);
                block_of_addr.entry(a).or_insert(*bid);
            }
        }
    }
    // Formatted plain text per instruction (v-exprs) for line matching.
    let def_idx = crate::linear_dart::def_index(mir);
    let mut text_to_instrs: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    // Declaration-stripped cores (`final v3 = a + b;` -> `a + b`) for
    // containment matching against structured/inlined lines (which drop
    // or rewrap the declaration prefix).
    let mut cores: Vec<(String, usize)> = Vec::new();
    // v12.2 #5: format probe texts through the SAME overlay-aware
    // rendering the emitter used (`format_instr_ctx` + `local_display`).
    // Matching against raw `v{id}` texts silently lost the
    // instr_ids/addr mapping for any line whose local/callee/field had
    // just been renamed by the user.
    let eff_ctx =
        (ctx.overlay.is_some() || ctx.resolved_funcs.is_some() || ctx.return_types.is_some())
            .then_some(ctx);
    let format_local = |id: u64| -> String {
        ctx.local_display(mir.func_id, ValueId::new(id))
            .unwrap_or_else(|| format!("v{id}"))
    };
    for ins in &mir.instructions {
        if let Some(t) = crate::linear_dart::format_instr_ctx(
            ins,
            mir,
            model,
            fields,
            &format_local,
            Some(&def_idx),
            eff_ctx,
        ) {
            let full = t.trim().trim_end_matches(';').trim().to_owned();
            text_to_instrs.entry(full.clone()).or_default().push(ins.id);
            let core = full
                .strip_prefix("final ")
                .and_then(|rest| rest.split_once(" = ").map(|(_, rhs)| rhs.trim()))
                .unwrap_or(&full)
                .trim_end_matches(';')
                .trim()
                .to_owned();
            if core.len() >= 8 {
                cores.push((core, ins.id));
            }
        }
    }

    // Candidate (needle, target) pairs per instruction id.
    let mut needles_by_instr: BTreeMap<usize, Vec<(String, SpanTarget)>> = BTreeMap::new();
    // Direct-call names are distinctive enough to match on lines whose
    // instruction could not be matched verbatim (structured lines carry
    // no address prefix, and overlay renames change the rendered text).
    let mut global_func_needles: Vec<(String, SpanTarget)> = Vec::new();
    let mut push = |id: usize, needle: String, target: SpanTarget| {
        if !needle.is_empty() {
            needles_by_instr
                .entry(id)
                .or_default()
                .push((needle, target));
        }
    };
    for ins in &mir.instructions {
        match &ins.op {
            MirOp::CallStatic {
                target: Some(t),
                selector,
                ..
            } => {
                if let Some(name) = ctx.func_display(*t) {
                    push(ins.id, name.clone(), SpanTarget::Func(*t));
                    global_func_needles.push((name, SpanTarget::Func(*t)));
                }
                // Plan v13 #1: DWARF `sub_...` callees usually have an
                // empty selector. Register the snapshot raw name and the
                // `sub_{addr:x}` fallback (the exact text the GUI linear
                // emitter now prints) so the call site stays jumpable.
                if let Some(raw) = model
                    .and_then(|m| m.functions.get(t))
                    .map(|f| f.raw_name.clone())
                    .filter(|s| !s.is_empty())
                {
                    push(ins.id, raw.clone(), SpanTarget::Func(*t));
                    global_func_needles.push((raw, SpanTarget::Func(*t)));
                }
                let sub = format!("sub_{:x}", t.get());
                push(ins.id, sub.clone(), SpanTarget::Func(*t));
                global_func_needles.push((sub, SpanTarget::Func(*t)));
                let sel = crate::linear_dart::bare_selector(selector);
                if !sel.is_empty() && !sel.contains([' ', '[', '(']) {
                    push(ins.id, sel.clone(), SpanTarget::Func(*t));
                    // 1-char selectors (obfuscated `a`, `b`, …) are valid
                    // only on their own instruction line (followed by `(`),
                    // never as corpus-global needles.
                    if sel.len() >= 2 {
                        global_func_needles.push((sel, SpanTarget::Func(*t)));
                    }
                } else {
                    // The line still prints anonymous `call(...)` (CLI
                    // probe text / no GUI fallback name): make that exact
                    // token on THIS instruction jumpable.
                    push(ins.id, "call".to_owned(), SpanTarget::Func(*t));
                }
            }
            // Plan v14 #1f: a static call without a proven target still
            // carries its selector — emit a navigable Selector span so
            // double-click can resolve candidate definitions.
            MirOp::CallStatic {
                target: None,
                selector,
                ..
            } => {
                let sel = crate::linear_dart::bare_selector(selector);
                if !sel.is_empty() && !sel.contains([' ', '[', '(']) {
                    push(ins.id, sel.clone(), SpanTarget::Selector(sel));
                }
            }
            MirOp::CallSwitchable { selector, .. } => {
                let sel = crate::linear_dart::bare_selector(selector);
                if !sel.is_empty() && !sel.contains([' ', '[', '(']) {
                    // Per-instruction only: the line must match this
                    // instruction's probe/core text first.
                    push(ins.id, sel.clone(), SpanTarget::Selector(sel));
                }
            }
            MirOp::CallDispatchTable {
                selector_offset,
                class_hint,
                ..
            } => {
                // Selector-ish targets are NOT proven calls: they open the
                // selector xrefs (candidate users) from the GUI.
                let printed = format!("dispatch_{selector_offset:x}");
                push(ins.id, printed.clone(), SpanTarget::Selector(printed));
                let hint = crate::linear_dart::bare_selector(class_hint);
                if !hint.is_empty() && hint != "Object" && !hint.contains([' ', '[', '(']) {
                    push(ins.id, hint.clone(), SpanTarget::Selector(hint));
                }
            }
            MirOp::CallRuntimeStub {
                target: Some(t), ..
            } => {
                if let Some(name) = ctx.func_display(*t) {
                    push(ins.id, name.clone(), SpanTarget::Func(*t));
                    global_func_needles.push((name, SpanTarget::Func(*t)));
                }
                // Plan v13 #1: a runtime-stub target that exists in the
                // snapshot still gets a jumpable Func span (raw/`sub_`).
                if model.is_some_and(|m| m.functions.contains_key(t)) {
                    if let Some(raw) = model
                        .and_then(|m| m.functions.get(t))
                        .map(|f| f.raw_name.clone())
                        .filter(|s| !s.is_empty())
                    {
                        push(ins.id, raw.clone(), SpanTarget::Func(*t));
                        global_func_needles.push((raw, SpanTarget::Func(*t)));
                    }
                    let sub = format!("sub_{:x}", t.get());
                    push(ins.id, sub.clone(), SpanTarget::Func(*t));
                    global_func_needles.push((sub, SpanTarget::Func(*t)));
                }
            }
            MirOp::LoadField { offset, .. } | MirOp::StoreField { offset, .. } => {
                let cid =
                    crate::linear_dart::receiver_class_id(mir, field_base(ins), Some(&def_idx));
                if let Some(cid) = cid
                    && let Some(name) = ctx.overlay.and_then(|o| o.field_name(cid, *offset))
                {
                    push(
                        ins.id,
                        name.to_owned(),
                        SpanTarget::Field(Some(cid), *offset),
                    );
                }
                // Even with an unknown receiver class the printed token
                // (`field_0x8`) is still a navigable field reference: the
                // Xrefs panel resolves it by offset/catalog instead of a
                // class-gated field index.
                let disp = crate::linear_dart::field_display(
                    *offset,
                    cid,
                    fields,
                    model.map(|m| m.field_catalog.as_slice()),
                );
                push(ins.id, disp, SpanTarget::Field(cid, *offset));
            }
            MirOp::Arithmetic { op, args } => {
                // ARM64 arithmetic mnemonics print call-like (`sbfiz(v12,
                // 1)`) when no Dart binary operator maps to them. They are
                // instructions, not function calls: attach an explanatory
                // Op span so hover/tooltip/highlight works without offering
                // bogus call xrefs.
                if crate::linear_dart::arithmetic_is_call_like(op, args.len())
                    && op.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    push(ins.id, op.clone(), SpanTarget::Op(op.clone()));
                }
            }
            MirOp::Phi { .. } => push(ins.id, "phi".to_owned(), SpanTarget::Op("phi".to_owned())),
            MirOp::SmiTag(_) => push(
                ins.id,
                "smiTag".to_owned(),
                SpanTarget::Op("smiTag".to_owned()),
            ),
            MirOp::SmiUntag(_) => push(
                ins.id,
                "smiUntag".to_owned(),
                SpanTarget::Op("smiUntag".to_owned()),
            ),
            MirOp::BoxInt64(_) => push(ins.id, "box".to_owned(), SpanTarget::Op("box".to_owned())),
            MirOp::UnboxInt64(_) => push(
                ins.id,
                "unbox".to_owned(),
                SpanTarget::Op("unbox".to_owned()),
            ),
            MirOp::BoxDouble(_) => push(
                ins.id,
                "boxDouble".to_owned(),
                SpanTarget::Op("boxDouble".to_owned()),
            ),
            MirOp::UnboxDouble(_) => push(
                ins.id,
                "unboxDouble".to_owned(),
                SpanTarget::Op("unboxDouble".to_owned()),
            ),
            MirOp::DecompressPointer(_) => push(
                ins.id,
                "decompress".to_owned(),
                SpanTarget::Op("decompress".to_owned()),
            ),
            MirOp::AllocObject {
                class_id: Some(cid),
                class_hint,
                ..
            } => {
                if let Some(name) = ctx.overlay.and_then(|o| o.class_name(*cid)) {
                    push(ins.id, name.to_owned(), SpanTarget::Class(*cid));
                }
                push(ins.id, class_hint.clone(), SpanTarget::Class(*cid));
            }
            MirOp::LoadPool { pool, .. } => {
                push(
                    ins.id,
                    format!("0x{:x}", pool.get()),
                    SpanTarget::Pool(*pool),
                );
                // Plan v14 #1f: pool entries that are functions/closures
                // also emit a navigable Func span on their printed name
                // (the `sub_`/display fallback covers anonymous text).
                if let Some(entry) = model.and_then(|m| m.pool.get(pool)) {
                    use fruitter_core::snapshot::PoolEntry;
                    let (name, addr) = match entry {
                        PoolEntry::FunctionRef { name, addr } => (name.clone(), *addr),
                        PoolEntry::Closure { addr, owner } => (owner.clone(), *addr),
                        _ => (String::new(), 0),
                    };
                    if addr != 0 {
                        let target = FuncId::new(addr);
                        if !name.is_empty() && !name.contains([' ', '[', '(']) {
                            push(ins.id, name, SpanTarget::Func(target));
                        }
                        if model.is_some_and(|m| m.functions.contains_key(&target)) {
                            let sub = format!("sub_{:x}", addr);
                            push(ins.id, sub, SpanTarget::Func(target));
                        }
                    }
                }
            }
            _ => {}
        }
        if let Some(a) = ins.addr {
            push(ins.id, format!("0x{a:08x}"), SpanTarget::Addr(a));
        }
    }

    let mut lines = Vec::new();
    for raw in text.lines() {
        let trimmed = raw.trim();
        let addr = leading_addr(raw);
        let mut instr_ids: Vec<usize> = Vec::new();
        if let Some(ids) = text_to_instrs.get(trimmed.trim_end_matches(';').trim()) {
            instr_ids = ids.clone();
        }
        if instr_ids.is_empty()
            && let Some(a) = addr
            && let Some(ids) = instrs_at.get(&a)
        {
            instr_ids = ids.clone();
        }
        if instr_ids.is_empty()
            && mir.instructions.len() <= 4000
            && let Some((_, id)) = cores
                .iter()
                .find(|(core, _)| trimmed.contains(core.as_str()))
        {
            instr_ids.push(*id);
        }
        let block_id = addr
            .and_then(|a| block_of_addr.get(&a).copied())
            .or_else(|| {
                instr_ids.iter().find_map(|id| {
                    mir.blocks
                        .iter()
                        .find(|(_, b)| b.instructions.iter().any(|i| i.id == *id))
                        .map(|(bid, _)| *bid)
                })
            });
        let mut spans = Vec::new();
        // Local tokens: overlay names + `v<id>` tokens.
        for ins_id in &instr_ids {
            if let Some(pairs) = needles_by_instr.get(ins_id) {
                for (needle, target) in pairs {
                    let mut from = 0;
                    while let Some(range) = find_word(raw, needle, from) {
                        from = range.end;
                        if !spans
                            .iter()
                            .any(|s: &InteractiveSpan| s.byte_range == range && s.target == *target)
                        {
                            spans.push(InteractiveSpan {
                                byte_range: range,
                                target: target.clone(),
                            });
                        }
                    }
                }
            }
        }
        for (needle, target) in &global_func_needles {
            let mut from = 0;
            while let Some(range) = find_word(raw, needle, from) {
                from = range.end;
                if !spans
                    .iter()
                    .any(|s: &InteractiveSpan| s.byte_range == range && s.target == *target)
                {
                    spans.push(InteractiveSpan {
                        byte_range: range,
                        target: target.clone(),
                    });
                }
            }
        }
        scan_local_tokens(raw, mir, ctx, &mut spans);
        // Plan v13 #1: deterministic priority pruning (Func > Field >
        // Class > Pool > Selector > Local > Addr) removes overlapping
        // spans instead of letting them fight over the same token.
        prune_overlapping_spans(&mut spans);
        lines.push(HirLine {
            text: raw.to_owned(),
            block_id,
            addr,
            instr_ids,
            spans,
        });
    }
    // Forward/backward block fill: structured lines are emitted in block
    // order, so control lines between two matched lines belong to the
    // surrounding block. SyncMap then maps the whole block's addresses
    // for those lines (coarse region highlight, per Phase 3 spec).
    let first_block = lines.iter().find_map(|l| l.block_id);
    let mut last_block = first_block;
    for line in &mut lines {
        match line.block_id {
            Some(b) => last_block = Some(b),
            None => line.block_id = last_block,
        }
    }
    HirDocument { lines }
}

fn field_base(ins: &fruitter_core::mir::MirInstr) -> ValueId {
    match &ins.op {
        fruitter_core::mir::MirOp::LoadField { base, .. } => *base,
        fruitter_core::mir::MirOp::StoreField { base, .. } => *base,
        _ => ValueId::new(0),
    }
}

fn scan_local_tokens(
    raw: &str,
    mir: &fruitter_core::mir::MirFunction,
    ctx: &EmitContext,
    spans: &mut Vec<InteractiveSpan>,
) {
    // Overlay local names anywhere on the line.
    if let Some(o) = ctx.overlay {
        for ((fid, vid), name) in &o.locals {
            if *fid == mir.func_id {
                let mut from = 0;
                while let Some(range) = find_word(raw, name, from) {
                    from = range.end;
                    spans.push(InteractiveSpan {
                        byte_range: range,
                        target: SpanTarget::Local(*vid),
                    });
                }
            }
        }
    }
    // `v<digits>` tokens.
    let bytes = raw.as_bytes();
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'$';
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'v'
            && (i == 0 || !is_word(bytes[i - 1]))
            && i + 1 < bytes.len()
            && bytes[i + 1].is_ascii_digit()
        {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if (j >= bytes.len() || !is_word(bytes[j]))
                && let Ok(n) = raw[i + 1..j].parse::<u64>()
            {
                spans.push(InteractiveSpan {
                    byte_range: i..j,
                    target: SpanTarget::Local(ValueId::new(n)),
                });
            }
            i = j;
        } else {
            i += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fruitter_core::ids::{BlockId, FuncId};
    use fruitter_core::mir::{MirBlock, MirFunction, MirInstr, MirOp, MirTerminator};
    use fruitter_core::types::{DartType, Representation};
    use std::collections::BTreeMap;

    fn sample_mir() -> MirFunction {
        let mut mir = MirFunction {
            func_id: FuncId::new(0x1000),
            addr: 0x1000,
            name: "sample".into(),
            entry: BlockId::new(0),
            params: Vec::new(),
            blocks: BTreeMap::new(),
            instructions: Vec::new(),
            value_info: BTreeMap::new(),
            owner_class_id: None,
            this_value: None,
            opaque_count: 0,
            unresolved_reg_count: 0,
        };
        let mk = |id: usize, op: MirOp, def: Option<u64>, uses: Vec<u64>| MirInstr {
            id,
            addr: Some(0x1000 + id as u64 * 4),
            op,
            def: def.map(ValueId::new),
            uses: uses.into_iter().map(ValueId::new).collect(),
            ty: DartType::bottom(),
            repr: Representation::Unknown,
        };
        mir.instructions = vec![
            mk(0, MirOp::ConstInt { value: 41 }, Some(4), vec![]),
            mk(
                1,
                MirOp::CallStatic {
                    target: Some(FuncId::new(0x2000)),
                    selector: "callee".into(),
                    args: vec![ValueId::new(4)],
                },
                Some(5),
                vec![4],
            ),
            mk(2, MirOp::Return(Some(ValueId::new(5))), None, vec![5]),
        ];
        let block = MirBlock {
            id: BlockId::new(0),
            phis: Vec::new(),
            instructions: mir.instructions.clone(),
            terminator: MirTerminator::Return,
        };
        mir.blocks.insert(BlockId::new(0), block);
        mir
    }

    #[test]
    fn document_spans_are_line_relative_and_downgrade_is_local() {
        let mir = sample_mir();
        let mut overlay = NameOverlay::new();
        overlay.set_local(FuncId::new(0x1000), ValueId::new(4), "answer");
        overlay.set_func(FuncId::new(0x2000), "renamedCallee");
        let ctx = EmitContext::new(&overlay);
        let text = "  final answer = 41;\n  try {\n  final v5 = renamedCallee(answer);\n";
        let mut doc = build_document(text, &mir, None, None, &ctx);
        assert_eq!(doc.lines.len(), 3);
        // Local span on line 0 points at the overlay name.
        assert!(doc.lines[0].spans.iter().any(|s| {
            s.target == SpanTarget::Local(ValueId::new(4))
                && &doc.lines[0].text[s.byte_range.clone()] == "answer"
        }));
        // Func span on line 2.
        assert!(doc.lines[2].spans.iter().any(|s| {
            s.target == SpanTarget::Func(FuncId::new(0x2000))
                && &doc.lines[2].text[s.byte_range.clone()] == "renamedCallee"
        }));
        let before: Vec<_> = doc.lines[2].spans.clone();
        doc.downgrade_try_line(1, "  /* try 0 (pc+0x0..pc+0x10) */");
        assert_eq!(doc.lines[1].text, "  /* try 0 (pc+0x0..pc+0x10) */");
        assert!(doc.lines[1].spans.is_empty());
        // Following line's spans unchanged (Rule 24).
        assert_eq!(doc.lines[2].spans, before);
        assert_eq!(
            doc.lines_for_target(SpanTarget::Local(ValueId::new(4))),
            vec![0, 2]
        );
    }

    /// Plan v13 #1: DWARF `sub_...` calls (empty selector), 1-char
    /// selectors and switchable calls must all emit navigable spans,
    /// and overlapping spans are pruned by priority.
    #[test]
    fn dwarf_call_and_single_char_selector_emit_func_spans_without_overlap() {
        use fruitter_core::ids::ValueId;
        use fruitter_core::snapshot::{FunctionInfo, SnapshotModel};
        let mut mir = MirFunction {
            func_id: FuncId::new(0x1000),
            addr: 0x1000,
            name: "sample".into(),
            entry: BlockId::new(0),
            params: Vec::new(),
            blocks: BTreeMap::new(),
            instructions: Vec::new(),
            value_info: BTreeMap::new(),
            owner_class_id: None,
            this_value: None,
            opaque_count: 0,
            unresolved_reg_count: 0,
        };
        let mk = |id: usize, op: MirOp, def: Option<u64>, uses: Vec<u64>| MirInstr {
            id,
            addr: Some(0x1000 + id as u64 * 4),
            op,
            def: def.map(ValueId::new),
            uses: uses.into_iter().map(ValueId::new).collect(),
            ty: DartType::bottom(),
            repr: Representation::Unknown,
        };
        mir.instructions = vec![
            mk(0, MirOp::ConstInt { value: 41 }, Some(4), vec![]),
            mk(
                1,
                MirOp::CallStatic {
                    target: Some(FuncId::new(0x2000)),
                    selector: String::new(),
                    args: vec![ValueId::new(4)],
                },
                Some(5),
                vec![4],
            ),
            mk(
                2,
                MirOp::CallStatic {
                    target: Some(FuncId::new(0x3000)),
                    selector: "a".into(),
                    args: vec![ValueId::new(5)],
                },
                Some(6),
                vec![5],
            ),
            mk(
                3,
                MirOp::CallSwitchable {
                    receiver: Some(ValueId::new(5)),
                    selector: "dynThing".into(),
                    pool: None,
                    args_desc: None,
                    args: vec![],
                },
                Some(7),
                vec![5],
            ),
            mk(4, MirOp::Return(Some(ValueId::new(7))), None, vec![7]),
        ];
        let block = MirBlock {
            id: BlockId::new(0),
            phis: Vec::new(),
            instructions: mir.instructions.clone(),
            terminator: MirTerminator::Return,
        };
        mir.blocks.insert(BlockId::new(0), block);

        let mut model = SnapshotModel::default();
        let sub = FunctionInfo::new(0x2000);
        model.functions.insert(sub.id, sub);
        let one = FunctionInfo::new(0x3000);
        model.functions.insert(one.id, one);

        let overlay = NameOverlay::new();
        let ctx = EmitContext::new(&overlay);
        let text = "  final v5 = sub_2000(v4);\n  final v6 = a(v5);\n  final v7 = v5.dynThing();\n";
        let doc = build_document(text, &mir, Some(&model), None, &ctx);
        assert!(
            doc.lines[0].spans.iter().any(|s| {
                s.target == SpanTarget::Func(FuncId::new(0x2000))
                    && &doc.lines[0].text[s.byte_range.clone()] == "sub_2000"
            }),
            "DWARF sub_ span missing: {doc:?}"
        );
        assert!(
            doc.lines[1].spans.iter().any(|s| {
                s.target == SpanTarget::Func(FuncId::new(0x3000))
                    && &doc.lines[1].text[s.byte_range.clone()] == "a"
            }),
            "1-char selector span missing: {doc:?}"
        );
        assert!(
            doc.lines[2].spans.iter().any(|s| {
                s.target == SpanTarget::Selector("dynThing".to_owned())
                    && &doc.lines[2].text[s.byte_range.clone()] == "dynThing"
            }),
            "switchable selector span missing: {doc:?}"
        );
        for line in &doc.lines {
            for (i, a) in line.spans.iter().enumerate() {
                assert!(
                    a.byte_range.start < a.byte_range.end && a.byte_range.end <= line.text.len(),
                    "bad range {a:?} in {line:?}"
                );
                for b in line.spans.iter().skip(i + 1) {
                    assert!(
                        a.byte_range.end <= b.byte_range.start
                            || b.byte_range.end <= a.byte_range.start,
                        "overlapping spans {a:?} {b:?} in {line:?}"
                    );
                }
            }
        }

        // CLI-probe fallback: a line still printing anonymous `call(...)`
        // gets a Func span on the literal `call` token (per-instruction).
        let empty = EmitContext::default();
        let doc_call = build_document("  final v5 = call(v4);\n", &mir, Some(&model), None, &empty);
        assert!(
            doc_call.lines[0].spans.iter().any(|s| {
                s.target == SpanTarget::Func(FuncId::new(0x2000))
                    && &doc_call.lines[0].text[s.byte_range.clone()] == "call"
            }),
            "call(...) fallback span missing: {doc_call:?}"
        );

        // Priority prune: Func beats Local/Selector on the same range.
        let mut spans = vec![
            InteractiveSpan {
                byte_range: 0..3,
                target: SpanTarget::Local(ValueId::new(1)),
            },
            InteractiveSpan {
                byte_range: 1..2,
                target: SpanTarget::Selector("x".to_owned()),
            },
            InteractiveSpan {
                byte_range: 0..3,
                target: SpanTarget::Func(FuncId::new(0x2000)),
            },
        ];
        prune_overlapping_spans(&mut spans);
        assert_eq!(spans.len(), 1, "{spans:?}");
        assert_eq!(spans[0].target, SpanTarget::Func(FuncId::new(0x2000)));
    }

    /// Rule 25 regression (v12.2 #5): after renaming callee + local via
    /// the overlay, the annotated `HirDocument` must keep exact
    /// addr/instr_ids mapping on renamed lines, spans must slice the
    /// NEW names, a sink-level `try {` downgrade (by open_line_idx)
    /// must not disturb neighbouring lines, and the CLI `StringSink`
    /// rendering must stay byte-identical to `emit_hir_function_ex`.
    #[test]
    fn document_spans_survive_renames_and_try_downgrade() {
        let mir = sample_mir();
        let mut overlay = NameOverlay::new();
        overlay.set_local(FuncId::new(0x1000), ValueId::new(4), "answer");
        overlay.set_func(FuncId::new(0x2000), "renamedCallee");
        let ctx = EmitContext::new(&overlay);

        // Sink-level downgrade by line index (Rule 24 path), then doc build.
        let mut sink = AnnotatedDocSink::new();
        sink.push_str("/* 0x00001000 */ final answer = 41;\n");
        sink.push_str("  try {\n");
        sink.push_str("/* 0x00001004 */ final v5 = renamedCallee(answer);\n");
        let ok = sink.downgrade_line(0, 0, 1, "  try {\n", "  /* try 0 (pc+0x0..pc+0x10) */\n");
        assert!(ok, "annotated sink must retract by open_line_idx");
        let text = sink.finish();
        let doc = build_document(&text, &mir, None, None, &ctx);
        assert_eq!(doc.lines.len(), 3, "lines: {:?}", doc.lines);
        // Downgraded line: replacement only, no spans.
        assert_eq!(doc.lines[1].text, "  /* try 0 (pc+0x0..pc+0x10) */");
        assert!(doc.lines[1].spans.is_empty());
        // Renamed local line keeps exact mapping.
        assert_eq!(doc.lines[0].addr, Some(0x1000));
        assert!(doc.lines[0].instr_ids.contains(&0), "{:?}", doc.lines[0]);
        assert!(doc.lines[0].spans.iter().any(|s| {
            s.target == SpanTarget::Local(ValueId::new(4))
                && &doc.lines[0].text[s.byte_range.clone()] == "answer"
        }));
        // Lines after the downgrade keep addr + instr_ids + new-name spans.
        assert_eq!(doc.lines[2].addr, Some(0x1004), "{:?}", doc.lines[2]);
        assert!(doc.lines[2].instr_ids.contains(&1), "{:?}", doc.lines[2]);
        assert!(doc.lines[2].spans.iter().any(|s| {
            s.target == SpanTarget::Func(FuncId::new(0x2000))
                && &doc.lines[2].text[s.byte_range.clone()] == "renamedCallee"
        }));
        assert!(doc.lines[2].spans.iter().any(|s| {
            s.target == SpanTarget::Local(ValueId::new(4))
                && &doc.lines[2].text[s.byte_range.clone()] == "answer"
        }));

        // CLI zero-regression: StringSink/annotated rendering with an
        // empty context is byte-identical to the legacy entry point.
        let (cli_text, _, _) =
            crate::structurer::emit_hir_function_ex(&mir, None, None, None, None);
        let empty = EmitContext::default();
        let (doc_plain, _, _) =
            crate::structurer::emit_hir_function_annotated(&mir, None, None, None, None, &empty);
        assert_eq!(doc_plain.to_text(), cli_text);
        // Renamed annotated rendering carries the new names end-to-end.
        let (doc_renamed, _, _) =
            crate::structurer::emit_hir_function_annotated(&mir, None, None, None, None, &ctx);
        let renamed_text = doc_renamed.to_text();
        assert!(renamed_text.contains("renamedCallee"), "{renamed_text}");
        assert!(renamed_text.contains("answer"), "{renamed_text}");
    }

    /// Plan v14 #1f: `CallStatic { target: None }` emits a Selector
    /// span; `LoadPool` of a `FunctionRef`/`Closure` with `addr != 0`
    /// emits a navigable Func span on the printed name.
    #[test]
    fn call_static_without_target_and_pool_funcref_emit_navigable_spans() {
        use fruitter_core::ids::PoolIdx;
        use fruitter_core::snapshot::{FunctionInfo, PoolEntry, SnapshotModel};
        let mut mir = MirFunction {
            func_id: FuncId::new(0x1000),
            addr: 0x1000,
            name: "sample".into(),
            entry: BlockId::new(0),
            params: Vec::new(),
            blocks: BTreeMap::new(),
            instructions: Vec::new(),
            value_info: BTreeMap::new(),
            owner_class_id: None,
            this_value: None,
            opaque_count: 0,
            unresolved_reg_count: 0,
        };
        let mk = |id: usize, op: MirOp, def: Option<u64>, uses: Vec<u64>| MirInstr {
            id,
            addr: Some(0x1000 + id as u64 * 4),
            op,
            def: def.map(ValueId::new),
            uses: uses.into_iter().map(ValueId::new).collect(),
            ty: DartType::bottom(),
            repr: Representation::Unknown,
        };
        mir.instructions = vec![
            mk(
                0,
                MirOp::CallStatic {
                    target: None,
                    selector: "unknownTarget".into(),
                    args: vec![],
                },
                Some(1),
                vec![],
            ),
            mk(
                1,
                MirOp::LoadPool {
                    pool: PoolIdx::new(0x20),
                    note: String::new(),
                },
                Some(2),
                vec![],
            ),
            mk(
                2,
                MirOp::LoadPool {
                    pool: PoolIdx::new(0x30),
                    note: String::new(),
                },
                Some(3),
                vec![],
            ),
            mk(3, MirOp::Return(Some(ValueId::new(3))), None, vec![3]),
        ];
        let block = MirBlock {
            id: BlockId::new(0),
            phis: Vec::new(),
            instructions: mir.instructions.clone(),
            terminator: MirTerminator::Return,
        };
        mir.blocks.insert(BlockId::new(0), block);

        let mut model = SnapshotModel::default();
        let callee = FunctionInfo::new(0x2000);
        model.functions.insert(callee.id, callee);
        let closure_fn = FunctionInfo::new(0x3000);
        model.functions.insert(closure_fn.id, closure_fn);
        model.pool.insert(
            PoolIdx::new(0x20),
            PoolEntry::FunctionRef {
                name: "poolCallee".into(),
                addr: 0x2000,
            },
        );
        model.pool.insert(
            PoolIdx::new(0x30),
            PoolEntry::Closure {
                addr: 0x3000,
                owner: "closureOwner".into(),
            },
        );

        let ctx = EmitContext::default();
        // Mirrors the real linear emitter output for pool loads
        // (`/*function <name>*/ null` / `/*closure <owner>*/ null`).
        let text = "  final v1 = unknownTarget();\n  final v2 = /*function poolCallee*/ null;\n  final v3 = /*closure closureOwner*/ null;\n";
        let doc = build_document(text, &mir, Some(&model), None, &ctx);
        assert!(
            doc.lines[0].spans.iter().any(|s| {
                s.target == SpanTarget::Selector("unknownTarget".to_owned())
                    && &doc.lines[0].text[s.byte_range.clone()] == "unknownTarget"
            }),
            "target-less CallStatic must emit Selector span: {:?}",
            doc.lines[0].spans
        );
        assert!(
            doc.lines[1].spans.iter().any(|s| {
                s.target == SpanTarget::Func(FuncId::new(0x2000))
                    && &doc.lines[1].text[s.byte_range.clone()] == "poolCallee"
            }),
            "FunctionRef pool load must emit Func span: {:?}",
            doc.lines[1].spans
        );
        assert!(
            doc.lines[2].spans.iter().any(|s| {
                s.target == SpanTarget::Func(FuncId::new(0x3000))
                    && &doc.lines[2].text[s.byte_range.clone()] == "closureOwner"
            }),
            "Closure pool load must emit Func span: {:?}",
            doc.lines[2].spans
        );
    }

    #[test]
    fn find_word_handles_multibyte_utf8_without_panic() {
        // `ị` is 3 bytes in UTF-8; slicing `&text[i..i + needle.len()]` at a
        // non-char boundary used to panic on real Dart strings containing
        // Vietnamese text or U+FFFD.
        let text = "final s = 'T\u{1ecb}ch \u{fffd} verify';";
        assert_eq!(
            find_word(text, "verify", 0).map(|r| &text[r]),
            Some("verify")
        );
        assert!(find_word(text, "missing", 0).is_none());
        for i in 0..=text.len() {
            let _ = find_word(text, "verify", i);
            let _ = find_word(text, "T", i);
        }
        let only_multibyte = "\u{1ecb}\u{1ecb}\u{fffd}";
        assert!(find_word(only_multibyte, "abc", 0).is_none());
    }

    /// Follow-up: call-like non-calls must be tagged as `Op` (explanatory
    /// tooltip, never call xrefs), while binary arithmetic stays plain;
    /// offset-only field references (`field_0x8` with unknown receiver
    /// class) still emit a navigable `Field(None, offset)` span.
    #[test]
    fn call_like_ops_and_unknown_class_fields_emit_spans() {
        use fruitter_core::ids::ValueId;
        use fruitter_core::mir::{MirArg, MirBlock, MirFunction, MirInstr, MirOp, MirTerminator};
        use fruitter_core::types::{DartType, Representation};
        let mut mir = MirFunction {
            func_id: FuncId::new(0x1000),
            addr: 0x1000,
            name: "sample".into(),
            entry: BlockId::new(0),
            params: Vec::new(),
            blocks: BTreeMap::new(),
            instructions: Vec::new(),
            value_info: BTreeMap::new(),
            owner_class_id: None,
            this_value: None,
            opaque_count: 0,
            unresolved_reg_count: 0,
        };
        let mk = |id: usize, op: MirOp, def: Option<u64>, uses: Vec<u64>| MirInstr {
            id,
            addr: Some(0x1000 + id as u64 * 4),
            op,
            def: def.map(ValueId::new),
            uses: uses.into_iter().map(ValueId::new).collect(),
            ty: DartType::bottom(),
            repr: Representation::Unknown,
        };
        mir.instructions = vec![
            mk(0, MirOp::ConstInt { value: 8 }, Some(6), vec![]),
            mk(
                1,
                MirOp::LoadField {
                    base: ValueId::new(6),
                    offset: 8,
                },
                Some(7),
                vec![6],
            ),
            mk(
                2,
                MirOp::Arithmetic {
                    op: "sbfiz".into(),
                    args: vec![MirArg::Val(ValueId::new(7)), MirArg::Imm(1)],
                },
                Some(8),
                vec![7],
            ),
            mk(
                3,
                MirOp::Arithmetic {
                    op: "add".into(),
                    args: vec![MirArg::Val(ValueId::new(8)), MirArg::Imm(1)],
                },
                Some(9),
                vec![8],
            ),
            mk(4, MirOp::SmiTag(ValueId::new(8)), Some(10), vec![8]),
            mk(5, MirOp::Return(Some(ValueId::new(10))), None, vec![10]),
        ];
        let block = MirBlock {
            id: BlockId::new(0),
            phis: Vec::new(),
            instructions: mir.instructions.clone(),
            terminator: MirTerminator::Return,
        };
        mir.blocks.insert(BlockId::new(0), block);
        let ctx = EmitContext::default();
        let text = "  final v7 = v6.field_0x8;\n  final v8 = sbfiz(v7, 1); // ty=int\n  final v9 = v8 + 1;\n  final v10 = smiTag(v8);\n";
        let doc = build_document(text, &mir, None, None, &ctx);

        assert!(
            doc.lines[0].spans.iter().any(|s| {
                s.target == SpanTarget::Field(None, 8)
                    && &doc.lines[0].text[s.byte_range.clone()] == "field_0x8"
            }),
            "unknown-class field token must be navigable: {:?}",
            doc.lines[0].spans
        );
        assert!(
            doc.lines[1].spans.iter().any(|s| {
                s.target == SpanTarget::Op("sbfiz".to_owned())
                    && &doc.lines[1].text[s.byte_range.clone()] == "sbfiz"
            }),
            "sbfiz must emit an explanatory Op span: {:?}",
            doc.lines[1].spans
        );
        assert!(
            !doc.lines[2]
                .spans
                .iter()
                .any(|s| s.target == SpanTarget::Op("add".to_owned())),
            "binary `+` must not be tagged as a call-like op: {:?}",
            doc.lines[2].spans
        );
        assert!(
            doc.lines[3].spans.iter().any(|s| {
                s.target == SpanTarget::Op("smiTag".to_owned())
                    && &doc.lines[3].text[s.byte_range.clone()] == "smiTag"
            }),
            "pseudo-op smiTag must emit an Op span: {:?}",
            doc.lines[3].spans
        );
    }
}
