//! Real HIR structurer over block-structured MIR (Phase E):
//! post-dominator `if/else` diamonds, natural-loop `while`, safe single-use
//! expression inlining, and explicit `goto` fallback only for irregular
//! regions. Reports structured vs fallback instruction coverage.

use crate::doc::HirSink;
use fruitter_core::ids::{BlockId, ValueId};
use fruitter_core::mir::{MirFunction, MirOp, MirTerminator};
use fruitter_core::snapshot::SnapshotModel;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Default)]
pub struct HirStats {
    pub structured_instructions: usize,
    pub total_instructions: usize,
}

impl HirStats {
    pub fn ratio(&self) -> f64 {
        if self.total_instructions == 0 {
            0.0
        } else {
            self.structured_instructions as f64 / self.total_instructions as f64
        }
    }
}

fn succs(
    mir: &MirFunction,
    blocks: &BTreeMap<BlockId, fruitter_core::mir::MirBlock>,
    b: BlockId,
) -> Vec<BlockId> {
    let _ = mir;
    match blocks.get(&b).map(|x| &x.terminator) {
        Some(MirTerminator::Fallthrough(t)) => vec![*t],
        Some(MirTerminator::Branch {
            then, otherwise, ..
        }) => {
            if then == otherwise {
                vec![*then]
            } else {
                vec![*then, *otherwise]
            }
        }
        _ => vec![],
    }
}

/// Post-dominator sets by backward fixed point. Bitset internally
/// (same iteration order and fixed point as the old BTreeSet version);
/// sets are converted back at the end. Dominant cost on large
/// functions before this change.
pub fn post_dominators(mir: &MirFunction) -> BTreeMap<BlockId, BTreeSet<BlockId>> {
    let blocks = &mir.blocks;
    let all: Vec<BlockId> = blocks.keys().copied().collect();
    let n = all.len();
    if n == 0 {
        return BTreeMap::new();
    }
    let index: BTreeMap<BlockId, usize> = all.iter().enumerate().map(|(i, b)| (*b, i)).collect();
    let words = n.div_ceil(64);
    let succ_idx: Vec<Vec<usize>> = all
        .iter()
        .map(|b| {
            succs(mir, blocks, *b)
                .iter()
                .filter_map(|s| index.get(s).copied())
                .collect()
        })
        .collect();
    let mut post: Vec<Vec<u64>> = vec![vec![0u64; words]; n];
    for i in 0..n {
        if succ_idx[i].is_empty() {
            post[i][i / 64] |= 1u64 << (i % 64);
        } else {
            for (w, word) in post[i].iter_mut().enumerate() {
                let remaining = n - w * 64;
                *word = if remaining >= 64 {
                    u64::MAX
                } else {
                    (1u64 << remaining) - 1
                };
            }
        }
    }
    // Reverse layout order so successor sets are usually fresh.
    let mut changed = true;
    while changed {
        changed = false;
        for i in (0..n).rev() {
            if succ_idx[i].is_empty() {
                continue;
            }
            let mut next = vec![0u64; words];
            let mut first = true;
            for &s in &succ_idx[i] {
                if first {
                    next = post[s].clone();
                    first = false;
                } else {
                    for w in 0..words {
                        next[w] &= post[s][w];
                    }
                }
            }
            next[i / 64] |= 1u64 << (i % 64);
            if next != post[i] {
                post[i] = next;
                changed = true;
            }
        }
    }
    let mut out = BTreeMap::new();
    for (i, b) in all.iter().enumerate() {
        let mut set = BTreeSet::new();
        for (j, other) in all.iter().enumerate() {
            if post[i][j / 64] >> (j % 64) & 1 == 1 {
                set.insert(*other);
            }
        }
        out.insert(*b, set);
    }
    out
}

/// Debug counters for structurer fallback reasons (env-gated print in audit).
pub static DBG_FALLTHROUGH_VISITED: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
pub static DBG_IPDOM_NONE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
pub static DBG_BOTH_VISITED: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
pub static DBG_EARLY_EXIT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
pub static DBG_WHILE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
pub static DBG_DIAMOND: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
pub static DBG_STOP_BRANCH: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
pub static DBG_EMPTY_BRANCH: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
pub static DBG_TAIL_BLOCKS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
pub static DBG_SCALE_GUARD: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
pub static DBG_SCALE_GUARD_INSTRS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

pub fn debug_counter_summary() -> String {
    use std::sync::atomic::Ordering::Relaxed;
    format!(
        "fallthrough_visited={} ipdom_none={} both_visited={} early_exit={} while={} diamond={} stop_branch={} empty_branch={} tail_blocks={} scale_guard_funcs={} scale_guard_instrs={}",
        DBG_FALLTHROUGH_VISITED.load(Relaxed),
        DBG_IPDOM_NONE.load(Relaxed),
        DBG_BOTH_VISITED.load(Relaxed),
        DBG_EARLY_EXIT.load(Relaxed),
        DBG_WHILE.load(Relaxed),
        DBG_DIAMOND.load(Relaxed),
        DBG_STOP_BRANCH.load(Relaxed),
        DBG_EMPTY_BRANCH.load(Relaxed),
        DBG_TAIL_BLOCKS.load(Relaxed),
        DBG_SCALE_GUARD.load(Relaxed),
        DBG_SCALE_GUARD_INSTRS.load(Relaxed),
    )
}

/// Functions with more blocks than this fall back to the linear emitter
/// instead of risking quadratic structuring blow-up (Phase F scale guard).
pub const MAX_STRUCTURER_BLOCKS: usize = 1500;

/// Build the immediate-post-dominator map ONCE from a post-dominator set
/// (Rule 8: never recompute post_dominators per block).
pub fn build_ipdom_map(
    post: &BTreeMap<BlockId, BTreeSet<BlockId>>,
    blocks: &BTreeSet<BlockId>,
) -> BTreeMap<BlockId, Option<BlockId>> {
    let mut map = BTreeMap::new();
    for b in blocks {
        let ip = post.get(b).and_then(|set| {
            set.iter()
                .copied()
                .filter(|x| x != b)
                .max_by_key(|x| post.get(x).map_or(0, BTreeSet::len))
        });
        map.insert(*b, ip);
    }
    map
}

/// Natural loops: (header, members, exits) for each back edge.
pub fn natural_loops(mir: &MirFunction) -> Vec<(BlockId, BTreeSet<BlockId>, BTreeSet<BlockId>)> {
    let cfg = mir.cfg();
    let dom = cfg.dominators();
    let mut loops: Vec<(BlockId, BTreeSet<BlockId>, BTreeSet<BlockId>)> = Vec::new();
    for b in mir.blocks.keys() {
        for s in succs(mir, &mir.blocks, *b) {
            // Back edge b -> s iff s dominates b.
            if dom.get(b).is_some_and(|d| d.contains(&s)) {
                let mut members: BTreeSet<BlockId> = BTreeSet::from([s, *b]);
                let mut stack = vec![*b];
                while let Some(n) = stack.pop() {
                    for p in cfg
                        .blocks
                        .get(&n)
                        .map(|x| x.preds.iter().copied().collect::<Vec<_>>())
                        .unwrap_or_default()
                    {
                        if p != s && members.insert(p) {
                            stack.push(p);
                        }
                    }
                }
                let mut exits = BTreeSet::new();
                for m in &members {
                    for t in succs(mir, &mir.blocks, *m) {
                        if !members.contains(&t) {
                            exits.insert(t);
                        }
                    }
                }
                loops.push((s, members, exits));
            }
        }
    }
    loops.sort_by_key(|(h, _, _)| *h);
    loops.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1);
    loops
}

/// Render a `BranchCond` (Phase O.3) to Dart text; `None` for Unknown.
fn render_cond(
    cond: &fruitter_core::mir::BranchCond,
    expr_of: &dyn Fn(u64) -> String,
) -> Option<String> {
    use fruitter_core::mir::{BranchCond, MirArg};
    let arg = |a: &MirArg| crate::linear_dart::mir_arg_text(a, expr_of);
    Some(match cond {
        BranchCond::Unknown(_) => return None,
        BranchCond::Cmp { kind, lhs, rhs } => {
            format!("{} {} {}", arg(lhs), kind.glyph(), arg(rhs))
        }
        BranchCond::Zero(v) => format!("{} == 0", arg(v)),
        BranchCond::NonZero(v) => format!("{} != 0", arg(v)),
        BranchCond::BitZero { val, bit } => {
            let mask: u64 = if *bit < 64 { 1u64 << bit } else { 0 };
            format!("({} & {mask}) == 0", arg(val))
        }
        BranchCond::BitNonZero { val, bit } => {
            let mask: u64 = if *bit < 64 { 1u64 << bit } else { 0 };
            format!("({} & {mask}) != 0", arg(val))
        }
    })
}

fn cond_text(
    block: &fruitter_core::mir::MirBlock,
    kind: &MirTerminator,
    expr_of: &dyn Fn(u64) -> String,
) -> String {
    if let MirTerminator::Branch { cond, .. } = kind
        && let Some(s) = render_cond(cond, expr_of)
    {
        return s;
    }
    // Legacy fallback for Unknown conditions: last Compare in the block.
    let mut cmp: Option<(ValueId, ValueId)> = None;
    for ins in &block.instructions {
        if let MirOp::Compare { lhs, rhs } = &ins.op {
            cmp = Some((*lhs, *rhs));
        }
    }
    match cmp {
        Some((l, r)) => format!("{} != {}", expr_of(l.get()), expr_of(r.get())),
        None => {
            // No recoverable operands (e.g. flags set by a preceding call):
            // name the raw flags instead of fabricating `true`.
            let mut k = "?".to_owned();
            for ins in &block.instructions {
                if let MirOp::Branch { kind, .. } = &ins.op {
                    k = kind.clone();
                }
            }
            format!("/*cond:{k}*/ flags")
        }
    }
}

/// Condition text for a specific edge: `cond` itself when the edge is the
/// `then` successor, its exact negation otherwise (Phase Q polarity).
fn edge_cond_text(
    block: &fruitter_core::mir::MirBlock,
    term: &MirTerminator,
    edge_is_then: bool,
    expr_of: &dyn Fn(u64) -> String,
) -> String {
    if let MirTerminator::Branch { cond, .. } = term {
        let effective = if edge_is_then {
            cond.clone()
        } else {
            cond.negate()
        };
        if let Some(s) = render_cond(&effective, expr_of) {
            return s;
        }
    }
    cond_text(block, term, expr_of)
}

/// An open `try {` brace plus the structural depth (emit `indent`) of the
/// block that opened it. A try may only be closed at its own depth (or by
/// `close_tries_deeper_than` just before the enclosing construct closes);
/// closing a parent-scope try inside an `if`/`while` arm is what produced
/// the invalid `if (...) { } catch (e, st) { ... } else if` shapes.
#[derive(Clone)]
struct TryOpen {
    range: fruitter_core::snapshot::TryRange,
    scope_depth: usize,
    /// Byte offset in the emission buffer where this try's
    /// `{pad}try {\n` line was printed (Plan v11, Rule 20). `0` while the
    /// try is still pending (brace not yet flushed). The recorded span
    /// lets a try that ends up with no catch body be *retracted in
    /// place* to a `/* try N (...) */` comment instead of emitting an
    /// invalid bare `try { ... } /* catch (e, st) */` block.
    open_pos: usize,
    /// Byte length of the printed `{pad}try {\n` line (`0` while pending).
    open_len: usize,
    /// Exact pad prefix of the printed opening line, so the retraction
    /// comment keeps the original indentation.
    open_pad: String,
    /// Line index of the printed opening line within the emission buffer
    /// (Plan v12, Rule 24): lets line-indexed sinks retract this exact
    /// line without shifting byte offsets on any other line.
    open_line_idx: usize,
}

fn is_emittable_op(op: &MirOp) -> bool {
    !matches!(
        op,
        MirOp::Nop | MirOp::Phi { .. } | MirOp::Branch { .. } | MirOp::Compare { .. }
    )
}

/// Does buffered emission text contain at least one executable statement
/// line (not just braces, labels, gotos or comments)?
fn text_has_executable(text: &str) -> bool {
    text.lines().any(|line| {
        let t = line.trim();
        !t.is_empty()
            && !t.starts_with('}')
            && !t.starts_with("goto ")
            && !t.starts_with("/*")
            && !t.starts_with("//")
            && !(t.starts_with("L_") && t.ends_with(':'))
    })
}

struct Emitter<'a> {
    mir: &'a MirFunction,
    model: Option<&'a SnapshotModel>,
    fields: Option<&'a BTreeMap<String, fruitter_core::provenance::AnnotatedName>>,
    ipdom: BTreeMap<BlockId, Option<BlockId>>,
    loops: Vec<(BlockId, BTreeSet<BlockId>, BTreeSet<BlockId>)>,
    visited: BTreeSet<BlockId>,
    stats: HirStats,
    use_counts: BTreeMap<ValueId, usize>,
    /// Values whose declaration line has actually been emitted so far.
    declared: BTreeSet<ValueId>,
    /// Enclosing loops as (header, exit) for break/continue emission.
    loop_stack: Vec<(BlockId, BlockId)>,
    /// MIR instruction ids that contain a handler entry pc (Phase P/Q).
    /// Handler pcs land mid-statement-window in optimized code, so each
    /// handler is matched to the instruction with the greatest addr <= pc.
    catch_instr_ids: BTreeSet<usize>,
    /// Handler-entry instruction id -> try_index whose handler starts
    /// there (Phase V): lets the emitter close `try {` and open
    /// `} catch (e, st) {` before the handler's first instruction even
    /// when the handler lands mid-block.
    catch_try_for_instr: BTreeMap<usize, Vec<i32>>,
    /// ValueId -> flat instruction index for O(1) receiver-class chain
    /// walks in `format_instr` (see `linear_dart::def_index`).
    def_index: BTreeMap<ValueId, usize>,
    /// Try ranges from PcDescriptors (Phase Q): brace-wrapped `try {}`
    /// emission for ranges with a resolvable handler block; comment
    /// markers otherwise.
    try_ranges: Vec<fruitter_core::snapshot::TryRange>,
    try_started: BTreeSet<i32>,
    /// Currently open try ranges (stack, innermost last).
    open_tries: Vec<TryOpen>,
    /// Tries logically entered but whose `try {` brace has not been
    /// printed yet: flushed just before the first actually-emitted line
    /// inside the range, dropped silently if the range ends first
    /// (empty try bodies — e.g. all inlined — never print a brace).
    pending_tries: Vec<TryOpen>,
    /// Try indices allowed to emit real `try {` braces (Plan v10 Phase Y):
    /// ranges with a resolvable handler that has an executable body, a
    /// non-empty try body, and no handler block that is a direct branch
    /// successor of an in-range branch block. Everything else is
    /// downgraded to comment markers (`/* try N ... */`, `/* catch */`).
    brace_try_ok: BTreeSet<i32>,
    /// try_index -> handler block id.
    handler_blocks: BTreeMap<i32, BlockId>,
    /// Block after whose instructions a pending catch close is emitted
    /// (handler reached by fallthrough).
    catch_close_after: Option<BlockId>,
    /// `open_tries.len()` when the pending catch (above) was opened:
    /// tries above this mark were opened inside the catch body and must
    /// be closed before the catch's own closing brace.
    catch_close_mark: usize,
    /// Stack floor while emitting a handler region: tries below this
    /// index were opened before the catch being emitted and must not be
    /// popped by close paths inside the region (their own catch clauses
    /// are emitted later, at their own level — e.g. shared handlers).
    try_floor: usize,
    /// Textual-depth bonus while emitting an else-chain condition
    /// block: those blocks are emitted at the parent indent but sit
    /// textually inside the previous arm's brace (depth +1).
    depth_bonus: usize,
    /// Plan v12 GUI overlay context; `None` on the CLI path (Rule 21 —
    /// every use is gated so CLI bytes are unchanged).
    emit_ctx: Option<&'a crate::doc::EmitContext<'a>>,
}

impl<'a> Emitter<'a> {
    fn block_instr_count(&self, b: BlockId) -> usize {
        self.mir
            .blocks
            .get(&b)
            .map(|x| x.instructions.len())
            .unwrap_or(0)
    }

    fn try_ranges_touch(&self, b: BlockId) -> bool {
        if self.try_ranges.is_empty() && self.handler_blocks.is_empty() {
            return false;
        }
        if self.handler_blocks.values().any(|&h| h == b) {
            return true;
        }
        let Some(block) = self.mir.blocks.get(&b) else {
            return false;
        };
        if block
            .instructions
            .iter()
            .any(|ins| self.catch_instr_ids.contains(&ins.id))
        {
            return true;
        }
        let base = self.mir.addr;
        for ins in &block.instructions {
            let Some(addr) = ins.addr else { continue };
            let off = addr.saturating_sub(base);
            if self
                .try_ranges
                .iter()
                .any(|r| off >= r.start_pc_offset && off <= r.end_pc_offset)
            {
                return true;
            }
        }
        false
    }

    /// Safe single-use inlining map for one block: value -> instr index in
    /// block, only if the def is pure, used exactly once overall, used in
    /// this block after the def, and no call/store intervenes.
    fn inline_map(&self, block: &fruitter_core::mir::MirBlock) -> BTreeMap<ValueId, usize> {
        // Single-pass use index + blocked-prefix counts (Phase W): the
        // previous per-def full-block scan was O(k^2) on huge blocks
        // (one dump function took >1000s in emit alone).
        let mut use_info: BTreeMap<ValueId, (usize, usize)> = BTreeMap::new();
        for (j, other) in block.instructions.iter().enumerate() {
            for u in &other.uses {
                let e = use_info.entry(*u).or_insert((0, j));
                e.0 += 1;
                e.1 = j;
            }
        }
        let is_blocking = |op: &MirOp| {
            matches!(
                op,
                MirOp::CallSwitchable { .. }
                    | MirOp::CallStatic { .. }
                    | MirOp::CallDispatchTable { .. }
                    | MirOp::CallClosure { .. }
                    | MirOp::StoreField { .. }
                    | MirOp::ArrayStore { .. }
                    | MirOp::StoreStaticField { .. }
                    | MirOp::LocalStore { .. }
            )
        };
        let mut blocked_prefix: Vec<usize> = Vec::with_capacity(block.instructions.len() + 1);
        blocked_prefix.push(0);
        for ins in &block.instructions {
            let prev = *blocked_prefix.last().unwrap_or(&0);
            blocked_prefix.push(prev + usize::from(is_blocking(&ins.op)));
        }
        let mut out = BTreeMap::new();
        for (i, ins) in block.instructions.iter().enumerate() {
            let Some(d) = ins.def else { continue };
            if self.use_counts.get(&d).copied().unwrap_or(0) != 1 {
                continue;
            }
            if !is_pure(&ins.op) {
                continue;
            }
            // Find the sole use; it must be in this block, later.
            let Some(&(cnt, j)) = use_info.get(&d) else {
                continue;
            };
            if cnt != 1 || j <= i {
                continue;
            }
            // Any blocking op strictly between def (i) and use (j)?
            if blocked_prefix[j] - blocked_prefix[i + 1] == 0 {
                out.insert(d, i);
            }
        }
        out
    }

    /// A candidate def may really be inlined only if every operand it
    /// (transitively) references is already declared in the output or is
    /// itself effectively inlinable. This prevents the depth-cap dangling
    /// reference class (measured on Immich: v18 used plain inside an
    /// inlined chain while its declaration was skipped).
    fn can_inline(
        &self,
        block: &fruitter_core::mir::MirBlock,
        inline: &BTreeMap<ValueId, usize>,
        id: ValueId,
        depth: usize,
        cache: &mut BTreeMap<ValueId, usize>,
    ) -> bool {
        if depth > 8 {
            return false;
        }
        // Memoized successes carry the deepest depth they were proven at:
        // reuse only at shallower-or-equal depth (at least as much budget).
        if cache.get(&id).is_some_and(|&proven_at| proven_at >= depth) {
            return true;
        }
        let Some(&idx) = inline.get(&id) else {
            return false;
        };
        let Some(ins) = block.instructions.get(idx) else {
            return false;
        };
        let ok = ins.uses.iter().all(|u| {
            self.declared.contains(u) || self.can_inline(block, inline, *u, depth + 1, cache)
        });
        if ok {
            let e = cache.entry(id).or_insert(0);
            *e = (*e).max(depth);
        }
        ok
    }

    fn effective_inline(
        &self,
        block: &fruitter_core::mir::MirBlock,
        inline: &BTreeMap<ValueId, usize>,
    ) -> BTreeSet<ValueId> {
        let mut cache: BTreeMap<ValueId, usize> = BTreeMap::new();
        inline
            .keys()
            .copied()
            // Plan v12: a user-renamed local must keep its declaration
            // line (renaming an inlined-away value would dangle).
            .filter(|d| !self.is_local_renamed(*d))
            .filter(|d| self.can_inline(block, inline, *d, 0, &mut cache))
            .collect()
    }

    fn is_local_renamed(&self, id: ValueId) -> bool {
        self.emit_ctx
            .and_then(|c| c.overlay)
            .is_some_and(|o| o.local_name(self.mir.func_id, id).is_some())
    }

    /// Display name for a value: overlay local rename, else `v<id>`.
    fn var_name(&self, id: ValueId) -> String {
        self.emit_ctx
            .and_then(|c| c.local_display(self.mir.func_id, id))
            .unwrap_or_else(|| format!("v{}", id.get()))
    }

    fn expr_for(
        &self,
        block: &fruitter_core::mir::MirBlock,
        inline: &BTreeMap<ValueId, usize>,
        effective: &BTreeSet<ValueId>,
        id: ValueId,
        depth: usize,
    ) -> String {
        // Plan v12: overlay-renamed locals render by their user name at
        // declaration, inline uses, branch conditions and phi edges alike
        // (all of those funnel through `expr_for`-style closures).
        if let Some(name) = self
            .emit_ctx
            .and_then(|c| c.local_display(self.mir.func_id, id))
        {
            return name;
        }
        if depth > 8 {
            return format!("v{}", id.get());
        }
        if effective.contains(&id)
            && let Some(&idx) = inline.get(&id)
            && let Some(ins) = block.instructions.get(idx)
            && let Some(expr) = pure_expr(ins, &|u| {
                self.expr_for(block, inline, effective, u, depth + 1)
            })
        {
            return format!("({expr})");
        }
        format!("v{}", id.get())
    }

    /// Emit phi-to-var assignments for `target` on the edge from `pred`
    /// (Phase Q: phis become mutable vars assigned at each predecessor edge
    /// instead of raw `phi(...)` text in structured regions).
    fn emit_phi_assignments<S: HirSink>(
        &mut self,
        target: BlockId,
        pred: BlockId,
        indent: usize,
        out: &mut S,
    ) {
        let pad = "  ".repeat(indent + 1);
        let Some(block) = self.mir.blocks.get(&target) else {
            return;
        };
        for phi in &block.phis {
            if let Some((_, val)) = phi.incoming.iter().find(|(p, _)| *p == pred) {
                out.push_str(&format!(
                    "{pad}{} = {};\n",
                    self.var_name(phi.def),
                    self.var_name(*val)
                ));
                self.declared.insert(phi.def);
            }
        }
    }

    fn emit_block_instrs<S: HirSink>(
        &mut self,
        b: BlockId,
        indent: usize,
        out: &mut S,
        from_idx: usize,
    ) {
        let Some(block) = self.mir.blocks.get(&b) else {
            return;
        };
        let inline = self.inline_map(block);
        let inlined_defs = self.effective_inline(block, &inline);
        let pad = "  ".repeat(indent + 1);
        let block_clone = block.clone();
        for (i, ins) in block_clone.instructions.iter().enumerate() {
            if i < from_idx {
                continue;
            }
            // Try-range marker (before the expr_of closure borrows self):
            // first emitted instruction inside each PcDescriptors range.
            let mut try_markers: Vec<String> = Vec::new();
            if let Some(addr) = ins.addr {
                let offset = addr.saturating_sub(self.mir.addr);
                // Pending tries whose range already ended without an
                // emitted line are dropped (empty try body).
                self.pending_tries
                    .retain(|t| offset < t.range.end_pc_offset);
                for r in &self.try_ranges {
                    if offset >= r.start_pc_offset
                        && offset < r.end_pc_offset
                        && self.try_started.insert(r.try_index)
                    {
                        if self.handler_blocks.contains_key(&r.try_index)
                            && self.brace_try_ok.contains(&r.try_index)
                        {
                            // Defer the printed brace: it is flushed by
                            // the first emitted line inside the range
                            // (see flush_pending_tries).
                            self.pending_tries.push(TryOpen {
                                range: r.clone(),
                                scope_depth: indent,
                                open_pos: 0,
                                open_len: 0,
                                open_pad: String::new(),
                                open_line_idx: 0,
                            });
                        } else {
                            try_markers.push(format!(
                                "{pad}/* try {} (pc+{:#x}..pc+{:#x}) */\n",
                                r.try_index, r.start_pc_offset, r.end_pc_offset
                            ));
                        }
                    }
                }
            }
            let _ = i;
            for m in &try_markers {
                out.push_str(m);
            }
            // Phase V (Rule 13b): a handler entry landing mid-block while
            // its try is still the innermost open try must close the try
            // BEFORE the handler's first instruction and open the catch
            // here; the catch brace is then closed after this block
            // (`catch_close_after`). Previously the handler body was
            // emitted inside `try { ... }` and an empty
            // `} catch (e, st) { /* handler */ }` placeholder was tacked
            // on at the block's Return / function end.
            let mut catch_opened_here = false;
            if let Some(tidxs) = self.catch_try_for_instr.get(&ins.id).cloned()
                && let Some(pos) = self
                    .open_tries
                    .iter()
                    .rposition(|t| tidxs.contains(&t.range.try_index))
                && pos >= self.try_floor
                && self.open_tries[pos].scope_depth == indent
            {
                // Intervening tries (opened after the target try, e.g.
                // nested async ranges whose handler blocks interleave
                // in layout order) close first, with their real handler
                // regions when resolvable. Any downgraded marker is
                // deferred until after `target_try` closes so it never
                // lands inside the still-open `target_try {` brace.
                let mut deferred_markers: Vec<String> = Vec::new();
                while self.open_tries.len() > pos + 1 {
                    let inner = self.open_tries.pop().expect("len > pos+1");
                    let mut hstop = BTreeSet::new();
                    hstop.insert(b);
                    if let Some(h) = self.handler_blocks.get(&inner.range.try_index).copied()
                        && let Some(join) = self.ipdom.get(&h).copied().flatten()
                        && join != h
                    {
                        hstop.insert(join);
                    }
                    let h = self.handler_blocks.get(&inner.range.try_index).copied();
                    let can_emit_inline =
                        h.is_some_and(|hb| !self.visited.contains(&hb) && !hstop.contains(&hb));
                    if can_emit_inline {
                        self.emit_catch_for_try(&inner, indent, &hstop, out);
                    } else {
                        let expected = format!("{}try {{\n", inner.open_pad);
                        let replacement = format!(
                            "{}/* try {} (pc+{:#x}..pc+{:#x}) */\n",
                            inner.open_pad,
                            inner.range.try_index,
                            inner.range.start_pc_offset,
                            inner.range.end_pc_offset
                        );
                        let _ = out.downgrade_line(
                            inner.open_pos,
                            inner.open_len,
                            inner.open_line_idx,
                            &expected,
                            &replacement,
                        );
                        deferred_markers.push(format!("{pad}/* outer-try handler entry */\n"));
                    }
                }
                let target_try = self.open_tries.pop().expect("pos < len");
                // Only open a catch brace when the rest of this block
                // actually emits a statement; otherwise retract the
                // already-printed `try {` line to a comment marker
                // (Rule 20: never a bare `try { ... } /* catch */`).
                if self.block_has_emittable_from(&block_clone, i, &inlined_defs) {
                    if self.catch_close_after == Some(b) {
                        let mark = self.catch_close_mark;
                        self.close_tries_above(mark, indent, out);
                        out.push_str(&format!("{pad}}}\n"));
                        self.catch_close_after = None;
                    }
                    out.push_str(&format!("{pad}}} catch (e, st) {{\n"));
                    for m in deferred_markers {
                        out.push_str(&m);
                    }
                    self.catch_close_after = Some(b);
                    self.catch_close_mark = self.open_tries.len();
                } else {
                    Self::downgrade_open_try_inner(
                        &target_try,
                        &pad,
                        !self.open_tries.is_empty(),
                        out,
                    );
                    for m in deferred_markers {
                        out.push_str(&m);
                    }
                }
                catch_opened_here = true;
            }
            // Exception-handler entry landing on this instruction
            // (handler pcs are mid-block in optimized code): mark the
            // catch point (try ranges come from PcDescriptors above).
            // Suppressed when the catch brace was just opened here or by
            // `close_ranges_before` for this block — the marker would be
            // redundant noise inside the catch.
            if !catch_opened_here
                && self.catch_close_after != Some(b)
                && self.catch_instr_ids.contains(&ins.id)
            {
                // Plan v11 Phase A.2: name the marker after the handler's
                // *owning* try(s), never by whether *some* try is open.
                // Only a handler whose owning try is not on `open_tries`
                // (a genuinely downgraded/outer try) may use the neutral
                // `/* outer-try handler entry */` wording. A handler
                // belonging to a try that is still open here keeps the
                // honest `/* catch (e, st) */` marker so Rule 13b
                // (CatchInsideTry) can report the trapped handler
                // instead of the wording hiding it.
                let owners = self.catch_try_for_instr.get(&ins.id).cloned();
                // Shared handler entries map to several tries. The
                // honest `/* catch */` wording is required only when
                // *every* owning try is still brace-open at this emit
                // depth (Phase V could have closed it here but the
                // floor/divergence prevented it — a genuinely trapped
                // handler). When an owner was downgraded to comments,
                // or is open only at an outer/inner structural depth
                // (deferred by design, e.g. immich 0xe3e538: try0 at
                // depth 0 while emitting an arm at indent 1), this
                // marker is that owner's residue and takes the outer
                // wording below.
                let belongs_to_open_try = owners.as_ref().is_some_and(|idxs| {
                    !idxs.is_empty()
                        && idxs.iter().all(|idx| {
                            self.open_tries
                                .iter()
                                .any(|t| t.range.try_index == *idx && t.scope_depth == indent)
                        })
                });
                if belongs_to_open_try {
                    out.push_str(&format!("{pad}/* catch (e, st) */\n"));
                } else if owners.is_some() {
                    // Owning try(s) known and none is open: this entry is
                    // the residue of a try already downgraded to comments.
                    out.push_str(&format!("{pad}/* outer-try handler entry */\n"));
                } else if matches!(self.open_tries.last(), Some(t) if t.scope_depth == indent) {
                    // No try-range owner is resolvable for this entry
                    // (handler known only from ExceptionHandlerEntry):
                    // it cannot belong to a brace-open try range, so the
                    // neutral outer wording is accurate here.
                    out.push_str(&format!("{pad}/* outer-try handler entry */\n"));
                } else {
                    out.push_str(&format!("{pad}/* catch (e, st) */\n"));
                }
            }
            // Single-use pure defs inlined into their use carry no line of
            // their own (try/catch markers above still take effect).
            if let Some(d) = ins.def
                && inlined_defs.contains(&d)
            {
                continue;
            }
            // Phis are rendered as edge assignments (see emit_phi_assignments),
            // never as raw `phi(...)` in structured output.
            if matches!(ins.op, MirOp::Phi { .. }) {
                continue;
            }
            // Plan v10 Phase Z.2: skip dead entry-param declarations
            // (`final v7 = x2;` with use_count == 0, never `this`) and
            // unused DispatchLoad placeholders. Uses are counted over
            // instr uses + branch conditions + phi incoming, so a
            // skipped value cannot be referenced by later text.
            if let Some(d) = ins.def
                && self.use_counts.get(&d).copied().unwrap_or(0) == 0
                && (matches!(ins.op, MirOp::DispatchLoad { .. })
                    || (matches!(ins.op, MirOp::Param(_)) && Some(d) != self.mir.this_value))
            {
                continue;
            }
            let expr_of =
                |id: u64| self.expr_for(&block_clone, &inline, &inlined_defs, ValueId::new(id), 0);
            if let Some(text) = crate::linear_dart::format_instr_ctx(
                ins,
                self.mir,
                self.model,
                self.fields,
                &expr_of,
                Some(&self.def_index),
                self.emit_ctx,
            ) {
                // Skip the trailing Branch/Return terminator instrs here;
                // the region emitter renders control flow itself.
                if matches!(ins.op, MirOp::Branch { .. }) {
                    continue;
                }
                // A pending try whose first emitting line would be the
                // block's `return` is dropped instead: the Return close
                // path only closes tries at its own depth, so flushing
                // here could strand the brace (stress 0x1b96e0 shape).
                if !matches!(ins.op, MirOp::Return(_)) {
                    self.flush_pending_tries(indent, &pad, out);
                }
                // Plan v12: user comment pinned to this instruction address.
                let text = match (ins.addr, self.emit_ctx.and_then(|c| c.overlay)) {
                    (Some(a), Some(o)) => match o.comment(self.mir.func_id, a) {
                        Some(c) => format!("{text} // {c}"),
                        None => text,
                    },
                    _ => text,
                };
                out.push_str(&format!("{pad}{}\n", text.replace('\n', " ")));
                if let Some(d) = ins.def {
                    self.declared.insert(d);
                }
            }
        }
    }

    /// First common block reachable from both successors (BFS meet), used as
    /// a generalized diamond join when the immediate post-dominator is
    /// absent (multiple returns / shared tails). Restricted to unvisited
    /// blocks outside `stop`; `then`/`otherwise` themselves are excluded.
    fn meet_block(
        &self,
        then: BlockId,
        otherwise: BlockId,
        stop: &BTreeSet<BlockId>,
    ) -> Option<BlockId> {
        fn bfs(
            mir: &MirFunction,
            start: BlockId,
            stop: &BTreeSet<BlockId>,
            visited: &BTreeSet<BlockId>,
        ) -> BTreeMap<BlockId, usize> {
            let mut dist: BTreeMap<BlockId, usize> = BTreeMap::new();
            let mut queue = std::collections::VecDeque::from([start]);
            dist.insert(start, 0);
            while let Some(b) = queue.pop_front() {
                // Cap BFS work per meet query: giant functions must not
                // turn structuring quadratic (measured on the 3.6.2 dump).
                if dist.len() > 1024 {
                    break;
                }
                let d = dist[&b];
                for s in succs(mir, &mir.blocks, b) {
                    if stop.contains(&s) || visited.contains(&s) || !mir.blocks.contains_key(&s) {
                        continue;
                    }
                    if let std::collections::btree_map::Entry::Vacant(e) = dist.entry(s) {
                        e.insert(d + 1);
                        queue.push_back(s);
                    }
                }
            }
            dist
        }
        if then == otherwise {
            return None;
        }
        let d1 = bfs(self.mir, then, stop, &self.visited);
        let d2 = bfs(self.mir, otherwise, stop, &self.visited);
        let mut best: Option<(usize, BlockId)> = None;
        for (b, x) in &d1 {
            if *b == then || *b == otherwise {
                continue;
            }
            if let Some(y) = d2.get(b) {
                let score = x + y;
                if best.is_none_or(|(bs, _)| score < bs) {
                    best = Some((score, *b));
                }
            }
        }
        best.map(|(_, b)| b)
    }

    /// Emit an else chain (Phase Q): `} else if (c2) { ... } else { ... }`
    /// flattened from nested diamonds whose else block branches again to
    /// the same join. Assumes the previous arm's `{` is open; does not
    /// emit the final closing brace (caller does).
    #[allow(clippy::too_many_arguments)]
    fn emit_else_chain<S: HirSink>(
        &mut self,
        mut bid: BlockId,
        mut pred: BlockId,
        join: BlockId,
        stop: &BTreeSet<BlockId>,
        indent: usize,
        flow_structured: bool,
        out: &mut S,
    ) {
        let pad = "  ".repeat(indent + 1);
        loop {
            let chainable = bid != join
                && bid != pred
                && !stop.contains(&bid)
                && !self.visited.contains(&bid)
                && self.ipdom.get(&bid).copied().flatten() == Some(join)
                && !self.loops.iter().any(|(h, _, _)| *h == bid)
                && matches!(
                    self.mir.blocks.get(&bid).map(|b| &b.terminator),
                    Some(MirTerminator::Branch { .. })
                );
            if !chainable {
                self.close_tries_deeper_than(indent, indent, out);
                out.push_str(&format!("{pad}}} else {{\n"));
                if bid != join {
                    self.emit_region(bid, stop, indent + 1, true, Some(pred), out);
                }
                return;
            }
            let cur_bid = bid;
            self.visited.insert(cur_bid);
            self.emit_phi_assignments(cur_bid, pred, indent, out);
            self.close_ranges_before(cur_bid, stop, indent, out);
            let saved_bonus = self.depth_bonus;
            self.depth_bonus = 1;
            self.emit_block_instrs(cur_bid, indent, out, 0);
            self.depth_bonus = saved_bonus;
            if self.catch_close_after == Some(cur_bid) {
                let mark = self.catch_close_mark;
                self.close_tries_above(mark, indent, out);
                out.push_str(&format!("{pad}}}\n"));
                self.catch_close_after = None;
            }
            if flow_structured {
                self.stats.structured_instructions += self.block_instr_count(cur_bid);
            }
            let block = self.mir.blocks.get(&cur_bid).unwrap().clone();
            let MirTerminator::Branch {
                then: t2,
                otherwise: o2,
                ..
            } = block.terminator
            else {
                return;
            };
            let inline = self.inline_map(&block);
            let effective = self.effective_inline(&block, &inline);
            let cond2 = cond_text(&block, &block.terminator, &|id| {
                self.expr_for(&block, &inline, &effective, ValueId::new(id), 0)
            });
            self.close_tries_deeper_than(indent, indent, out);
            out.push_str(&format!("{pad}}} else if ({cond2}) {{\n"));
            if t2 != join {
                self.emit_region(t2, stop, indent + 1, true, Some(cur_bid), out);
            }
            if o2 == join {
                return;
            }
            bid = o2;
            pred = cur_bid;
        }
    }

    /// Any emittable (non-inlined, non-Phi/Branch/Compare/Nop) instruction
    /// at or after `from` in `block`?
    fn block_has_emittable_from(
        &self,
        block: &fruitter_core::mir::MirBlock,
        from: usize,
        inlined: &BTreeSet<ValueId>,
    ) -> bool {
        block.instructions.iter().skip(from).any(|ins| {
            if let Some(d) = ins.def
                && inlined.contains(&d)
            {
                return false;
            }
            is_emittable_op(&ins.op)
        })
    }

    /// Print pending `try {` braces (in entry order) and move them to
    /// the open stack. Called just before an emitted statement line.
    fn flush_pending_tries<S: HirSink>(&mut self, indent: usize, pad: &str, out: &mut S) {
        let pending: Vec<TryOpen> = std::mem::take(&mut self.pending_tries);
        for mut t in pending {
            // Record the exact span of the printed opening line so a
            // later catch-less close can retract it in place (Rule 20).
            t.open_pos = out.len();
            // Plan v12 Rule 24: line index of the opening line (= count
            // of completed lines before it) for line-indexed sinks.
            t.open_line_idx = out.current_line_idx();
            t.open_pad = pad.to_owned();
            out.push_str(&format!("{pad}try {{\n"));
            t.open_len = out.len() - t.open_pos;
            // Governing depth is the textual brace depth at the flush
            // point: the emit indent, plus the else-chain bonus for
            // condition blocks emitted textually inside the prior arm.
            t.scope_depth = indent + self.depth_bonus;
            self.open_tries.push(t);
        }
    }

    /// Retract an already-printed `try {` line in place to a
    /// `/* try N (pc+start..pc+end) */` comment and emit the matching
    /// `/* catch (e, st) */` marker at the current position, without a
    /// closing brace (Plan v11, Rule 20). Used whenever a flushed try
    /// turns out to have no emittable catch body.
    ///
    /// Position safety: `open_tries` is LIFO, so every try nested inside
    /// `top` lies entirely within `out[top.open_pos + top.open_len..]`
    /// and is closed (retracted or catch-closed) before `top` itself;
    /// retracting nested tries therefore never shifts `top.open_pos`,
    /// and parent tries sit strictly before it.
    #[cfg(test)]
    fn downgrade_open_try<S: HirSink>(top: &TryOpen, pad: &str, out: &mut S) {
        Self::downgrade_open_try_inner(top, pad, false, out);
    }

    fn downgrade_open_try_inner<S: HirSink>(
        top: &TryOpen,
        pad: &str,
        outer_try_open: bool,
        out: &mut S,
    ) {
        let expected = format!("{}try {{\n", top.open_pad);
        let replacement = format!(
            "{}/* try {} (pc+{:#x}..pc+{:#x}) */\n",
            top.open_pad, top.range.try_index, top.range.start_pc_offset, top.range.end_pc_offset
        );
        // Sink-specific retraction (v12.2 #5): `StringSink` splices the
        // recorded byte span (exact v11 semantics); `AnnotatedDocSink`
        // replaces the tracked line at `open_line_idx` so no other
        // line's offsets shift (Rule 24). No-op when the recorded line
        // no longer matches `expected`.
        let _ = out.downgrade_line(
            top.open_pos,
            top.open_len,
            top.open_line_idx,
            &expected,
            &replacement,
        );
        // If an outer `try {` brace is still open, avoid emitting a
        // standalone `/* catch (e, st) */` marker inside it.
        if outer_try_open {
            out.push_str(&format!("{pad}/* end try {} */\n", top.range.try_index));
        } else {
            out.push_str(&format!("{pad}/* catch (e, st) */\n"));
        }
    }

    /// Close tries opened above `mark` on the stack (e.g. inside a
    /// handler region just emitted), innermost first, each with its own
    /// catch clause or comment fallback.
    fn close_tries_above<S: HirSink>(&mut self, mark: usize, indent: usize, out: &mut S) {
        while self.open_tries.len() > mark {
            let top = self.open_tries.pop().expect("len > mark");
            let mut stop = BTreeSet::new();
            if let Some(h) = self.handler_blocks.get(&top.range.try_index).copied()
                && let Some(join) = self.ipdom.get(&h).copied().flatten()
                && join != h
            {
                stop.insert(join);
            }
            self.emit_catch_for_try(&top, indent, &stop, out);
        }
    }

    /// Emit the catch clause closing the (already popped) try `top`:
    /// `} catch (e, st) { <handler region> }` when the handler region has
    /// at least one executable statement, otherwise retract the try's
    /// already-printed opening line to a comment marker via
    /// `downgrade_open_try` (Plan v11, Rule 20 — never a bare
    /// `try { ... } /* catch (e, st) */`, and never the
    /// `} catch (e, st) { /* handler */ }` placeholder).
    fn emit_catch_for_try<S: HirSink>(
        &mut self,
        top: &TryOpen,
        indent: usize,
        stop: &BTreeSet<BlockId>,
        out: &mut S,
    ) {
        let try_index = top.range.try_index;
        let pad = "  ".repeat(indent + 1);
        // Handler emission is a self-contained unit: pending tries from
        // before it never printed a brace; drop them instead of letting
        // the handler's first line flush them inside the catch.
        self.pending_tries.clear();
        let Some(h) = self.handler_blocks.get(&try_index).copied() else {
            Self::downgrade_open_try_inner(top, &pad, !self.open_tries.is_empty(), out);
            return;
        };
        if self.visited.contains(&h) {
            if self.emit_shared_handler_tail(try_index, indent, out) {
                return;
            }
            Self::downgrade_open_try_inner(top, &pad, !self.open_tries.is_empty(), out);
            return;
        }
        if stop.contains(&h) {
            Self::downgrade_open_try_inner(top, &pad, !self.open_tries.is_empty(), out);
            return;
        }
        let mut tmp = String::new();
        let mark = self.open_tries.len();
        let saved_floor = self.try_floor;
        self.try_floor = mark;
        self.emit_region(
            h,
            stop,
            indent,
            true,
            None,
            &mut crate::doc::StringSink(&mut tmp),
        );
        self.try_floor = saved_floor;
        // Tries opened inside the handler must close before this catch
        // does, or the catch's `}` would consume the inner try brace.
        self.close_tries_above(mark, indent, &mut crate::doc::StringSink(&mut tmp));
        self.pending_tries.clear();
        // Shared-handler shape: the handler region itself began by
        // closing this try (`} catch {` for a shared outer try, emitted
        // by close_ranges_before inside the region). Wrapping it in
        // another catch brace would double-close — emit it as-is; its
        // leading `}` pops this try's brace textually.
        if tmp.trim_start().starts_with('}') && text_has_executable(&tmp) {
            out.push_str(&tmp);
            return;
        }
        if text_has_executable(&tmp) {
            out.push_str(&format!("{pad}}} catch (e, st) {{\n"));
            out.push_str(&tmp);
            out.push_str(&format!("{pad}}}\n"));
        } else {
            // No executable handler body: retract the printed `try {`
            // line in `out` (the empty `tmp` is discarded) instead of
            // closing it with a bare `}` (Rule 20).
            Self::downgrade_open_try_inner(top, &pad, !self.open_tries.is_empty(), out);
        }
    }

    /// Close (with their catch clauses) every open try whose scope depth
    /// is deeper than `depth`. Called just before a structural closing
    /// brace (`}`, `} else`, ...) so the try brace is never consumed by
    /// the construct's brace and `} catch` always matches a `Brace::Try`
    /// on top of the stack (Rule 19).
    fn close_tries_deeper_than<S: HirSink>(&mut self, depth: usize, indent: usize, out: &mut S) {
        while matches!(self.open_tries.last(), Some(t) if t.scope_depth > depth) {
            let top = self.open_tries.pop().expect("checked last");
            let mut stop = BTreeSet::new();
            if let Some(h) = self.handler_blocks.get(&top.range.try_index).copied()
                && let Some(join) = self.ipdom.get(&h).copied().flatten()
                && join != h
            {
                stop.insert(join);
            }
            self.emit_catch_for_try(&top, indent, &stop, out);
        }
    }

    /// Shared-tail handler (nested async ranges): two try ranges can
    /// share one handler entry instruction, so the handler tail was
    /// already emitted inside the innermost catch. Re-emit the tail
    /// (from the handler entry instruction to the block end) inside
    /// this try's catch instead of an empty placeholder. Returns false
    /// when no such shared tail exists.
    fn emit_shared_handler_tail<S: HirSink>(
        &mut self,
        try_index: i32,
        indent: usize,
        out: &mut S,
    ) -> bool {
        let Some(h) = self.handler_blocks.get(&try_index).copied() else {
            return false;
        };
        if !self.visited.contains(&h) {
            return false;
        }
        let Some(entry_id) = self
            .catch_try_for_instr
            .iter()
            .find(|(_, v)| v.contains(&try_index))
            .map(|(id, _)| *id)
        else {
            return false;
        };
        let Some(from_idx) = self
            .mir
            .blocks
            .get(&h)
            .and_then(|b| b.instructions.iter().position(|i| i.id == entry_id))
        else {
            return false;
        };
        let pad = "  ".repeat(indent + 1);
        self.pending_tries.clear();
        let mut tmp = String::new();
        let mark = self.open_tries.len();
        let saved_floor = self.try_floor;
        self.try_floor = mark;
        self.emit_block_instrs(h, indent, &mut crate::doc::StringSink(&mut tmp), from_idx);
        self.try_floor = saved_floor;
        self.close_tries_above(mark, indent, &mut crate::doc::StringSink(&mut tmp));
        self.pending_tries.clear();
        if !text_has_executable(&tmp) {
            return false;
        }
        out.push_str(&format!("{pad}}} catch (e, st) {{\n"));
        out.push_str(&tmp);
        out.push_str(&format!("{pad}}}\n"));
        true
    }

    /// Close try ranges that ended before `current`'s first instruction:
    /// emit `} catch (e, st) {`, the handler region (when not yet
    /// emitted), and the closing brace. Handler == current (fallthrough
    /// into catch) defers the close to after this block's instructions.
    fn close_ranges_before<S: HirSink>(
        &mut self,
        current: BlockId,
        stop: &BTreeSet<BlockId>,
        indent: usize,
        out: &mut S,
    ) {
        let pad = "  ".repeat(indent + 1);
        let Some(first_addr) = self
            .mir
            .blocks
            .get(&current)
            .and_then(|b| b.instructions.first())
            .and_then(|i| i.addr)
        else {
            return;
        };
        let offset = first_addr.saturating_sub(self.mir.addr);
        self.pending_tries
            .retain(|t| offset < t.range.end_pc_offset);
        while let Some(top) = self.open_tries.last().cloned() {
            if self.open_tries.len() <= self.try_floor {
                break;
            }
            if offset < top.range.end_pc_offset {
                break;
            }
            // Rule 19: a try opened in an outer scope is never closed
            // inside a nested arm; defer it until emission returns to
            // its own depth. A try opened deeper than here belongs to a
            // construct that has already closed (its brace consumed the
            // try brace) — emit its handler as plain code, no brace
            // tokens, so brace balance is preserved.
            if top.scope_depth < indent {
                break;
            }
            self.open_tries.pop();
            if top.scope_depth > indent {
                // The enclosing construct is still open (its closing
                // brace has not been emitted yet — e.g. an else-arm
                // condition block), so the try brace is still innermost:
                // close it properly instead of popping silently.
                let mut hstop = stop.clone();
                hstop.insert(current);
                self.emit_catch_for_try(&top, indent, &hstop, out);
                continue;
            }
            let handler = self.handler_blocks.get(&top.range.try_index).copied();
            if handler == Some(current) {
                // Fallthrough into the handler: open the catch here only
                // when this block emits at least one executable line.
                let emittable = self.mir.blocks.get(&current).is_some_and(|b| {
                    let inline = self.inline_map(b);
                    let inlined = self.effective_inline(b, &inline);
                    self.block_has_emittable_from(b, 0, &inlined)
                });
                if emittable {
                    out.push_str(&format!("{pad}}} catch (e, st) {{\n"));
                    self.catch_close_after = Some(current);
                    self.catch_close_mark = self.open_tries.len();
                } else {
                    Self::downgrade_open_try_inner(&top, &pad, !self.open_tries.is_empty(), out);
                }
                break;
            }
            let mut hstop = stop.clone();
            hstop.insert(current);
            self.emit_catch_for_try(&top, indent, &hstop, out);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_region<S: HirSink>(
        &mut self,
        start: BlockId,
        stop: &BTreeSet<BlockId>,
        indent: usize,
        entry_structured: bool,
        mut prev: Option<BlockId>,
        out: &mut S,
    ) {
        let pad = "  ".repeat(indent + 1);
        let mut current = start;
        // Honest accounting: a block counts as structured only when reached
        // by structured flow (fallthrough/diamond/while) — blocks entered
        // via a goto label (fallback tail entry) or ending in a goto
        // fallback do not count.
        let mut flow_structured = entry_structured;
        loop {
            if stop.contains(&current) {
                return;
            }
            if !self.visited.insert(current) {
                out.push_str(&format!("{pad}goto L_{};\n", current.get()));
                return;
            }
            if let Some(p) = prev.take() {
                self.emit_phi_assignments(current, p, indent, out);
            }
            self.close_ranges_before(current, stop, indent, out);
            self.emit_block_instrs(current, indent, out, 0);
            if self.catch_close_after == Some(current) {
                let mark = self.catch_close_mark;
                self.close_tries_above(mark, indent, out);
                out.push_str(&format!("{pad}}}\n"));
                self.catch_close_after = None;
            }
            let Some(block) = self.mir.blocks.get(&current) else {
                return;
            };
            match block.terminator {
                MirTerminator::Fallthrough(next) => {
                    if flow_structured {
                        self.stats.structured_instructions += self.block_instr_count(current);
                    }
                    // The fallthrough successor is reached by sequential
                    // flow, so it is structured regardless of how current
                    // was entered.
                    flow_structured = true;
                    if stop.contains(&next) {
                        // Edge assignments for the stop block (e.g. loop
                        // header back-edge, diamond join) at this region end.
                        self.emit_phi_assignments(next, current, indent, out);
                        return;
                    }
                    if self.visited.contains(&next) {
                        DBG_FALLTHROUGH_VISITED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        self.emit_phi_assignments(next, current, indent, out);
                        // Fallthrough back-edge / exit edge of an enclosing
                        // loop whose header is not in this region's stop set.
                        let mut emitted_jump = false;
                        if let Some((header, _)) = self.loop_stack.last().copied()
                            && next == header
                        {
                            out.push_str(&format!("{pad}continue;\n"));
                            emitted_jump = true;
                        } else if let Some((_, exit)) = self.loop_stack.last().copied()
                            && next == exit
                        {
                            out.push_str(&format!("{pad}break;\n"));
                            emitted_jump = true;
                        }
                        if !emitted_jump {
                            out.push_str(&format!("{pad}goto L_{};\n", next.get()));
                        }
                        return;
                    }
                    // Dart CheckStackOverflow loop-header pattern: the natural
                    // loop header contains only Phi/Nop (no emittable ops) and
                    // falls through to a condition block branching into (body, exit).
                    if !stop.contains(&next)
                        && !self.visited.contains(&next)
                        && let Some((_, members, _)) =
                            self.loops.iter().find(|(h, _, _)| *h == current).cloned()
                        && members.contains(&next)
                        && next != current
                        && !self.try_ranges_touch(current)
                        && !self.try_ranges_touch(next)
                    {
                        let cur_inline = self.inline_map(block);
                        let cur_effective = self.effective_inline(block, &cur_inline);
                        let cur_empty = !self.block_has_emittable_from(block, 0, &cur_effective);
                        if cur_empty
                            && let Some(next_block) = self.mir.blocks.get(&next).cloned()
                            && next_block.phis.is_empty()
                            && let MirTerminator::Branch {
                                then, otherwise, ..
                            } = next_block.terminator
                        {
                            let body = [then, otherwise]
                                .iter()
                                .copied()
                                .find(|s| members.contains(s) && *s != current && *s != next);
                            let exit = [then, otherwise]
                                .iter()
                                .copied()
                                .find(|s| !members.contains(s));
                            if let (Some(body), Some(exit)) = (body, exit) {
                                self.visited.insert(next);
                                if flow_structured {
                                    self.stats.structured_instructions +=
                                        self.block_instr_count(next);
                                }
                                let n_inline = self.inline_map(&next_block);
                                let n_effective = self.effective_inline(&next_block, &n_inline);
                                let cond_clean =
                                    !self.block_has_emittable_from(&next_block, 0, &n_effective);
                                let mut body_stop = stop.clone();
                                body_stop.insert(current);
                                body_stop.insert(exit);
                                DBG_WHILE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                if cond_clean {
                                    let cond = edge_cond_text(
                                        &next_block,
                                        &next_block.terminator,
                                        then == body,
                                        &|id| {
                                            self.expr_for(
                                                &next_block,
                                                &n_inline,
                                                &n_effective,
                                                ValueId::new(id),
                                                0,
                                            )
                                        },
                                    );
                                    out.push_str(&format!("{pad}while ({cond}) {{\n"));
                                    self.loop_stack.push((current, exit));
                                    self.emit_region(
                                        body,
                                        &body_stop,
                                        indent + 1,
                                        true,
                                        Some(next),
                                        out,
                                    );
                                } else {
                                    let body_pad = "  ".repeat(indent + 2);
                                    out.push_str(&format!("{pad}while (true) {{\n"));
                                    self.loop_stack.push((current, exit));
                                    self.emit_block_instrs(next, indent + 1, out, 0);
                                    let exit_cond = edge_cond_text(
                                        &next_block,
                                        &next_block.terminator,
                                        then == exit,
                                        &|id| {
                                            self.expr_for(
                                                &next_block,
                                                &n_inline,
                                                &n_effective,
                                                ValueId::new(id),
                                                0,
                                            )
                                        },
                                    );
                                    out.push_str(&format!("{body_pad}if ({exit_cond}) {{\n"));
                                    self.emit_phi_assignments(exit, next, indent + 2, out);
                                    out.push_str(&format!("{body_pad}  break;\n"));
                                    out.push_str(&format!("{body_pad}}}\n"));
                                    self.emit_region(
                                        body,
                                        &body_stop,
                                        indent + 1,
                                        true,
                                        Some(next),
                                        out,
                                    );
                                }
                                self.loop_stack.pop();
                                self.close_tries_deeper_than(indent, indent, out);
                                out.push_str(&format!("{pad}}}\n"));
                                if stop.contains(&exit) {
                                    self.emit_phi_assignments(exit, next, indent, out);
                                    return;
                                }
                                if !self.visited.contains(&exit) {
                                    flow_structured = true;
                                    prev = Some(next);
                                    current = exit;
                                    continue;
                                }
                                self.emit_phi_assignments(exit, next, indent, out);
                                out.push_str(&format!("{pad}goto L_{};\n", exit.get()));
                                return;
                            }
                        }
                    }
                    prev = Some(current);
                    current = next;
                }
                MirTerminator::Return | MirTerminator::Unreachable => {
                    // Phase V/Y: emit the real handler inside the catch
                    // instead of an empty placeholder when it exists, but
                    // only for tries opened at this region's depth —
                    // outer-scope tries stay open for their own level
                    // (Rule 19), deeper ones are handled by the outer
                    // close path without brace tokens.
                    while self.open_tries.len() > self.try_floor
                        && matches!(self.open_tries.last(), Some(t) if t.scope_depth == indent)
                    {
                        let top = self.open_tries.pop().expect("checked last");
                        let mut hstop = stop.clone();
                        if let Some(h) = self.handler_blocks.get(&top.range.try_index).copied()
                            && let Some(join) = self.ipdom.get(&h).copied().flatten()
                            && join != h
                        {
                            hstop.insert(join);
                        }
                        self.emit_catch_for_try(&top, indent, &hstop, out);
                    }
                    self.catch_close_after = None;
                    if flow_structured {
                        self.stats.structured_instructions += self.block_instr_count(current);
                    }
                    return;
                }
                MirTerminator::Branch {
                    then, otherwise, ..
                } => {
                    // Empty (unreachable-in-SSA) block: emit a plain goto
                    // instead of a fabricated `if (/*cond*/ true)`.
                    if block.instructions.is_empty() {
                        DBG_EMPTY_BRANCH.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        self.emit_phi_assignments(then, current, indent, out);
                        out.push_str(&format!("{pad}goto L_{};\n", then.get()));
                        return;
                    }
                    // While loop: this block is a natural-loop header whose
                    // branch exits the loop on one side.
                    if let Some((_, members, _)) =
                        self.loops.iter().find(|(h, _, _)| *h == current).cloned()
                    {
                        let body = [then, otherwise]
                            .iter()
                            .copied()
                            .find(|s| members.contains(s) && *s != current);
                        let exit = [then, otherwise]
                            .iter()
                            .copied()
                            .find(|s| !members.contains(s));
                        if let (Some(body), Some(exit)) = (body, exit) {
                            if flow_structured {
                                self.stats.structured_instructions +=
                                    self.block_instr_count(current);
                            }
                            let inline = self.inline_map(block);
                            let effective = self.effective_inline(block, &inline);
                            // Polarity: the while condition is the edge into
                            // the body (negated when the body is `otherwise`).
                            let cond =
                                edge_cond_text(block, &block.terminator, then == body, &|id| {
                                    self.expr_for(block, &inline, &effective, ValueId::new(id), 0)
                                });
                            DBG_WHILE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            out.push_str(&format!("{pad}while ({cond}) {{\n"));
                            let mut body_stop = stop.clone();
                            body_stop.insert(current);
                            body_stop.insert(exit);
                            self.loop_stack.push((current, exit));
                            self.emit_region(
                                body,
                                &body_stop,
                                indent + 1,
                                true,
                                Some(current),
                                out,
                            );
                            self.loop_stack.pop();
                            self.close_tries_deeper_than(indent, indent, out);
                            out.push_str(&format!("{pad}}}\n"));
                            if stop.contains(&exit) {
                                self.emit_phi_assignments(exit, current, indent, out);
                                return;
                            }
                            // Do NOT pre-insert into `visited`: the loop top
                            // owns insertion, otherwise the exit block is
                            // mistaken for already-emitted and dropped.
                            if !self.visited.contains(&exit) {
                                flow_structured = true;
                                prev = Some(current);
                                current = exit;
                                continue;
                            }
                            self.emit_phi_assignments(exit, current, indent, out);
                            out.push_str(&format!("{pad}goto L_{};\n", exit.get()));
                            return;
                        }
                    }
                    // Back-edge / exit closing an enclosing while body:
                    // emit `continue;`/`break;` (with phi edge assignments)
                    // instead of silently returning. Both successors in stop
                    // (latch conditional) renders as if/continue + break.
                    if stop.contains(&then) || stop.contains(&otherwise) {
                        DBG_STOP_BRANCH.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if flow_structured {
                            self.stats.structured_instructions += self.block_instr_count(current);
                        }
                        let (header, exit) = self
                            .loop_stack
                            .last()
                            .copied()
                            .unwrap_or((BlockId::new(u64::MAX), BlockId::new(u64::MAX)));
                        let then_stop = stop.contains(&then);
                        let oth_stop = stop.contains(&otherwise);
                        if then_stop && oth_stop && then != otherwise {
                            let inline = self.inline_map(block);
                            let effective = self.effective_inline(block, &inline);
                            let cond = cond_text(block, &block.terminator, &|id| {
                                self.expr_for(block, &inline, &effective, ValueId::new(id), 0)
                            });
                            let (then_text, else_text) = if then == header {
                                ("continue;", "break;")
                            } else if then == exit {
                                ("break;", "continue;")
                            } else {
                                ("", "")
                            };
                            if !then_text.is_empty() {
                                out.push_str(&format!("{pad}if ({cond}) {{\n"));
                                self.emit_phi_assignments(then, current, indent + 1, out);
                                out.push_str(&format!("{}\n", "  ".repeat(indent + 2) + then_text));
                                self.close_tries_deeper_than(indent, indent, out);
                                out.push_str(&format!("{pad}}}\n"));
                                self.emit_phi_assignments(otherwise, current, indent, out);
                                out.push_str(&format!("{pad}{else_text}\n"));
                                return;
                            }
                        }
                        for succ in [then, otherwise] {
                            if stop.contains(&succ) {
                                self.emit_phi_assignments(succ, current, indent, out);
                            }
                        }
                        if (then_stop && then == header) || (oth_stop && otherwise == header) {
                            out.push_str(&format!("{pad}continue;\n"));
                        } else if (then_stop && then == exit) || (oth_stop && otherwise == exit) {
                            out.push_str(&format!("{pad}break;\n"));
                        }
                        return;
                    }
                    // Early-exit pattern: exactly one successor was already
                    // emitted (typically a shared join/exit). Emit a guarded
                    // goto for that edge and continue structuring the other
                    // successor in this region instead of abandoning it to
                    // the goto tail.
                    let then_vis = self.visited.contains(&then);
                    let oth_vis = self.visited.contains(&otherwise);
                    if then_vis ^ oth_vis {
                        DBG_EARLY_EXIT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if flow_structured {
                            self.stats.structured_instructions += self.block_instr_count(current);
                        }
                        let visited_succ = if then_vis { then } else { otherwise };
                        let next_succ = if then_vis { otherwise } else { then };
                        let inline = self.inline_map(block);
                        let effective = self.effective_inline(block, &inline);
                        let cond =
                            edge_cond_text(block, &block.terminator, visited_succ == then, &|id| {
                                self.expr_for(block, &inline, &effective, ValueId::new(id), 0)
                            });
                        out.push_str(&format!("{pad}if ({cond}) {{\n"));
                        self.emit_phi_assignments(visited_succ, current, indent + 1, out);
                        out.push_str(&format!(
                            "{}goto L_{};\n",
                            "  ".repeat(indent + 2),
                            visited_succ.get()
                        ));
                        self.close_tries_deeper_than(indent, indent, out);
                        out.push_str(&format!("{pad}}}\n"));
                        flow_structured = true;
                        prev = Some(current);
                        current = next_succ;
                        continue;
                    }
                    if then_vis || oth_vis {
                        DBG_BOTH_VISITED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        out.push_str(&format!("{pad}goto L_{};\n", then.get()));
                        return;
                    }
                    // Diamond via immediate post-dominator.
                    let join = self.ipdom.get(&current).copied().flatten();
                    match join {
                        Some(join) if join != current => {
                            DBG_DIAMOND.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            if flow_structured {
                                self.stats.structured_instructions +=
                                    self.block_instr_count(current);
                            }
                            // Condition operands go through the same inline
                            // map as the block body, so a value inlined into
                            // the compare does not dangle in the condition.
                            let inline = self.inline_map(block);
                            let effective = self.effective_inline(block, &inline);
                            let mut then_stop = stop.clone();
                            then_stop.insert(join);
                            let expr = |s: &Self, id: u64| {
                                s.expr_for(block, &inline, &effective, ValueId::new(id), 0)
                            };
                            let _ = &expr;
                            if then == join && otherwise != join {
                                // Empty then: invert instead of
                                // `if (c) {} else { B }` (Phase Q polarity).
                                let cond = edge_cond_text(block, &block.terminator, false, &|id| {
                                    expr(self, id)
                                });
                                self.emit_phi_assignments(join, current, indent, out);
                                out.push_str(&format!("{pad}if ({cond}) {{\n"));
                                self.emit_region(
                                    otherwise,
                                    &then_stop,
                                    indent + 1,
                                    true,
                                    Some(current),
                                    out,
                                );
                                self.close_tries_deeper_than(indent, indent, out);
                                out.push_str(&format!("{pad}}}\n"));
                            } else if otherwise == join && then != join {
                                let cond =
                                    cond_text(block, &block.terminator, &|id| expr(self, id));
                                self.emit_phi_assignments(join, current, indent, out);
                                out.push_str(&format!("{pad}if ({cond}) {{\n"));
                                self.emit_region(
                                    then,
                                    &then_stop,
                                    indent + 1,
                                    true,
                                    Some(current),
                                    out,
                                );
                                self.close_tries_deeper_than(indent, indent, out);
                                out.push_str(&format!("{pad}}}\n"));
                            } else {
                                let cond =
                                    cond_text(block, &block.terminator, &|id| expr(self, id));
                                out.push_str(&format!("{pad}if ({cond}) {{\n"));
                                if then != join {
                                    self.emit_region(
                                        then,
                                        &then_stop,
                                        indent + 1,
                                        true,
                                        Some(current),
                                        out,
                                    );
                                }
                                if otherwise != then {
                                    self.emit_else_chain(
                                        otherwise,
                                        current,
                                        join,
                                        &then_stop,
                                        indent,
                                        flow_structured,
                                        out,
                                    );
                                }
                                self.close_tries_deeper_than(indent, indent, out);
                                out.push_str(&format!("{pad}}}\n"));
                            }
                            // Continue AT the join without pre-marking it
                            // visited (loop top inserts); pre-inserting made
                            // the loop top emit `goto join` and drop the
                            // whole join block (Alloc/Store/return tail).
                            if stop.contains(&join) {
                                return;
                            }
                            if !self.visited.contains(&join) {
                                flow_structured = true;
                                prev = None;
                                current = join;
                                continue;
                            }
                            out.push_str(&format!("{pad}goto L_{};\n", join.get()));
                            return;
                        }
                        _ => {
                            // Generalized diamond: no ipdom join (multiple
                            // returns / shared tail), but both successors
                            // reconverge at a meet block.
                            let meet = self.meet_block(then, otherwise, stop);
                            match meet {
                                Some(join) => {
                                    DBG_DIAMOND.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                    if flow_structured {
                                        self.stats.structured_instructions +=
                                            self.block_instr_count(current);
                                    }
                                    let inline = self.inline_map(block);
                                    let effective = self.effective_inline(block, &inline);
                                    let cond = cond_text(block, &block.terminator, &|id| {
                                        self.expr_for(
                                            block,
                                            &inline,
                                            &effective,
                                            ValueId::new(id),
                                            0,
                                        )
                                    });
                                    let mut join_stop = stop.clone();
                                    join_stop.insert(join);
                                    out.push_str(&format!("{pad}if ({cond}) {{\n"));
                                    self.emit_region(
                                        then,
                                        &join_stop,
                                        indent + 1,
                                        true,
                                        Some(current),
                                        out,
                                    );
                                    self.close_tries_deeper_than(indent, indent, out);
                                    out.push_str(&format!("{pad}}} else {{\n"));
                                    self.emit_region(
                                        otherwise,
                                        &join_stop,
                                        indent + 1,
                                        true,
                                        Some(current),
                                        out,
                                    );
                                    self.close_tries_deeper_than(indent, indent, out);
                                    out.push_str(&format!("{pad}}}\n"));
                                    if stop.contains(&join) || self.visited.contains(&join) {
                                        self.emit_phi_assignments(join, current, indent, out);
                                        out.push_str(&format!("{pad}goto L_{};\n", join.get()));
                                        return;
                                    }
                                    flow_structured = true;
                                    prev = None;
                                    current = join;
                                    continue;
                                }
                                None => {
                                    // Disjoint return-terminating successors:
                                    // plain if/else with no join block.
                                    let reach = |start: BlockId| -> BTreeSet<BlockId> {
                                        let mut seen = BTreeSet::new();
                                        let mut stack = vec![start];
                                        while let Some(b) = stack.pop() {
                                            if seen.len() > 1024 {
                                                break;
                                            }
                                            if !seen.insert(b) {
                                                continue;
                                            }
                                            for s in succs(self.mir, &self.mir.blocks, b) {
                                                if !stop.contains(&s)
                                                    && !self.visited.contains(&s)
                                                    && self.mir.blocks.contains_key(&s)
                                                {
                                                    stack.push(s);
                                                }
                                            }
                                        }
                                        seen
                                    };
                                    let r1 = reach(then);
                                    let r2 = reach(otherwise);
                                    let disjoint = r1.is_disjoint(&r2);
                                    let both_return = [&r1, &r2].iter().all(|r| {
                                        r.iter().all(|b| {
                                            matches!(
                                                self.mir.blocks.get(b).map(|x| &x.terminator),
                                                Some(
                                                    MirTerminator::Return
                                                        | MirTerminator::Unreachable
                                                )
                                            ) || {
                                                let bs = succs(self.mir, &self.mir.blocks, *b);
                                                bs.iter().all(|s| {
                                                    r.contains(s)
                                                        || stop.contains(s)
                                                        || self.visited.contains(s)
                                                })
                                            }
                                        })
                                    });
                                    if disjoint && both_return {
                                        if flow_structured {
                                            self.stats.structured_instructions +=
                                                self.block_instr_count(current);
                                        }
                                        let inline = self.inline_map(block);
                                        let effective = self.effective_inline(block, &inline);
                                        let cond = cond_text(block, &block.terminator, &|id| {
                                            self.expr_for(
                                                block,
                                                &inline,
                                                &effective,
                                                ValueId::new(id),
                                                0,
                                            )
                                        });
                                        let mut sub_stop = stop.clone();
                                        sub_stop.insert(current);
                                        out.push_str(&format!("{pad}if ({cond}) {{\n"));
                                        self.emit_region(
                                            then,
                                            &sub_stop,
                                            indent + 1,
                                            true,
                                            Some(current),
                                            out,
                                        );
                                        self.close_tries_deeper_than(indent, indent, out);
                                        out.push_str(&format!("{pad}}} else {{\n"));
                                        self.emit_region(
                                            otherwise,
                                            &sub_stop,
                                            indent + 1,
                                            true,
                                            Some(current),
                                            out,
                                        );
                                        self.close_tries_deeper_than(indent, indent, out);
                                        out.push_str(&format!("{pad}}}\n"));
                                        return;
                                    }
                                    DBG_IPDOM_NONE
                                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                    out.push_str(&format!("{pad}goto L_{};\n", then.get()));
                                    return;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

fn is_pure(op: &MirOp) -> bool {
    matches!(
        op,
        MirOp::ConstNull
            | MirOp::ConstString { .. }
            | MirOp::ConstInt { .. }
            | MirOp::ConstDouble { .. }
            | MirOp::ConstBool { .. }
            | MirOp::UnresolvedRegister(_)
            | MirOp::LoadField { .. }
            | MirOp::LoadPool { .. }
            | MirOp::Arithmetic { .. }
            | MirOp::Move(_)
            | MirOp::SmiTag(_)
            | MirOp::SmiUntag(_)
            | MirOp::BoxInt64(_)
            | MirOp::UnboxInt64(_)
            | MirOp::BoxDouble(_)
            | MirOp::UnboxDouble(_)
            | MirOp::DecompressPointer(_)
            | MirOp::LoadClassId(_)
            | MirOp::LocalLoad { .. }
            | MirOp::ArrayLoad { .. }
            | MirOp::Compare { .. }
    )
}

fn pure_expr(
    ins: &fruitter_core::mir::MirInstr,
    expr_of: &dyn Fn(ValueId) -> String,
) -> Option<String> {
    // Render without the `final vX =` prefix by reusing format_instr with a
    // def-stripping trick: format then strip prefix up to " = ".
    let dummy = MirFunction {
        func_id: Default::default(),
        addr: 0,
        name: String::new(),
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
    let mut stripped = ins.clone();
    stripped.def = None;
    let text = crate::linear_dart::format_instr(&stripped, &dummy, None, None, &|id| {
        expr_of(ValueId::new(id))
    })?;
    Some(text.trim_end_matches(';').trim().to_owned())
}

/// Emit structured HIR for one function; returns text + coverage stats.
pub fn emit_hir_function(
    mir: &MirFunction,
    model: Option<&SnapshotModel>,
    fields: Option<&BTreeMap<String, fruitter_core::provenance::AnnotatedName>>,
    f: Option<&fruitter_core::snapshot::FunctionInfo>,
    resolved: Option<&fruitter_core::provenance::AnnotatedName>,
) -> (String, HirStats) {
    let (text, stats, _) = emit_hir_function_ex(mir, model, fields, f, resolved);
    (text, stats)
}

/// Like `emit_hir_function`, plus the set of blocks actually emitted
/// (consumed by `hir_verify` for block-completeness checking, Rule 7).
pub fn emit_hir_function_ex(
    mir: &MirFunction,
    model: Option<&SnapshotModel>,
    fields: Option<&BTreeMap<String, fruitter_core::provenance::AnnotatedName>>,
    f: Option<&fruitter_core::snapshot::FunctionInfo>,
    resolved: Option<&fruitter_core::provenance::AnnotatedName>,
) -> (String, HirStats, BTreeSet<BlockId>) {
    emit_hir_function_ctx(mir, model, fields, f, resolved, None)
}

/// Plan v12 overlay-aware emission. `ctx == None` (or an all-`None`
/// context) is byte-for-byte the v11 CLI rendering (Rule 21); the GUI
/// passes its `EmitContext` so renames/comments apply at every site.
/// Renders through `StringSink` (monomorphized to the v11 code path).
pub fn emit_hir_function_ctx(
    mir: &MirFunction,
    model: Option<&SnapshotModel>,
    fields: Option<&BTreeMap<String, fruitter_core::provenance::AnnotatedName>>,
    f: Option<&fruitter_core::snapshot::FunctionInfo>,
    resolved: Option<&fruitter_core::provenance::AnnotatedName>,
    ctx: Option<&crate::doc::EmitContext>,
) -> (String, HirStats, BTreeSet<BlockId>) {
    emit_hir_function_sink(
        mir,
        model,
        fields,
        f,
        resolved,
        ctx,
        crate::doc::StringSink(&mut String::new()),
    )
}

/// Generic-sink emission core (v12.2 #5): the whole structurer drives
/// `S: HirSink` with static dispatch. `StringSink` yields byte-for-byte
/// v11 CLI output at 0% overhead (Rule 21); `AnnotatedDocSink` gives
/// the GUI line-indexed retraction (Rule 24). Flat/scale-guard
/// fallbacks return linear text directly and drop the sink unused.
#[allow(clippy::too_many_arguments)]
fn emit_hir_function_sink<S: HirSink>(
    mir: &MirFunction,
    model: Option<&SnapshotModel>,
    fields: Option<&BTreeMap<String, fruitter_core::provenance::AnnotatedName>>,
    f: Option<&fruitter_core::snapshot::FunctionInfo>,
    resolved: Option<&fruitter_core::provenance::AnnotatedName>,
    ctx: Option<&crate::doc::EmitContext>,
    mut out: S,
) -> (String, HirStats, BTreeSet<BlockId>) {
    let ctx_opt = ctx
        .filter(|c| c.overlay.is_some() || c.resolved_funcs.is_some() || c.return_types.is_some());
    let mut stats = HirStats {
        structured_instructions: 0,
        total_instructions: mir.instructions.len(),
    };
    if mir.blocks.is_empty() {
        // Flat fallback (hand-built MIR): linear rendering, no structure claim.
        return (
            crate::linear_dart::emit_mir_function_ctx(mir, f, model, fields, resolved, ctx_opt),
            stats,
            BTreeSet::new(),
        );
    }
    if mir.blocks.len() > MAX_STRUCTURER_BLOCKS {
        DBG_SCALE_GUARD.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        DBG_SCALE_GUARD_INSTRS
            .fetch_add(mir.instructions.len(), std::sync::atomic::Ordering::Relaxed);
        eprintln!(
            "[hir] structurer scale guard: {} blocks > {MAX_STRUCTURER_BLOCKS} at 0x{:x}; falling back to linear",
            mir.blocks.len(),
            mir.addr
        );
        let emitted: BTreeSet<BlockId> = mir.blocks.keys().copied().collect();
        return (
            crate::linear_dart::emit_mir_function_ctx(mir, f, model, fields, resolved, ctx_opt),
            stats,
            emitted,
        );
    }
    // Post-dominators are computed exactly once per function (Rule 8).
    let post = post_dominators(mir);
    let block_set: BTreeSet<BlockId> = mir.blocks.keys().copied().collect();
    let ipdom_map = build_ipdom_map(&post, &block_set);
    let mut use_counts: BTreeMap<ValueId, usize> = BTreeMap::new();
    for ins in &mir.instructions {
        for u in &ins.uses {
            *use_counts.entry(*u).or_default() += 1;
        }
    }
    // BranchCond operands are real terminator uses: a value referenced by
    // another block's condition must not be inlined away here. Phi
    // incoming values are rendered as edge assignments, so they count
    // as uses too (Plan v10 Phase Z.2 dead-param elision relies on it).
    {
        use fruitter_core::mir::{BranchCond, MirArg};
        for block in mir.blocks.values() {
            for phi in &block.phis {
                for (_, v) in &phi.incoming {
                    *use_counts.entry(*v).or_default() += 1;
                }
            }
            if let MirTerminator::Branch { cond, .. } = &block.terminator {
                let mut bump = |a: &MirArg| {
                    if let Some(v) = a.value() {
                        *use_counts.entry(v).or_default() += 1;
                    }
                };
                match cond {
                    BranchCond::Cmp { lhs, rhs, .. } => {
                        bump(lhs);
                        bump(rhs);
                    }
                    BranchCond::Zero(v) | BranchCond::NonZero(v) => bump(v),
                    BranchCond::BitZero { val, .. } | BranchCond::BitNonZero { val, .. } => {
                        bump(val)
                    }
                    BranchCond::Unknown(_) => {}
                }
            }
        }
    }
    // Phase V: handler entry instruction per try range (greatest instr
    // addr <= handler_pc, within 256 bytes), shared by `handler_blocks`
    // and the mid-block catch-open logic in `emit_block_instrs`.
    let best_instr_for_pc = |want: u64| -> Option<(u64, usize)> {
        let mut best: Option<(u64, usize)> = None;
        for ins in &mir.instructions {
            if let Some(a) = ins.addr
                && a <= want
                && best.is_none_or(|(ba, _)| a >= ba)
            {
                best = Some((a, ins.id));
            }
        }
        best.filter(|(ba, _)| want - *ba < 256)
    };
    let handler_blocks: BTreeMap<i32, BlockId> = {
        let mut m = BTreeMap::new();
        if let Some(f) = f {
            for r in &f.try_ranges {
                let want = mir.addr.saturating_add(r.handler_pc_offset);
                if let Some((_, id)) = best_instr_for_pc(want)
                    && let Some((bid, _)) = mir
                        .blocks
                        .iter()
                        .find(|(_, b)| b.instructions.iter().any(|i| i.id == id))
                {
                    m.insert(r.try_index, *bid);
                }
            }
        }
        m
    };
    let catch_try_for_instr: BTreeMap<usize, Vec<i32>> = {
        let mut m: BTreeMap<usize, Vec<i32>> = BTreeMap::new();
        if let Some(f) = f {
            for r in &f.try_ranges {
                let want = mir.addr.saturating_add(r.handler_pc_offset);
                if let Some((_, id)) = best_instr_for_pc(want) {
                    m.entry(id).or_default().push(r.try_index);
                }
            }
        }
        m
    };
    // Plan v10 Phase Y.1: static eligibility for real `try {` braces.
    // A range is downgraded to comment markers when its body or handler
    // has no executable instruction, or when the handler block is a
    // direct successor of an in-range branch block (the compass
    // `if { } catch { } else if` shape, where the catch would have to
    // open inside the branch arm).
    let brace_try_ok: BTreeSet<i32> = {
        let mut ok: BTreeSet<i32> = BTreeSet::new();
        {
            if let Some(f) = f {
                let in_range = |ins: &fruitter_core::mir::MirInstr,
                                r: &fruitter_core::snapshot::TryRange|
                 -> bool {
                    ins.addr.is_some_and(|a| {
                        let off = a.saturating_sub(mir.addr);
                        off >= r.start_pc_offset && off < r.end_pc_offset
                    })
                };
                for r in &f.try_ranges {
                    let Some(&h) = handler_blocks.get(&r.try_index) else {
                        continue;
                    };
                    // Body must contain a line that will actually be emitted:
                    // pure single-use defs may be inlined away entirely, and
                    // dead params/dispatch loads are elided (Z.2) — neither
                    // may serve as the sole try body (stress 0x14b584 shape).
                    let body_ok = mir.instructions.iter().any(|ins| {
                        if !in_range(ins, r) || !is_emittable_op(&ins.op) {
                            return false;
                        }
                        if matches!(ins.op, MirOp::Param(_) | MirOp::DispatchLoad { .. })
                            && ins
                                .def
                                .is_some_and(|d| use_counts.get(&d).copied().unwrap_or(0) == 0)
                        {
                            return false;
                        }
                        if is_pure(&ins.op)
                            && ins
                                .def
                                .is_some_and(|d| use_counts.get(&d).copied().unwrap_or(0) == 1)
                        {
                            return false;
                        }
                        true
                    });
                    if !body_ok {
                        continue;
                    }
                    // Handler executable: from the handler entry instruction
                    // in its block, or in successor blocks shortly after.
                    let entry_id = catch_try_for_instr
                        .iter()
                        .find(|(_, v)| v.contains(&r.try_index))
                        .map(|(id, _)| *id);
                    let mut handler_ok = false;
                    if let Some(eid) = entry_id
                        && let Some(hb) = mir.blocks.get(&h)
                    {
                        let from = hb
                            .instructions
                            .iter()
                            .position(|i| i.id == eid)
                            .unwrap_or(0);
                        handler_ok = hb
                            .instructions
                            .iter()
                            .skip(from)
                            .any(|i| is_emittable_op(&i.op));
                        if !handler_ok {
                            let mut seen: BTreeSet<BlockId> = BTreeSet::new();
                            let mut stack = succs(mir, &mir.blocks, h);
                            while let Some(b) = stack.pop() {
                                if !seen.insert(b) || seen.len() > 16 {
                                    continue;
                                }
                                if let Some(bb) = mir.blocks.get(&b)
                                    && bb.instructions.iter().any(|i| is_emittable_op(&i.op))
                                {
                                    handler_ok = true;
                                    break;
                                }
                                stack.extend(succs(mir, &mir.blocks, b));
                            }
                        }
                    }
                    if !handler_ok {
                        continue;
                    }
                    // Handler as direct branch successor of an in-range
                    // branch block -> would open `} catch` inside the arm.
                    let mut crosses_branch = false;
                    for (bid, blk) in &mir.blocks {
                        if *bid == h {
                            continue;
                        }
                        if let MirTerminator::Branch {
                            then, otherwise, ..
                        } = &blk.terminator
                            && (*then == h || *otherwise == h)
                            && blk.instructions.iter().any(|ins| in_range(ins, r))
                        {
                            crosses_branch = true;
                            break;
                        }
                    }
                    if !crosses_branch {
                        ok.insert(r.try_index);
                    }
                }
            }
            ok
        }
    };
    let mut emitter = Emitter {
        mir,
        model,
        fields,
        ipdom: ipdom_map,
        loops: natural_loops(mir),
        visited: BTreeSet::new(),
        stats: HirStats {
            structured_instructions: 0,
            total_instructions: mir.instructions.len(),
        },
        use_counts,
        declared: BTreeSet::new(),
        loop_stack: Vec::new(),
        catch_instr_ids: {
            let mut s = BTreeSet::new();
            if let Some(f) = f {
                for e in &f.exception_handlers {
                    let want = mir.addr.saturating_add(e.handler_pc_offset);
                    let mut best: Option<(u64, usize)> = None;
                    for ins in &mir.instructions {
                        if let Some(a) = ins.addr
                            && a <= want
                            && best.is_none_or(|(ba, _)| a >= ba)
                        {
                            best = Some((a, ins.id));
                        }
                    }
                    if let Some((ba, id)) = best
                        && want - ba < 256
                    {
                        s.insert(id);
                    }
                }
            }
            s
        },
        try_ranges: f.map_or(Vec::new(), |f| f.try_ranges.clone()),
        try_started: BTreeSet::new(),
        open_tries: Vec::new(),
        pending_tries: Vec::new(),
        brace_try_ok,
        handler_blocks,
        catch_try_for_instr,
        def_index: crate::linear_dart::def_index(mir),
        catch_close_after: None,
        catch_close_mark: 0,
        try_floor: 0,
        depth_bonus: 0,
        emit_ctx: ctx_opt,
    };
    if let Some(f) = f {
        out.push_str(&format!(
            "// uri: {}\n// class: {}\n",
            f.library_uri, f.class_name
        ));
        if !f.exception_handlers.is_empty() {
            let pcs: Vec<String> = f
                .exception_handlers
                .iter()
                .map(|e| format!("pc+{:#x}", e.handler_pc_offset))
                .collect();
            out.push_str(&format!(
                "// exception handlers: {} ({})\n",
                f.exception_handlers.len(),
                pcs.join(", ")
            ));
        }
    }
    // Plan v12: an overlay function rename wins over the analysis-layer
    // name everywhere (comment + header); CLI path (`ctx_opt == None`)
    // keeps the exact v11 bytes.
    let overlay_func = ctx_opt
        .and_then(|c| c.overlay)
        .and_then(|o| o.func_name(mir.func_id))
        .map(str::to_owned);
    let effective_resolved: Option<fruitter_core::provenance::AnnotatedName> =
        match (&overlay_func, resolved) {
            (Some(n), Some(r)) => Some(fruitter_core::provenance::NameOverlay::applied(r, n)),
            (Some(n), None) => Some(fruitter_core::provenance::AnnotatedName {
                raw_name: mir.name.clone(),
                resolved_name: n.clone(),
                is_obfuscated: false,
                provenance: fruitter_core::provenance::Provenance::UserRenamed,
                score_millis: 1000,
                hints: Vec::new(),
            }),
            (None, _) => None,
        };
    if let Some(a) = effective_resolved.as_ref().or(resolved) {
        out.push_str(&format!(
            "// symbol: {} -> {} [{:?}] score={:.3}\n",
            a.raw_name,
            a.resolved_name,
            a.provenance,
            a.score_millis as f32 / 1000.0
        ));
    }
    let header_name = overlay_func.as_deref().unwrap_or(&mir.name);
    out.push_str(&format!("\n/* 0x{:08x} */ {} {{\n", mir.addr, header_name));
    let stop = BTreeSet::new();
    // Phi vars are declared once at the top and assigned on each
    // predecessor edge (Phase Q), so no raw `phi(...)` reaches the output.
    {
        let mut phi_defs: Vec<ValueId> = mir
            .blocks
            .values()
            .flat_map(|b| b.phis.iter().map(|p| p.def))
            .collect();
        phi_defs.sort();
        phi_defs.dedup();
        for d in phi_defs {
            out.push_str(&format!("  var {};\n", emitter.var_name(d)));
            emitter.declared.insert(d);
        }
    }
    emitter.emit_region(mir.entry, &stop, 0, true, None, &mut out);
    // Any unvisited blocks (irregular regions) fall back to a labelled
    // region; the region itself is still structured internally.
    let remaining: Vec<BlockId> = mir
        .blocks
        .keys()
        .copied()
        .filter(|b| !emitter.visited.contains(b))
        .collect();
    for b in remaining {
        if emitter.visited.contains(&b) {
            continue;
        }
        // Skip empty unreferenced tail blocks (unreachable-in-SSA slow-path
        // stubs): emitting `L_43: goto L_4;` tails is pure noise (Phase Q).
        let is_empty = mir
            .blocks
            .get(&b)
            .is_some_and(|blk| blk.instructions.is_empty());
        if is_empty {
            let referenced = out.contains(&format!("goto L_{};", b.get()));
            if !referenced {
                emitter.visited.insert(b);
                continue;
            }
        }
        DBG_TAIL_BLOCKS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        out.push_str(&format!("L_{}:\n", b.get()));
        let stop = BTreeSet::new();
        emitter.emit_region(b, &stop, 0, false, None, &mut out);
    }
    // Balance any try braces still open at function end. Only depth-0
    // tries can still emit a real catch brace here (everything else was
    // already consumed by a construct brace); deeper leftovers emit
    // their handler as plain code or a comment marker, never brace
    // tokens that would mismatch (Rule 19).
    while let Some(top) = emitter.open_tries.pop() {
        if top.scope_depth == 0 {
            let stop = BTreeSet::new();
            emitter.emit_catch_for_try(&top, 0, &stop, &mut out);
        } else {
            let handler = emitter.handler_blocks.get(&top.range.try_index).copied();
            let mut emitted_plain = false;
            if let Some(h) = handler
                && !emitter.visited.contains(&h)
            {
                let stop = BTreeSet::new();
                emitter.emit_region(h, &stop, 0, true, None, &mut out);
                emitted_plain = true;
            }
            if !emitted_plain {
                out.push_str("  /* handler entry */\n");
            }
        }
    }
    out.push_str("}\n");
    stats.structured_instructions = emitter.stats.structured_instructions;
    let emitted = emitter.visited.clone();
    (out.finish(), stats, emitted)
}

/// Plan v12 GUI entry: render one function through an
/// [`crate::doc::AnnotatedDocSink`] (v12.2 #5 — the emitter is generic
/// over `HirSink`, so `try {` retraction targets `open_line_idx`
/// directly) and convert to a line-indexed [`crate::doc::HirDocument`]
/// with overlay-aware matching (`doc::build_document` formats its
/// probe texts through `format_instr_ctx`/`local_display`). Per-
/// function GUI-only work; the CLI path never touches this (Rule 21).
pub fn emit_hir_function_annotated(
    mir: &MirFunction,
    model: Option<&SnapshotModel>,
    fields: Option<&BTreeMap<String, fruitter_core::provenance::AnnotatedName>>,
    f: Option<&fruitter_core::snapshot::FunctionInfo>,
    resolved: Option<&fruitter_core::provenance::AnnotatedName>,
    ctx: &crate::doc::EmitContext,
) -> (crate::doc::HirDocument, HirStats, BTreeSet<BlockId>) {
    let (text, stats, emitted) = emit_hir_function_sink(
        mir,
        model,
        fields,
        f,
        resolved,
        Some(ctx),
        crate::doc::AnnotatedDocSink::new(),
    );
    let doc = crate::doc::build_document(&text, mir, model, fields, ctx);
    (doc, stats, emitted)
}

/// (structured, total) instruction counts across all MIRs.
pub fn structured_counts(mirs: &BTreeMap<String, MirFunction>) -> (usize, usize) {
    let (mut s, mut t) = (0usize, 0usize);
    for mir in mirs.values() {
        let (_, st) = emit_hir_function(mir, None, None, None, None);
        s += st.structured_instructions;
        t += st.total_instructions;
    }
    (s, t)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linear_dart::format_instr;
    use fruitter_core::ids::FuncId;
    use fruitter_core::lir::LirInstruction;

    #[test]
    fn join_block_after_if_else_is_not_dropped() {
        // Regression: the diamond arm used to pre-insert the join into
        // `visited`, so the loop top emitted `goto join` and dropped the
        // Alloc/Store/return tail.
        let lir = vec![
            LirInstruction::new(0x10, "r0 = \"a\"", vec![]),
            LirInstruction::new(0x14, "cmp r0, r0", vec![]),
            LirInstruction::new(0x18, "b.eq #0x24", vec![]),
            LirInstruction::new(0x1c, "r1 = \"b\"", vec![]),
            LirInstruction::new(0x20, "b #0x24", vec![]),
            LirInstruction::new(0x24, "r2 = \"join-marker\"", vec![]),
            LirInstruction::new(0x28, "StoreField: r5->field_8 = r2", vec![]),
            LirInstruction::new(0x2c, "ret", vec![]),
        ];
        let mir = fruitter_core::mir::lift_lir(FuncId::new(0x10), 0x10, "f", &lir);
        let (text, stats) = emit_hir_function(&mir, None, None, None, None);
        assert!(
            text.contains("join-marker"),
            "join block dropped from HIR:\n{text}"
        );
        assert!(
            text.contains("field_0x8"),
            "join StoreField dropped from HIR:\n{text}"
        );
        assert!(
            stats.structured_instructions > 0,
            "expected structured coverage: {stats:?}"
        );
    }

    #[test]
    fn overlay_renames_propagate_to_header_callsite_decl_and_comment() {
        use fruitter_core::ids::ValueId;
        use fruitter_core::mir::{MirBlock, MirInstr};
        use fruitter_core::provenance::NameOverlay;
        use fruitter_core::types::{DartType, Representation};
        // Hand-built single-block MIR: v4 = 41; v5 = callee(v4); return v5.
        let mk = |id: usize, op: MirOp, def: Option<u64>, uses: Vec<u64>| MirInstr {
            id,
            addr: Some(0x1000 + id as u64 * 4),
            op,
            def: def.map(ValueId::new),
            uses: uses.into_iter().map(ValueId::new).collect(),
            ty: DartType::bottom(),
            repr: Representation::Unknown,
        };
        let ins = vec![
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
        let mut mir = MirFunction {
            func_id: FuncId::new(0x1000),
            addr: 0x1000,
            name: "originalName".into(),
            entry: BlockId::new(0),
            params: Vec::new(),
            blocks: BTreeMap::new(),
            instructions: ins.clone(),
            value_info: BTreeMap::new(),
            owner_class_id: None,
            this_value: None,
            opaque_count: 0,
            unresolved_reg_count: 0,
        };
        mir.blocks.insert(
            BlockId::new(0),
            MirBlock {
                id: BlockId::new(0),
                phis: Vec::new(),
                instructions: ins,
                terminator: MirTerminator::Return,
            },
        );
        // CLI zero-regression contract: ctx=None == legacy entry point.
        let (plain, _, _) = emit_hir_function_ex(&mir, None, None, None, None);
        let (plain_ctx, _, _) = emit_hir_function_ctx(&mir, None, None, None, None, None);
        assert_eq!(plain, plain_ctx);
        // v4 is a single-use pure const: the CLI path inlines it.
        assert!(plain.contains("callee((41))"), "{plain}");

        let mut overlay = NameOverlay::new();
        overlay.set_func(FuncId::new(0x1000), "renamedHere");
        overlay.set_func(FuncId::new(0x2000), "renamedCallee");
        overlay.set_local(FuncId::new(0x1000), ValueId::new(4), "answer");
        overlay.set_comment(FuncId::new(0x1000), 0x1004, "hot path");
        let ctx = crate::doc::EmitContext::new(&overlay);
        let (text, _, _) = emit_hir_function_ctx(&mir, None, None, None, None, Some(&ctx));
        assert!(text.contains("renamedHere {"), "header rename:\n{text}");
        assert!(
            text.contains("final answer = 41"),
            "local decl rename:\n{text}"
        );
        assert!(
            text.contains("renamedCallee(answer)"),
            "call-site + use rename:\n{text}"
        );
        assert!(text.contains("// hot path"), "user comment:\n{text}");
        assert!(
            !text.contains("v4"),
            "no stale v4 token may remain:\n{text}"
        );
    }

    #[test]
    fn catch_block_is_marked_from_exception_handlers() {
        // Handler pc offset points at the join block (0x24 - 0x10 = 0x14).
        let lir = vec![
            LirInstruction::new(0x10, "r0 = \"a\"", vec![]),
            LirInstruction::new(0x14, "cmp r0, r0", vec![]),
            LirInstruction::new(0x18, "b.eq #0x24", vec![]),
            LirInstruction::new(0x1c, "r1 = \"b\"", vec![]),
            LirInstruction::new(0x20, "b #0x24", vec![]),
            LirInstruction::new(0x24, "r2 = \"catch-marker\"", vec![]),
            LirInstruction::new(0x28, "ret", vec![]),
        ];
        let mir = fruitter_core::mir::lift_lir(FuncId::new(0x10), 0x10, "f", &lir);
        let mut f = fruitter_core::snapshot::FunctionInfo::new(0x10);
        f.exception_handlers = vec![fruitter_core::snapshot::ExceptionHandlerEntry {
            handler_pc_offset: 0x14,
            outer_try_index: -1,
            needs_stacktrace: true,
            has_catch_all: false,
            is_generated: false,
        }];
        let (text, _) = emit_hir_function(&mir, None, None, Some(&f), None);
        assert!(text.contains("exception handlers: 1"), "{text}");
        assert!(text.contains("catch (e, st)"), "{text}");
        assert!(text.contains("catch-marker"), "{text}");
    }

    #[test]
    fn try_range_marker_emitted_from_pc_descriptors() {
        let lir = vec![
            LirInstruction::new(0x10, "r0 = \"a\"", vec![]),
            LirInstruction::new(0x14, "cmp r0, r0", vec![]),
            LirInstruction::new(0x18, "b.eq #0x24", vec![]),
            LirInstruction::new(0x1c, "r1 = \"b\"", vec![]),
            LirInstruction::new(0x20, "b #0x24", vec![]),
            LirInstruction::new(0x24, "r2 = \"after\"", vec![]),
            LirInstruction::new(0x28, "ret", vec![]),
        ];
        let mir = fruitter_core::mir::lift_lir(FuncId::new(0x10), 0x10, "f", &lir);
        let mut f = fruitter_core::snapshot::FunctionInfo::new(0x10);
        f.try_ranges = vec![fruitter_core::snapshot::TryRange {
            try_index: 0,
            start_pc_offset: 0xc,
            end_pc_offset: 0x14,
            handler_pc_offset: 0x14,
            outer_try_index: -1,
        }];
        f.exception_handlers = vec![fruitter_core::snapshot::ExceptionHandlerEntry {
            handler_pc_offset: 0x14,
            outer_try_index: -1,
            needs_stacktrace: true,
            has_catch_all: true,
            is_generated: false,
        }];
        let (text, _) = emit_hir_function(&mir, None, None, Some(&f), None);
        assert!(text.contains("try {"), "{text}");
        assert!(text.contains("} catch (e, st) {"), "{text}");
    }

    #[test]
    fn mid_block_handler_opens_catch_before_handler_body() {
        // Phase V regression (stress_app shape): the handler pc lands
        // mid-block, after the try body and before the block's `return`.
        // The try must close and the catch must open BEFORE the handler
        // instruction, with no empty `/* handler */` placeholder.
        let lir = vec![
            LirInstruction::new(0x10, "r0 = \"a\"", vec![]),
            LirInstruction::new(0x14, "r1 = \"try-body\"", vec![]),
            LirInstruction::new(0x18, "r2 = \"handler-body\"", vec![]),
            LirInstruction::new(0x1c, "ret", vec![]),
        ];
        let mir = fruitter_core::mir::lift_lir(FuncId::new(0x10), 0x10, "f", &lir);
        let mut f = fruitter_core::snapshot::FunctionInfo::new(0x10);
        f.try_ranges = vec![fruitter_core::snapshot::TryRange {
            try_index: 0,
            start_pc_offset: 0x0,
            end_pc_offset: 0x8,
            handler_pc_offset: 0x8,
            outer_try_index: -1,
        }];
        f.exception_handlers = vec![fruitter_core::snapshot::ExceptionHandlerEntry {
            handler_pc_offset: 0x8,
            outer_try_index: -1,
            needs_stacktrace: true,
            has_catch_all: true,
            is_generated: false,
        }];
        let (text, _) = emit_hir_function(&mir, None, None, Some(&f), None);
        let catch_at = text.find("} catch (e, st) {").expect("catch open");
        let handler_at = text.find("handler-body").expect("handler body");
        let try_at = text.find("try {").expect("try open");
        assert!(
            try_at < catch_at && catch_at < handler_at,
            "handler body must sit inside catch:\n{text}"
        );
        assert!(
            !text.contains("{ /* handler */ }"),
            "empty catch placeholder emitted:\n{text}"
        );
    }

    #[test]
    fn else_branch_chain_collapses_to_else_if() {
        let lir = vec![
            LirInstruction::new(0x10, "r0 = \"x\"", vec![]),
            LirInstruction::new(0x14, "cmp r0, r0", vec![]),
            LirInstruction::new(0x18, "b.eq #0x28", vec![]),
            LirInstruction::new(0x1c, "cmp r0, r0", vec![]),
            LirInstruction::new(0x20, "b.eq #0x30", vec![]),
            LirInstruction::new(0x24, "r3 = \"C\"", vec![]),
            LirInstruction::new(0x28, "r1 = \"A\"", vec![]),
            LirInstruction::new(0x2c, "b #0x38", vec![]),
            LirInstruction::new(0x30, "r2 = \"B\"", vec![]),
            LirInstruction::new(0x34, "b #0x38", vec![]),
            LirInstruction::new(0x38, "r4 = \"join\"", vec![]),
            LirInstruction::new(0x3c, "ret", vec![]),
        ];
        let mir = fruitter_core::mir::lift_lir(FuncId::new(0x10), 0x10, "f", &lir);
        let (text, _) = emit_hir_function(&mir, None, None, None, None);
        assert!(text.contains("} else if ("), "{text}");
        for marker in ["\"A\"", "\"B\"", "\"C\"", "\"join\""] {
            assert!(text.contains(marker), "{text}");
        }
    }

    #[test]
    fn downgrade_open_try_retracts_bare_try_to_comment() {
        // Plan v11 Rule 20: retracting a flushed `try {` whose catch
        // body never materialized must leave a comment marker pair
        // (`/* try N ... */` + `/* catch (e, st) */`) and no braces.
        let mk_top = |idx: i32, open_pos: usize, open_pad: &str| TryOpen {
            range: fruitter_core::snapshot::TryRange {
                try_index: idx,
                start_pc_offset: 0x0,
                end_pc_offset: 0x8,
                handler_pc_offset: 0x8,
                outer_try_index: -1,
            },
            scope_depth: 0,
            open_pos,
            open_len: open_pad.len() + "try {\n".len(),
            open_pad: open_pad.to_owned(),
            open_line_idx: 0,
        };
        let mut out = String::from("fn {\n  try {\n    try {\n    body;\n");
        let inner_pos = out.rfind("    try {\n").expect("inner try line");
        let inner = mk_top(1, inner_pos, "    ");
        // v12.2 #5: the emitter is generic over `HirSink`; the CLI
        // downgrade path drives a `StringSink` (byte-span retraction).
        let mut sink = crate::doc::StringSink(&mut out);
        Emitter::downgrade_open_try(&inner, "    ", &mut sink);
        // LIFO: the outer opening line keeps its recorded position.
        let outer_pos = out
            .find("  try {\n")
            .expect("outer try line survives inner retract");
        let outer = mk_top(0, outer_pos, "  ");
        let mut sink = crate::doc::StringSink(&mut out);
        Emitter::downgrade_open_try(&outer, "  ", &mut sink);
        assert!(!out.contains("try {"), "no bare try may remain:\n{out}");
        assert!(
            !out.contains("} /* catch"),
            "no bare close may remain:\n{out}"
        );
        assert!(
            out.contains("/* try 0 (pc+0x0..pc+0x8) */"),
            "outer try comment missing:\n{out}"
        );
        assert!(
            out.contains("/* try 1 (pc+0x0..pc+0x8) */"),
            "inner try comment missing:\n{out}"
        );
        assert_eq!(
            out.matches("/* catch (e, st) */").count(),
            2,
            "both catch markers must be present:\n{out}"
        );
    }

    #[test]
    fn pure_expr_renders_without_prefix() {
        let ins = fruitter_core::mir::MirInstr {
            id: 0,
            addr: Some(0),
            op: MirOp::LoadField {
                base: ValueId::new(1),
                offset: 8,
            },
            def: Some(ValueId::new(2)),
            uses: vec![ValueId::new(1)],
            ty: Default::default(),
            repr: Default::default(),
        };
        let e = pure_expr(&ins, &|v| format!("v{}", v.get())).unwrap();
        assert!(e.contains("v1.field"), "{e}");
        let _ = format_instr;
    }

    #[test]
    fn check_stack_overflow_loop_header_structures_as_while() {
        use fruitter_core::lir::LirInstruction;
        // Subcase A: empty loop header block (CheckStackOverflow) falls
        // through to a clean condition block branching to (body, exit).
        let lir_a = vec![
            LirInstruction::new(0x10, "r0 = 0", vec![]),
            LirInstruction::new(0x14, "r1 = 10", vec![]),
            LirInstruction::new(0x18, "CheckStackOverflow", vec![]), // header
            LirInstruction::new(0x1c, "cmp r0, r1", vec![]),         // cond block
            LirInstruction::new(0x20, "b.ge #0x30", vec![]),
            LirInstruction::new(0x24, "r2 = r0", vec![]),
            LirInstruction::new(0x28, "add r0, r0, #1", vec![]),
            LirInstruction::new(0x2c, "b #0x18", vec![]),
            LirInstruction::new(0x30, "ret", vec![]),
        ];
        let mir_a = fruitter_core::mir::lift_lir(FuncId::new(0x10), 0x10, "loop_a", &lir_a);
        let (text_a, _, emitted_a) = emit_hir_function_ex(&mir_a, None, None, None, None);
        assert!(text_a.contains("while ("), "expected while loop:\n{text_a}");
        assert!(!text_a.contains("goto "), "unexpected goto:\n{text_a}");
        let errs_a = crate::hir_verify::verify_hir_output(&mir_a, &emitted_a, &text_a);
        assert!(errs_a.is_empty(), "{errs_a:?}\n{text_a}");

        // Subcase B: empty CheckStackOverflow header falls through/jumps to a
        // separate condition block with an emittable call before branching
        // (e.g. iterator.moveNext()).
        let lir_b = vec![
            LirInstruction::new(0x10, "r1 = \"iter\"", vec![]),
            LirInstruction::new(0x14, "CheckStackOverflow", vec![]), // header
            LirInstruction::new(0x18, "b #0x1c", vec![]),
            LirInstruction::new(
                0x1c,
                "r0 = moveNext()",
                vec!["bl #0x2000  ; Iterator::moveNext".to_owned()],
            ),
            LirInstruction::new(0x20, "cmp r0, #0", vec![]),
            LirInstruction::new(0x24, "b.eq #0x30", vec![]),
            LirInstruction::new(0x28, "StoreField: r1->field_8 = r0", vec![]),
            LirInstruction::new(0x2c, "b #0x14", vec![]),
            LirInstruction::new(0x30, "ret", vec![]),
        ];
        let mir_b = fruitter_core::mir::lift_lir(FuncId::new(0x10), 0x10, "loop_b", &lir_b);
        let (text_b, _, emitted_b) = emit_hir_function_ex(&mir_b, None, None, None, None);
        assert!(
            text_b.contains("while (true)"),
            "expected while (true) loop:\n{text_b}"
        );
        assert!(text_b.contains("break;"), "expected break:\n{text_b}");
        assert!(!text_b.contains("goto "), "unexpected goto:\n{text_b}");
        let errs_b = crate::hir_verify::verify_hir_output(&mir_b, &emitted_b, &text_b);
        assert!(errs_b.is_empty(), "{errs_b:?}\n{text_b}");
    }
}
