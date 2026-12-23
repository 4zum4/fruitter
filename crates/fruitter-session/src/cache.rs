//! LRU function-view cache + ASM↔HIR sync map (Plan v12 Phase 1).
//! Caches at most 256 compiled views; a rename re-emits HIR from the
//! cached MIR (`reemit`) instead of re-lifting ARM64.

use fruitter_core::cfg::Cfg;
use fruitter_core::ids::{BlockId, FuncId};
use fruitter_core::mir::MirFunction;
use fruitter_emit::{HirDocument, HirStats};
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

pub const MAX_CACHED_VIEWS: usize = 256;

/// One disassembly line for the ASM panel / CFG node bodies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsmLine {
    pub addr: u64,
    pub text: String,
    pub mnemonic: String,
    pub op_str: String,
    /// Raw ARM64 bytes from `ElfCodeReader` (`None` on the LIR-text
    /// fallback path) — drives the GUI "Hex Bytes" toggle (v12.2 #6).
    pub raw_bytes: Option<[u8; 4]>,
    pub block: Option<BlockId>,
}

/// Bidirectional ASM ↔ HIR addressing (Phase 3 sync): every map is keyed
/// by instruction address, block id, or HIR line index as named.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncMap {
    pub addr_to_hir_lines: BTreeMap<u64, Vec<usize>>,
    pub hir_line_to_addrs: BTreeMap<usize, Vec<u64>>,
    pub addr_to_block: BTreeMap<u64, BlockId>,
    /// Block -> `[start, end)` index range into the ASM line list.
    pub block_to_asm_range: BTreeMap<BlockId, (usize, usize)>,
    /// Plan v14 #3: ASM row indices that start a basic block, built once
    /// in `build` (the GUI previously re-collected this every frame).
    pub block_starts: std::collections::BTreeSet<usize>,
}

impl SyncMap {
    pub fn build(mir: &MirFunction, hir: &HirDocument, asm: &[AsmLine]) -> Self {
        let mut m = SyncMap::default();
        let addr_of_instr: BTreeMap<usize, u64> = mir
            .instructions
            .iter()
            .filter_map(|i| i.addr.map(|a| (i.id, a)))
            .collect();
        for (bid, block) in &mir.blocks {
            for ins in &block.instructions {
                if let Some(a) = ins.addr {
                    m.addr_to_block.insert(a, *bid);
                }
            }
        }
        for (li, line) in hir.lines.iter().enumerate() {
            let mut addrs: Vec<u64> = Vec::new();
            if let Some(a) = line.addr {
                addrs.push(a);
            }
            for id in &line.instr_ids {
                if let Some(a) = addr_of_instr.get(id)
                    && !addrs.contains(a)
                {
                    addrs.push(*a);
                }
            }
            // Fall back to the line's block addresses when the emitter
            // line carries no instruction identity (control lines).
            if addrs.is_empty()
                && let Some(bid) = line.block_id
                && let Some(block) = mir.blocks.get(&bid)
            {
                for ins in &block.instructions {
                    if let Some(a) = ins.addr {
                        addrs.push(a);
                    }
                }
            }
            addrs.sort();
            addrs.dedup();
            for a in &addrs {
                m.addr_to_hir_lines.entry(*a).or_default().push(li);
            }
            if !addrs.is_empty() {
                m.hir_line_to_addrs.insert(li, addrs);
            }
        }
        let mut ranges: BTreeMap<BlockId, (usize, usize)> = BTreeMap::new();
        for (i, l) in asm.iter().enumerate() {
            if let Some(b) = l.block {
                let e = ranges.entry(b).or_insert((i, i + 1));
                e.0 = e.0.min(i);
                e.1 = (i + 1).max(e.1);
            }
        }
        m.block_to_asm_range = ranges;
        m.block_starts = m.block_to_asm_range.values().map(|(s, _)| *s).collect();
        m
    }
}

/// Everything the GUI needs to render one function, compiled once.
pub struct CompiledFunctionView {
    pub func_id: FuncId,
    pub mir: MirFunction,
    pub cfg: Cfg,
    pub asm_lines: Vec<AsmLine>,
    pub hir_doc: HirDocument,
    pub hir_stats: HirStats,
    pub linear_text: String,
    /// Plan v14 #3: line-indexed Linear Dart document + its sync map,
    /// built LAZILY via `OnceLock` (only when Linear Dart is actually
    /// opened through `SessionState::ensure_linear` /
    /// `linear_doc_and_sync`), instead of eagerly for every compiled
    /// view. Structured-HIR opens therefore skip ~40% of view RAM.
    pub linear_cell: std::sync::OnceLock<(HirDocument, SyncMap)>,
    pub sync_map: SyncMap,
    /// Overlay revision this view was rendered at.
    pub overlay_revision: u64,
    pub lift_ms: f64,
    pub hir_ms: f64,
}

impl CompiledFunctionView {
    /// Lazily-built `(linear_doc, linear_sync_map)` once materialized;
    /// `None` until `materialize_linear` / `SessionState::ensure_linear`
    /// runs (plan v14 #3).
    pub fn linear_doc_and_sync(&self) -> Option<&(HirDocument, SyncMap)> {
        self.linear_cell.get()
    }

    pub fn linear_doc(&self) -> Option<&HirDocument> {
        self.linear_cell.get().map(|(d, _)| d)
    }

    /// ASM↔HIR sync map for `linear_doc` line indices (the structured
    /// `sync_map` indices are meaningless in Linear Dart mode).
    pub fn linear_sync_map(&self) -> Option<&SyncMap> {
        self.linear_cell.get().map(|(_, m)| m)
    }

    pub fn is_linear_materialized(&self) -> bool {
        self.linear_cell.get().is_some()
    }

    /// Build and memoize the linear document on first use.
    pub fn materialize_linear(
        &self,
        build: impl FnOnce() -> (HirDocument, SyncMap),
    ) -> &(HirDocument, SyncMap) {
        self.linear_cell.get_or_init(build)
    }
}

/// Bounded LRU of compiled views (Arc-shared so the GUI can hold a view
/// across cache evictions without lifetime fights).
#[derive(Default)]
pub struct FunctionViewCache {
    cap: usize,
    entries: BTreeMap<FuncId, Arc<CompiledFunctionView>>,
    order: VecDeque<FuncId>,
}

impl FunctionViewCache {
    pub fn new() -> Self {
        Self {
            cap: MAX_CACHED_VIEWS,
            entries: BTreeMap::new(),
            order: VecDeque::new(),
        }
    }

    pub fn with_capacity(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            entries: BTreeMap::new(),
            order: VecDeque::new(),
        }
    }

    pub fn get(&mut self, id: FuncId) -> Option<Arc<CompiledFunctionView>> {
        let v = self.entries.get(&id)?.clone();
        self.touch(id);
        Some(v)
    }

    pub fn peek(&self, id: FuncId) -> Option<Arc<CompiledFunctionView>> {
        self.entries.get(&id).cloned()
    }

    pub fn contains(&self, id: FuncId) -> bool {
        self.entries.contains_key(&id)
    }

    pub fn ids(&self) -> Vec<FuncId> {
        self.entries.keys().copied().collect()
    }

    pub fn put(&mut self, view: CompiledFunctionView) {
        let id = view.func_id;
        self.entries.insert(id, Arc::new(view));
        self.touch(id);
        while self.entries.len() > self.cap {
            let Some(lru) = self.order.pop_front() else {
                break;
            };
            if lru != id {
                self.entries.remove(&lru);
            }
        }
    }

    fn touch(&mut self, id: FuncId) {
        self.order.retain(|x| *x != id);
        self.order.push_back(id);
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn capacity(&self) -> usize {
        self.cap
    }

    /// Plan v14 #3: resize the LRU (GUI uses 64; headless gates keep
    /// the 256 default), evicting least-recently-used views to fit.
    pub fn set_capacity(&mut self, cap: usize) {
        self.cap = cap.max(1);
        while self.entries.len() > self.cap {
            let Some(lru) = self.order.pop_front() else {
                break;
            };
            self.entries.remove(&lru);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fruitter_core::ids::BlockId;
    use fruitter_core::mir::{MirBlock, MirFunction, MirInstr, MirTerminator};
    use fruitter_core::types::{DartType, Representation};
    use fruitter_emit::{HirLine, InteractiveSpan, SpanTarget};

    fn view(id: u64) -> CompiledFunctionView {
        let mut mir = MirFunction {
            func_id: FuncId::new(id),
            addr: id,
            name: "f".into(),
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
        let ins = MirInstr {
            id: 0,
            addr: Some(id),
            op: fruitter_core::mir::MirOp::ConstInt { value: 1 },
            def: Some(fruitter_core::ids::ValueId::new(0)),
            uses: vec![],
            ty: DartType::bottom(),
            repr: Representation::Unknown,
        };
        mir.instructions = vec![ins.clone()];
        mir.blocks.insert(
            BlockId::new(0),
            MirBlock {
                id: BlockId::new(0),
                phis: vec![],
                instructions: vec![ins],
                terminator: MirTerminator::Return,
            },
        );
        CompiledFunctionView {
            func_id: FuncId::new(id),
            cfg: mir.cfg(),
            mir,
            asm_lines: vec![],
            hir_doc: HirDocument::default(),
            hir_stats: Default::default(),
            linear_text: String::new(),
            linear_cell: std::sync::OnceLock::new(),
            sync_map: SyncMap::default(),
            overlay_revision: 0,
            lift_ms: 0.0,
            hir_ms: 0.0,
        }
    }

    #[test]
    fn lru_evicts_oldest_beyond_capacity() {
        let mut c = FunctionViewCache::with_capacity(2);
        c.put(view(0x10));
        c.put(view(0x20));
        assert!(c.get(FuncId::new(0x10)).is_some()); // touch 0x10
        c.put(view(0x30)); // evicts 0x20 (LRU)
        assert!(c.contains(FuncId::new(0x10)));
        assert!(!c.contains(FuncId::new(0x20)));
        assert!(c.contains(FuncId::new(0x30)));
        assert_eq!(c.len(), 2);
    }

    #[test]
    fn sync_map_links_asm_addr_to_hir_line() {
        let v = view(0x1000);
        let hir = HirDocument {
            lines: vec![HirLine {
                text: "final v0 = 1;".into(),
                block_id: Some(BlockId::new(0)),
                addr: Some(0x1000),
                instr_ids: vec![0],
                spans: vec![InteractiveSpan {
                    byte_range: 6..8,
                    target: SpanTarget::Local(fruitter_core::ids::ValueId::new(0)),
                }],
            }],
        };
        let asm = vec![AsmLine {
            addr: 0x1000,
            text: "mov w0, #1".into(),
            mnemonic: "mov".into(),
            op_str: "w0, #1".into(),
            raw_bytes: Some([0x20, 0x00, 0x80, 0x52]),
            block: Some(BlockId::new(0)),
        }];
        let m = SyncMap::build(&v.mir, &hir, &asm);
        assert_eq!(m.addr_to_hir_lines[&0x1000], vec![0]);
        assert_eq!(m.hir_line_to_addrs[&0], vec![0x1000]);
        assert_eq!(m.addr_to_block[&0x1000], BlockId::new(0));
        assert_eq!(m.block_to_asm_range[&BlockId::new(0)], (0, 1));
        assert!(
            m.block_starts.contains(&0),
            "block_starts: {:?}",
            m.block_starts
        );
    }
}
