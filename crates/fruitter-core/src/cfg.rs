//! CFG primitives: Cooper–Harvey–Kennedy dominators and dominance frontiers.

use crate::ids::BlockId;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    pub id: BlockId,
    pub succs: BTreeSet<BlockId>,
    pub preds: BTreeSet<BlockId>,
    pub terminator: Terminator,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Terminator {
    Fallthrough(BlockId),
    Branch { then: BlockId, otherwise: BlockId },
    Return,
    Unreachable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cfg {
    pub entry: BlockId,
    pub blocks: BTreeMap<BlockId, Block>,
}

impl Default for Cfg {
    fn default() -> Self {
        Self::new(BlockId::new(0))
    }
}

impl Cfg {
    pub fn new(entry: BlockId) -> Self {
        Self {
            entry,
            blocks: BTreeMap::new(),
        }
    }

    pub fn add_block(&mut self, id: BlockId, terminator: Terminator) {
        self.blocks.entry(id).or_insert_with(|| Block {
            id,
            succs: BTreeSet::new(),
            preds: BTreeSet::new(),
            terminator,
        });
    }

    pub fn add_edge(&mut self, from: BlockId, to: BlockId) {
        if let Some(b) = self.blocks.get_mut(&from) {
            b.succs.insert(to);
        }
        if let Some(b) = self.blocks.get_mut(&to) {
            b.preds.insert(from);
        }
    }

    pub fn reachable(&self) -> BTreeSet<BlockId> {
        let mut seen = BTreeSet::new();
        let mut q = VecDeque::from([self.entry]);
        while let Some(b) = q.pop_front() {
            if !seen.insert(b) {
                continue;
            }
            if let Some(block) = self.blocks.get(&b) {
                for s in &block.succs {
                    q.push_back(*s);
                }
            }
        }
        seen
    }

    /// Iterative dominator algorithm (Cooper, Harvey, Kennedy).
    /// Internally bitset-based (same fixed point, same iteration order,
    /// sets converted back at the end) — the BTreeSet version was a
    /// dominant cost on functions with thousands of blocks.
    fn dominators_bits(&self) -> (Vec<BlockId>, Vec<Vec<u64>>) {
        let reachable = self.reachable();
        let blocks: Vec<BlockId> = reachable.iter().copied().collect();
        let n = blocks.len();
        if n == 0 {
            return (blocks, Vec::new());
        }
        let index: BTreeMap<BlockId, usize> =
            blocks.iter().enumerate().map(|(i, b)| (*b, i)).collect();
        let words = n.div_ceil(64);
        let mut dom: Vec<Vec<u64>> = vec![vec![0u64; words]; n];
        let all_mask = |dom_row: &mut [u64]| {
            for (w, word) in dom_row.iter_mut().enumerate() {
                let remaining = n - w * 64;
                *word = if remaining >= 64 {
                    u64::MAX
                } else {
                    (1u64 << remaining) - 1
                };
            }
        };
        let entry_idx = index[&self.entry];
        for (i, _) in blocks.iter().enumerate() {
            if i == entry_idx {
                dom[i][i / 64] |= 1u64 << (i % 64);
            } else {
                all_mask(&mut dom[i]);
            }
        }
        let mut changed = true;
        while changed {
            changed = false;
            // Ascending BlockId order (layout order ≈ reverse postorder),
            // identical to the previous set-based iteration.
            for (bi, b) in blocks.iter().enumerate() {
                if *b == self.entry {
                    continue;
                }
                let preds: Vec<usize> = self
                    .blocks
                    .get(b)
                    .map(|blk| {
                        blk.preds
                            .iter()
                            .filter_map(|p| index.get(p).copied())
                            .collect()
                    })
                    .unwrap_or_default();
                let mut next = vec![0u64; words];
                if preds.is_empty() {
                    all_mask(&mut next);
                } else {
                    for w in 0..words {
                        let mut v = u64::MAX;
                        for &p in &preds {
                            v &= dom[p][w];
                        }
                        next[w] = v;
                    }
                }
                next[bi / 64] |= 1u64 << (bi % 64);
                if next != dom[bi] {
                    dom[bi] = next;
                    changed = true;
                }
            }
        }
        (blocks, dom)
    }

    pub fn dominators(&self) -> BTreeMap<BlockId, BTreeSet<BlockId>> {
        let (blocks, dom) = self.dominators_bits();
        let mut out = BTreeMap::new();
        for (i, b) in blocks.iter().enumerate() {
            let mut set = BTreeSet::new();
            for (j, other) in blocks.iter().enumerate() {
                if dom[i][j / 64] >> (j % 64) & 1 == 1 {
                    set.insert(*other);
                }
            }
            out.insert(*b, set);
        }
        out
    }

    pub fn idom(&self) -> BTreeMap<BlockId, Option<BlockId>> {
        // Popcount-based idom over the bitsets (no set conversion):
        // identical tie-breaking to the old max_by over sorted strict
        // dominators (last maximum wins).
        let (blocks, dom) = self.dominators_bits();
        let sizes: Vec<usize> = dom
            .iter()
            .map(|row| row.iter().map(|w| w.count_ones() as usize).sum())
            .collect();
        let mut out = BTreeMap::new();
        for (i, b) in blocks.iter().enumerate() {
            let mut best: Option<(usize, usize)> = None; // (index, dom size)
            for (j, other) in blocks.iter().enumerate() {
                if j == i || dom[i][j / 64] >> (j % 64) & 1 != 1 {
                    continue;
                }
                if best.is_none_or(|(_, bs)| sizes[j] >= bs) {
                    best = Some((j, sizes[j]));
                }
                let _ = other;
            }
            out.insert(*b, best.map(|(j, _)| blocks[j]));
        }
        out
    }

    pub fn dominance_frontiers(&self) -> BTreeMap<BlockId, BTreeSet<BlockId>> {
        // Bitset Internally (Phase W): same runner algorithm and results,
        // but reachable() is computed once (the old code recomputed it
        // per predecessor filter - quadratic blowup on giant functions).
        let idom = self.idom();
        let reachable = self.reachable();
        let blocks: Vec<BlockId> = reachable.iter().copied().collect();
        let n = blocks.len();
        let index: BTreeMap<BlockId, usize> =
            blocks.iter().enumerate().map(|(i, b)| (*b, i)).collect();
        let words = n.div_ceil(64);
        let mut df_bits: Vec<Vec<u64>> = vec![vec![0u64; words]; n];
        for (bi, b) in blocks.iter().enumerate() {
            let preds: Vec<usize> = self
                .blocks
                .get(b)
                .map(|blk| {
                    blk.preds
                        .iter()
                        .filter_map(|p| index.get(p).copied())
                        .collect()
                })
                .unwrap_or_default();
            if preds.len() >= 2 {
                let stop = idom
                    .get(b)
                    .copied()
                    .flatten()
                    .and_then(|s| index.get(&s).copied());
                for &p in &preds {
                    let mut runner = p;
                    loop {
                        if Some(runner) == stop {
                            break;
                        }
                        let word = &mut df_bits[runner][bi / 64];
                        let mask = 1u64 << (bi % 64);
                        if *word & mask != 0 {
                            break;
                        }
                        *word |= mask;
                        match idom.get(&blocks[runner]).copied().flatten() {
                            Some(next) if next != blocks[runner] => match index.get(&next) {
                                Some(&ni) => runner = ni,
                                None => break,
                            },
                            _ => break,
                        }
                    }
                }
            }
        }
        let mut df: BTreeMap<BlockId, BTreeSet<BlockId>> = BTreeMap::new();
        for (i, b) in blocks.iter().enumerate() {
            let mut set = BTreeSet::new();
            for (j, other) in blocks.iter().enumerate() {
                if df_bits[i][j / 64] >> (j % 64) & 1 == 1 {
                    set.insert(*other);
                }
            }
            df.insert(*b, set);
        }
        df
    }

    pub fn dominates(&self, a: BlockId, b: BlockId) -> bool {
        self.dominators()
            .get(&b)
            .is_some_and(|set| set.contains(&a))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// entry -> {then, else} -> join
    fn diamond() -> Cfg {
        let mut cfg = Cfg::new(BlockId::new(0));
        for i in 0..4u64 {
            cfg.add_block(BlockId::new(i), Terminator::Return);
        }
        cfg.add_edge(BlockId::new(0), BlockId::new(1));
        cfg.add_edge(BlockId::new(0), BlockId::new(2));
        cfg.add_edge(BlockId::new(1), BlockId::new(3));
        cfg.add_edge(BlockId::new(2), BlockId::new(3));
        cfg
    }

    #[test]
    fn diamond_dominators() {
        let cfg = diamond();
        let dom = cfg.dominators();
        assert_eq!(
            dom[&BlockId::new(3)],
            BTreeSet::from([BlockId::new(0), BlockId::new(3),])
        );
        let idom = cfg.idom();
        assert_eq!(idom[&BlockId::new(3)], Some(BlockId::new(0)));
    }

    #[test]
    fn diamond_dominance_frontier() {
        let cfg = diamond();
        let df = cfg.dominance_frontiers();
        assert!(df[&BlockId::new(1)].contains(&BlockId::new(3)));
        assert!(df[&BlockId::new(2)].contains(&BlockId::new(3)));
        assert!(df[&BlockId::new(0)].is_empty());
    }

    #[test]
    fn loop_has_frontier_on_header() {
        // 0 -> 1 -> 2 -> 1, and 2 -> 3
        let mut cfg = Cfg::new(BlockId::new(0));
        for i in 0..4u64 {
            cfg.add_block(BlockId::new(i), Terminator::Return);
        }
        cfg.add_edge(BlockId::new(0), BlockId::new(1));
        cfg.add_edge(BlockId::new(1), BlockId::new(2));
        cfg.add_edge(BlockId::new(2), BlockId::new(1));
        cfg.add_edge(BlockId::new(2), BlockId::new(3));
        let df = cfg.dominance_frontiers();
        assert!(df[&BlockId::new(2)].contains(&BlockId::new(1)));
    }
}
