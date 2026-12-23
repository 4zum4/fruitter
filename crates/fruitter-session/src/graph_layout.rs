//! Headless Sugiyama-style CFG layout (Plan v12 Phase 1/4): back-edges
//! (found via dominators) are cut to a DAG, longest-path layering assigns
//! ranks, dummy nodes carry long edges across layers, and six barycenter
//! sweeps minimize crossings. Output is deterministic and overlap-free.
//! Functions over [`MAX_GRAPH_BLOCKS`] refuse layout unless forced.

use fruitter_core::ids::BlockId;
use fruitter_core::mir::{MirFunction, MirTerminator};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub const MAX_GRAPH_BLOCKS: usize = 400;
/// Max body lines drawn per CFG node — shared with the GUI canvas
/// (`code.rs` `.take(MAX_NODE_LINES)`) so the laid-out node height
/// always matches the rendered text (v12.2 #4).
pub const MAX_NODE_LINES: usize = 24;
/// Nominal node width; real nodes size dynamically between
/// [`NODE_MIN_W`] and [`NODE_MAX_W`] from their longest line (v12.3 #3).
pub const NODE_W: f64 = 300.0;
pub const NODE_MIN_W: f64 = 260.0;
pub const NODE_MAX_W: f64 = 440.0;
/// Width of a dummy (long-edge channel) column — a routing channel,
/// not a full node (v12.3 #3).
pub const DUMMY_W: f64 = 28.0;
pub const H_GAP: f64 = 40.0;
pub const V_GAP: f64 = 56.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EdgeKind {
    Then,
    Otherwise,
    Fallthrough,
    BackEdge,
    Handler,
}

impl EdgeKind {
    pub fn label(self) -> &'static str {
        match self {
            EdgeKind::Then => "then",
            EdgeKind::Otherwise => "otherwise",
            EdgeKind::Fallthrough => "fallthrough",
            EdgeKind::BackEdge => "back-edge",
            EdgeKind::Handler => "exception-handler",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct GraphNode {
    pub block: BlockId,
    pub x: f64,
    pub y: f64,
    pub w: f64,
    pub h: f64,
    pub header: String,
    pub addr: Option<u64>,
    pub is_entry: bool,
    pub is_exit: bool,
    pub is_catch: bool,
    pub is_loop: bool,
    pub lines: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct GraphEdge {
    pub from: BlockId,
    pub to: BlockId,
    pub kind: EdgeKind,
    /// Polyline waypoints (screen/world coords, node-center anchored).
    pub points: Vec<(f64, f64)>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct GraphLayout {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
    pub width: f64,
    pub height: f64,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LayoutError {
    #[error(
        "function has {block_count} blocks (> {MAX_GRAPH_BLOCKS}); force layout or use linear ASM"
    )]
    TooLarge { block_count: usize },
}

/// Cap node body text at [`MAX_NODE_LINES`]: keep the first
/// `MAX_NODE_LINES - 1` lines plus one `... (+N more lines)` summary, so
/// `GraphNode::lines.len()` and `GraphNode::h` agree with what the GUI
/// canvas renders via `.take(MAX_NODE_LINES)` (v12.2 #4).
fn truncate_node_lines(raw: Vec<String>) -> Vec<String> {
    if raw.len() <= MAX_NODE_LINES {
        return raw;
    }
    let total = raw.len();
    let mut out: Vec<String> = raw.into_iter().take(MAX_NODE_LINES - 1).collect();
    out.push(format!(
        "... (+{} more lines)",
        total - (MAX_NODE_LINES - 1)
    ));
    out
}

fn succ_edges(mir: &MirFunction) -> Vec<(BlockId, BlockId, EdgeKind)> {
    let mut out = Vec::new();
    for (bid, block) in &mir.blocks {
        match &block.terminator {
            MirTerminator::Fallthrough(t) => out.push((*bid, *t, EdgeKind::Fallthrough)),
            MirTerminator::Branch {
                then, otherwise, ..
            } => {
                out.push((*bid, *then, EdgeKind::Then));
                if otherwise != then {
                    out.push((*bid, *otherwise, EdgeKind::Otherwise));
                }
            }
            MirTerminator::Return | MirTerminator::Unreachable => {}
        }
    }
    out
}

/// Compute the CFG layout. `node_texts` supplies per-block body lines
/// (ASM text); `handler_blocks` marks catch-entry blocks (exception
/// handler edges are added from the block that contains the handler pc —
/// approximated as an edge from the block textually containing the try
/// range start when available via `f`).
pub fn compute(
    mir: &MirFunction,
    f: Option<&fruitter_core::snapshot::FunctionInfo>,
    node_texts: &BTreeMap<BlockId, Vec<String>>,
    force: bool,
) -> Result<GraphLayout, LayoutError> {
    let block_count = mir.blocks.len();
    let max_blocks = std::env::var("FRUITTER_GRAPH_MAX_BLOCKS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(MAX_GRAPH_BLOCKS);
    if block_count > max_blocks && !force {
        return Err(LayoutError::TooLarge { block_count });
    }
    if block_count == 0 {
        return Ok(GraphLayout::default());
    }

    let cfg = mir.cfg();
    let doms = cfg.dominators();
    let raw_edges = succ_edges(mir);
    let is_back = |from: BlockId, to: BlockId| doms.get(&from).is_some_and(|d| d.contains(&to));

    // Handler blocks + edges (from the region block containing the
    // handler's predecessor instruction — we attach from every block that
    // is inside a try range; bounded and deterministic).
    let mut handler_blocks: BTreeSet<BlockId> = BTreeSet::new();
    let mut handler_edges: Vec<(BlockId, BlockId, EdgeKind)> = Vec::new();
    if let Some(f) = f {
        let addr_to_block: BTreeMap<u64, BlockId> = mir
            .blocks
            .iter()
            .flat_map(|(bid, b)| {
                b.instructions
                    .iter()
                    .filter_map(|i| i.addr.map(|a| (a, *bid)))
            })
            .collect();
        for r in &f.try_ranges {
            let hpc = mir.addr.saturating_add(r.handler_pc_offset);
            let mut best: Option<(u64, BlockId)> = None;
            for (a, bid) in &addr_to_block {
                if *a <= hpc && best.is_none_or(|(ba, _)| *a >= ba) {
                    best = Some((*a, *bid));
                }
            }
            if let Some((_, hb)) = best {
                handler_blocks.insert(hb);
                // Edge from the first block inside the try range.
                let tpc = mir.addr.saturating_add(r.start_pc_offset);
                let mut src: Option<BlockId> = None;
                for (a, bid) in &addr_to_block {
                    if *a >= tpc {
                        src = Some(*bid);
                        break;
                    }
                }
                if let Some(s) = src
                    && s != hb
                {
                    handler_edges.push((s, hb, EdgeKind::Handler));
                }
            }
        }
    }
    let loop_headers: BTreeSet<BlockId> = raw_edges
        .iter()
        .filter(|(a, b, _)| is_back(*a, *b))
        .map(|(_, b, _)| *b)
        .collect();

    // DAG edges (control flow minus back-edges). Handler edges already
    // point "forward" into handlers; include them in layering only when
    // they do not create a cycle with the DAG (checked via layering pass
    // tolerance: cycles fall back to layer 0 insertion order).
    let dag_edges: Vec<(BlockId, BlockId, EdgeKind)> = raw_edges
        .iter()
        .copied()
        .filter(|(a, b, _)| !is_back(*a, *b))
        .chain(handler_edges.iter().copied())
        .collect();

    // Longest-path layering over the DAG (Kahn; leftovers -> layer 0+).
    let blocks: Vec<BlockId> = mir.blocks.keys().copied().collect();
    let mut layer: BTreeMap<BlockId, usize> = blocks.iter().map(|b| (*b, 0)).collect();
    let mut indeg: BTreeMap<BlockId, usize> = blocks.iter().map(|b| (*b, 0)).collect();
    let mut dag_succ: BTreeMap<BlockId, Vec<BlockId>> = BTreeMap::new();
    for (a, b, _) in &dag_edges {
        if a != b {
            *indeg.entry(*b).or_default() += 1;
            dag_succ.entry(*a).or_default().push(*b);
        }
    }
    let mut queue: VecDeque<BlockId> = blocks.iter().copied().filter(|b| indeg[b] == 0).collect();
    let mut processed = BTreeSet::new();
    while let Some(n) = queue.pop_front() {
        if !processed.insert(n) {
            continue;
        }
        for s in dag_succ.get(&n).cloned().unwrap_or_default() {
            let nl = layer[&n] + 1;
            if nl > layer[&s] {
                layer.insert(s, nl);
            }
            let d = indeg.entry(s).or_default();
            *d = d.saturating_sub(1);
            if *d == 0 {
                queue.push_back(s);
            }
        }
    }
    // Any unprocessed cycle members keep layer 0-based max+1 placement by
    // relaxing a bounded number of rounds (deterministic).
    for _ in 0..blocks.len() {
        let mut changed = false;
        for (a, b, _) in &dag_edges {
            if a != b && layer[b] <= layer[a] {
                layer.insert(*b, layer[a] + 1);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    let max_layer = layer.values().copied().max().unwrap_or(0);

    // Layer membership with dummy nodes for long edges.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    enum LNode {
        Real(BlockId),
        /// (edge index, layer index): a long edge needs one dummy per
        /// intermediate layer, and keying by edge alone made every
        /// layer overwrite the same coord slot (v12.2 #4).
        Dummy(usize, usize),
    }
    let mut layers: Vec<Vec<LNode>> = vec![Vec::new(); max_layer + 1];
    for b in &blocks {
        layers[layer[b]].push(LNode::Real(*b));
    }
    // dummy per (edge, intermediate layer)
    let mut dummy_at: BTreeMap<(usize, usize), LNode> = BTreeMap::new();
    for (ei, (a, b, _)) in dag_edges.iter().enumerate() {
        let (la, lb) = (layer[a], layer[b]);
        if lb > la + 1 {
            for (l, layer_vec) in layers.iter_mut().enumerate().skip(la + 1).take(lb - la - 1) {
                let d = LNode::Dummy(ei, l);
                layer_vec.push(d);
                dummy_at.insert((ei, l), d);
            }
        }
    }
    for l in layers.iter_mut() {
        l.sort();
    }
    // Adjacency for barycenter: neighbors of a node in adjacent layers.
    let pos_in_layer = |layers: &[Vec<LNode>], n: LNode| -> Option<usize> {
        layers.iter().find_map(|l| l.iter().position(|x| *x == n))
    };
    let neighbors: BTreeMap<LNode, Vec<(LNode, i32)>> = {
        let mut m: BTreeMap<LNode, Vec<(LNode, i32)>> = BTreeMap::new();
        for (ei, (a, b, _)) in dag_edges.iter().enumerate() {
            let (la, lb) = (layer[a], layer[b]);
            let mut prev = LNode::Real(*a);
            for l in (la + 1)..lb {
                let d = dummy_at[&(ei, l)];
                m.entry(prev).or_default().push((d, 1));
                m.entry(d).or_default().push((prev, -1));
                prev = d;
            }
            m.entry(prev).or_default().push((LNode::Real(*b), 1));
            m.entry(LNode::Real(*b)).or_default().push((prev, -1));
        }
        m
    };
    let _ = pos_in_layer;
    // Six barycenter sweeps (down then up), deterministic tie-breaks.
    for sweep in 0..6 {
        let down = sweep % 2 == 0;
        let range: Vec<usize> = if down {
            (0..layers.len()).collect()
        } else {
            (0..layers.len()).rev().collect()
        };
        for li in range {
            let adj_layer = if down {
                li.checked_sub(1)
            } else if li + 1 < layers.len() {
                Some(li + 1)
            } else {
                None
            };
            let Some(al) = adj_layer else { continue };
            let mut keyed: Vec<(f64, LNode)> = Vec::with_capacity(layers[li].len());
            for n in &layers[li] {
                let mut sum = 0.0f64;
                let mut cnt = 0.0f64;
                if let Some(ns) = neighbors.get(n) {
                    for (nb, dir) in ns {
                        let want_up = *dir < 0; // neighbor in previous layer
                        let in_adj = layers[al].contains(nb);
                        if ((down && want_up) || (!down && !want_up) || in_adj)
                            && let Some(p) = layers[al].iter().position(|x| x == nb)
                        {
                            sum += p as f64;
                            cnt += 1.0;
                        }
                    }
                }
                let key = if cnt > 0.0 {
                    sum / cnt
                } else {
                    layers[li].iter().position(|x| x == n).unwrap_or(0) as f64
                };
                keyed.push((key, *n));
            }
            keyed.sort_by(|a, b| {
                a.0.partial_cmp(&b.0)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| a.1.cmp(&b.1))
            });
            layers[li] = keyed.into_iter().map(|(_, n)| n).collect();
        }
    }

    // Coordinates: per-layer height = max real node height in layer.
    // Height is computed from the *displayed* (truncated) line count so
    // the frame never exceeds what the canvas draws (v12.2 #4).
    let display_lines = |bid: BlockId| -> usize {
        node_texts
            .get(&bid)
            .map_or(0, |v| v.len().min(MAX_NODE_LINES))
    };
    let node_height = |bid: BlockId| -> f64 { 22.0 + (display_lines(bid) as f64) * 13.0 + 8.0 };
    // Dynamic node width from the longest displayed line (v12.3 #3):
    // long ASM lines with comments get room, short blocks stay compact.
    let node_width = |bid: BlockId| -> f64 {
        let max_chars = node_texts
            .get(&bid)
            .map(|v| {
                v.iter()
                    .take(MAX_NODE_LINES)
                    .map(|l| l.chars().count())
                    .max()
                    .unwrap_or(0)
            })
            .unwrap_or(0);
        ((max_chars as f64) * 6.4 + 20.0).clamp(NODE_MIN_W, NODE_MAX_W)
    };
    let lnode_width = |n: &LNode| -> f64 {
        match n {
            LNode::Real(b) => node_width(*b),
            LNode::Dummy(..) => DUMMY_W,
        }
    };
    let gap_after = |n: &LNode| -> f64 {
        match n {
            LNode::Real(_) => H_GAP,
            LNode::Dummy(..) => 12.0,
        }
    };
    // Back-edge gutters live left of the leftmost column: reserve room
    // up front so routed back-edges are inside the layout bounds.
    let back_count = raw_edges.iter().filter(|(a, b, _)| is_back(*a, *b)).count();
    let x_offset = 10.0 + (back_count as f64) * 14.0 + 14.0;
    let mut coords: BTreeMap<LNode, (f64, f64)> = BTreeMap::new();
    let mut y = 0.0f64;
    let mut layer_y: Vec<f64> = Vec::new();
    let mut layer_h: Vec<f64> = Vec::new();
    for l in &layers {
        layer_y.push(y);
        let h = l
            .iter()
            .filter_map(|n| match n {
                LNode::Real(b) => Some(node_height(*b)),
                LNode::Dummy(..) => None,
            })
            .fold(30.0f64, f64::max);
        layer_h.push(h);
        y += h + V_GAP;
    }
    let total_height = if layer_y.is_empty() { 0.0 } else { y - V_GAP };
    for (li, l) in layers.iter().enumerate() {
        let mut x = x_offset;
        for n in l.iter() {
            coords.insert(*n, (x, layer_y[li]));
            x += lnode_width(n) + gap_after(n);
        }
    }
    // Barycenter centering (v12.3 #3): shift each layer so its center
    // tracks the mean center of its neighbours in the adjacent layer,
    // then push right to resolve any overlaps the shift created.
    let center_of = |coords: &BTreeMap<LNode, (f64, f64)>, n: LNode| -> f64 {
        coords[&n].0 + lnode_width(&n) / 2.0
    };
    for _pass in 0..2 {
        for down in [true, false] {
            let range: Vec<usize> = if down {
                (0..layers.len()).collect()
            } else {
                (0..layers.len()).rev().collect()
            };
            for li in range {
                let Some(al) = (if down {
                    li.checked_sub(1)
                } else if li + 1 < layers.len() {
                    Some(li + 1)
                } else {
                    None
                }) else {
                    continue;
                };
                let adj_set: BTreeSet<LNode> = layers[al].iter().copied().collect();
                let mut desired_sum = 0.0f64;
                let mut desired_cnt = 0.0f64;
                for n in &layers[li] {
                    if let Some(ns) = neighbors.get(n) {
                        for (nb, _) in ns {
                            if adj_set.contains(nb) {
                                desired_sum += center_of(&coords, *nb);
                                desired_cnt += 1.0;
                            }
                        }
                    }
                }
                if desired_cnt == 0.0 || layers[li].is_empty() {
                    continue;
                }
                let desired = desired_sum / desired_cnt;
                let current = layers[li]
                    .iter()
                    .map(|n| center_of(&coords, *n))
                    .sum::<f64>()
                    / layers[li].len() as f64;
                let shift = desired - current;
                if shift == 0.0 {
                    continue;
                }
                for n in &layers[li] {
                    let c = coords.get_mut(n).unwrap();
                    c.0 += shift;
                }
                // Clamp to the reserved left margin, then de-overlap.
                let min_x = layers[li]
                    .iter()
                    .map(|n| coords[n].0)
                    .fold(f64::INFINITY, f64::min);
                if min_x < x_offset {
                    let fix = x_offset - min_x;
                    for n in &layers[li] {
                        coords.get_mut(n).unwrap().0 += fix;
                    }
                }
                let mut prev_end: Option<f64> = None;
                for n in &layers[li] {
                    let c = coords.get_mut(n).unwrap();
                    if let Some(pe) = prev_end
                        && c.0 < pe
                    {
                        c.0 = pe;
                    }
                    prev_end = Some(c.0 + lnode_width(n) + gap_after(n));
                }
            }
        }
    }
    let mut total_width = x_offset;
    for (n, (x, _)) in &coords {
        total_width = total_width.max(x + lnode_width(n));
    }
    // Self-loops bulge right of their node; reserve a margin for them.
    total_width += 24.0;

    let exits: BTreeSet<BlockId> = mir
        .blocks
        .iter()
        .filter(|(_, b)| {
            matches!(
                b.terminator,
                MirTerminator::Return | MirTerminator::Unreachable
            )
        })
        .map(|(id, _)| *id)
        .collect();
    let mut nodes = Vec::new();
    for bid in &blocks {
        let (x, yy) = coords[&LNode::Real(*bid)];
        let addr = mir
            .blocks
            .get(bid)
            .and_then(|b| b.instructions.first().and_then(|i| i.addr));
        nodes.push(GraphNode {
            block: *bid,
            x,
            y: yy,
            w: node_width(*bid),
            h: node_height(*bid),
            header: match addr {
                Some(a) => format!("B{} @ 0x{a:x}", bid.get()),
                None => format!("B{}", bid.get()),
            },
            addr,
            is_entry: *bid == mir.entry,
            is_exit: exits.contains(bid),
            is_catch: handler_blocks.contains(bid),
            is_loop: loop_headers.contains(bid),
            lines: truncate_node_lines(node_texts.get(bid).cloned().unwrap_or_default()),
        });
    }
    nodes.sort_by_key(|n| n.block);

    let node_by_id: BTreeMap<BlockId, &GraphNode> = nodes.iter().map(|n| (n.block, n)).collect();
    // Separated ports (v12.3 #3): exits fan out by kind, entries are
    // spread evenly across the top edge per incoming edge.
    let out_frac = |kind: EdgeKind| -> f64 {
        match kind {
            EdgeKind::Then => 0.35,
            EdgeKind::Otherwise => 0.65,
            EdgeKind::Fallthrough | EdgeKind::Handler | EdgeKind::BackEdge => 0.5,
        }
    };
    let mut in_port_x: BTreeMap<(BlockId, BlockId, EdgeKind), f64> = BTreeMap::new();
    {
        let mut by_target: BTreeMap<BlockId, Vec<(BlockId, EdgeKind)>> = BTreeMap::new();
        for (a, b, k) in &dag_edges {
            if a != b {
                by_target.entry(*b).or_default().push((*a, *k));
            }
        }
        for (to, preds) in &by_target {
            let mut preds = preds.clone();
            preds.sort();
            preds.dedup();
            let n = preds.len().max(1) as f64;
            if let Some(dst) = node_by_id.get(to) {
                for (i, (from, kind)) in preds.iter().enumerate() {
                    let frac = ((i as f64 + 1.0) / (n + 1.0)).clamp(0.18, 0.82);
                    in_port_x.insert((*from, *to, *kind), dst.x + dst.w * frac);
                }
            }
        }
    }
    // Per-edge horizontal track index within each inter-layer gap, so
    // parallel edges do not draw on top of each other.
    let mut track_of: BTreeMap<usize, usize> = BTreeMap::new();
    {
        let mut groups: BTreeMap<usize, Vec<(f64, usize)>> = BTreeMap::new();
        for (ei, (a, _, k)) in dag_edges.iter().enumerate() {
            if let Some(n) = node_by_id.get(a) {
                groups
                    .entry(layer[a])
                    .or_default()
                    .push((n.x + n.w * out_frac(*k), ei));
            }
        }
        for (_, mut v) in groups {
            v.sort_by(|x, y| {
                x.0.partial_cmp(&y.0)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| x.1.cmp(&y.1))
            });
            for (idx, (_, ei)) in v.into_iter().enumerate() {
                track_of.insert(ei, idx);
            }
        }
    }
    let right_edge_x = total_width;
    let mut back_idx = 0usize;
    let mut edges = Vec::new();
    let mut emit_edge = |from: BlockId, to: BlockId, kind: EdgeKind, ei: Option<usize>| {
        if from == to {
            // Self-loop: small loop on the right side of the node.
            if let Some(n) = node_by_id.get(&from) {
                let (cx, cy) = (n.x + n.w, n.y + n.h / 2.0);
                edges.push(GraphEdge {
                    from,
                    to,
                    kind,
                    points: vec![
                        (cx, cy - 8.0),
                        (cx + 18.0, cy - 8.0),
                        (cx + 18.0, cy + 8.0),
                        (cx, cy + 8.0),
                    ],
                });
            }
            return;
        }
        let (Some(a), Some(b)) = (node_by_id.get(&from), node_by_id.get(&to)) else {
            return;
        };
        let pts: Vec<(f64, f64)> = if kind == EdgeKind::BackEdge {
            // Own gutter track on the left, spaced per back-edge.
            let gx = 10.0 + (back_idx as f64) * 14.0;
            back_idx += 1;
            vec![
                (a.x, a.y + a.h / 2.0),
                (gx, a.y + a.h / 2.0),
                (gx, b.y + b.h / 2.0),
                (b.x, b.y + b.h / 2.0),
            ]
        } else {
            let out_x = a.x + a.w * out_frac(kind);
            let in_x = in_port_x
                .get(&(from, to, kind))
                .copied()
                .unwrap_or_else(|| b.x + b.w / 2.0);
            let (la, lb) = (layer[&from], layer[&to]);
            if lb <= la {
                // Non-forward edge (handler oddity): route around the
                // right side, still Manhattan.
                let gx = right_edge_x - 12.0;
                vec![
                    (out_x, a.y + a.h),
                    (out_x, a.y + a.h + 14.0),
                    (gx, a.y + a.h + 14.0),
                    (gx, b.y - 14.0),
                    (in_x, b.y - 14.0),
                    (in_x, b.y),
                ]
            } else {
                // Orthogonal (Manhattan) routing: vertical out of the
                // source port to this gap's track, horizontal to the
                // dummy channel (or the entry port), vertical straight
                // through each intermediate layer's dummy slot, repeat.
                let track_off =
                    ((track_of.get(&ei.unwrap_or(0)).copied().unwrap_or(0) % 4) as f64) * 9.0;
                let mut pts = vec![(out_x, a.y + a.h)];
                let mut cur_x = out_x;
                for l in (la + 1)..=lb {
                    let gap_top = if l == la + 1 {
                        a.y + a.h
                    } else {
                        layer_y[l - 1] + layer_h[l - 1]
                    };
                    let track_y = gap_top + 14.0 + track_off;
                    let channel_x = if l < lb {
                        match ei.and_then(|e| dummy_at.get(&(e, l))) {
                            Some(d) => coords[d].0 + DUMMY_W / 2.0,
                            None => in_x,
                        }
                    } else {
                        in_x
                    };
                    pts.push((cur_x, track_y));
                    pts.push((channel_x, track_y));
                    cur_x = channel_x;
                    if l < lb {
                        pts.push((channel_x, layer_y[l] + layer_h[l]));
                    }
                }
                pts.push((in_x, b.y));
                pts
            }
        };
        // Drop consecutive duplicates from collinear corner joins.
        let mut clean: Vec<(f64, f64)> = Vec::with_capacity(pts.len());
        for p in pts {
            if clean.last() != Some(&p) {
                clean.push(p);
            }
        }
        edges.push(GraphEdge {
            from,
            to,
            kind,
            points: clean,
        });
    };
    for (ei, (a, b, k)) in dag_edges.iter().enumerate() {
        emit_edge(*a, *b, *k, Some(ei));
    }
    for (a, b, _) in raw_edges.iter().filter(|(x, y, _)| is_back(*x, *y)) {
        emit_edge(*a, *b, EdgeKind::BackEdge, None);
    }
    edges.sort_by_key(|e| (e.from, e.to, e.kind));

    Ok(GraphLayout {
        nodes,
        edges,
        width: total_width,
        height: total_height,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use fruitter_core::ids::{FuncId, ValueId};
    use fruitter_core::mir::{
        BranchCond, MirArg, MirBlock, MirFunction, MirInstr, MirOp, MirTerminator,
    };
    use fruitter_core::types::{DartType, Representation};

    fn ins(id: usize, addr: u64, op: MirOp, def: Option<u64>) -> MirInstr {
        MirInstr {
            id,
            addr: Some(addr),
            op,
            def: def.map(ValueId::new),
            uses: vec![],
            ty: DartType::bottom(),
            repr: Representation::Unknown,
        }
    }

    fn block(id: u64, ins: Vec<MirInstr>, term: MirTerminator) -> MirBlock {
        MirBlock {
            id: BlockId::new(id),
            phis: vec![],
            instructions: ins,
            terminator: term,
        }
    }

    fn diamond() -> MirFunction {
        let mut mir = MirFunction {
            func_id: FuncId::new(0x1000),
            addr: 0x1000,
            name: "d".into(),
            entry: BlockId::new(0),
            params: vec![],
            blocks: BTreeMap::new(),
            instructions: vec![],
            value_info: BTreeMap::new(),
            owner_class_id: None,
            this_value: None,
            opaque_count: 0,
            unresolved_reg_count: 0,
        };
        mir.blocks.insert(
            BlockId::new(0),
            block(
                0,
                vec![ins(0, 0x1000, MirOp::ConstInt { value: 1 }, Some(0))],
                MirTerminator::Branch {
                    cond: BranchCond::Zero(MirArg::Val(ValueId::new(0))),
                    then: BlockId::new(1),
                    otherwise: BlockId::new(2),
                },
            ),
        );
        mir.blocks.insert(
            BlockId::new(1),
            block(
                1,
                vec![ins(1, 0x1010, MirOp::ConstInt { value: 2 }, Some(1))],
                MirTerminator::Fallthrough(BlockId::new(3)),
            ),
        );
        mir.blocks.insert(
            BlockId::new(2),
            block(
                2,
                vec![ins(2, 0x1020, MirOp::ConstInt { value: 3 }, Some(2))],
                MirTerminator::Fallthrough(BlockId::new(3)),
            ),
        );
        mir.blocks.insert(
            BlockId::new(3),
            block(
                3,
                vec![ins(3, 0x1030, MirOp::Return(Some(ValueId::new(0))), None)],
                MirTerminator::Return,
            ),
        );
        mir.instructions = mir
            .blocks
            .values()
            .flat_map(|b| b.instructions.clone())
            .collect();
        mir
    }

    fn texts(mir: &MirFunction) -> BTreeMap<BlockId, Vec<String>> {
        mir.blocks
            .iter()
            .map(|(b, blk)| {
                (
                    *b,
                    blk.instructions.iter().map(|_| "x".to_string()).collect(),
                )
            })
            .collect()
    }

    #[test]
    fn diamond_layout_no_overlap_deterministic() {
        let mir = diamond();
        let a = compute(&mir, None, &texts(&mir), false).unwrap();
        let b = compute(&mir, None, &texts(&mir), false).unwrap();
        assert_eq!(a, b, "layout must be deterministic");
        assert_eq!(a.nodes.len(), 4);
        for i in 0..a.nodes.len() {
            for j in (i + 1)..a.nodes.len() {
                let (p, q) = (&a.nodes[i], &a.nodes[j]);
                let overlap =
                    p.x < q.x + q.w && q.x < p.x + p.w && p.y < q.y + q.h && q.y < p.y + p.h;
                assert!(!overlap, "nodes {:?} and {:?} overlap", p.block, q.block);
            }
        }
        // entry on top, join at bottom
        let by = |id: u64| {
            a.nodes
                .iter()
                .find(|n| n.block == BlockId::new(id))
                .unwrap()
        };
        assert!(by(0).y < by(1).y && by(0).y < by(2).y);
        assert!(by(3).y > by(1).y && by(3).y > by(2).y);
        assert!(by(1).x != by(2).x, "branches side by side");
        // edge kinds present
        assert!(a.edges.iter().any(|e| e.kind == EdgeKind::Then));
        assert!(a.edges.iter().any(|e| e.kind == EdgeKind::Otherwise));
        assert!(a.edges.iter().any(|e| e.kind == EdgeKind::Fallthrough));
    }

    #[test]
    fn self_loop_and_scale_guard() {
        let mut mir = diamond();
        // Make block 1 loop to itself.
        mir.blocks.get_mut(&BlockId::new(1)).unwrap().terminator = MirTerminator::Branch {
            cond: BranchCond::Unknown("x".into()),
            then: BlockId::new(1),
            otherwise: BlockId::new(3),
        };
        let a = compute(&mir, None, &texts(&mir), false).unwrap();
        assert!(
            a.nodes
                .iter()
                .find(|n| n.block == BlockId::new(1))
                .unwrap()
                .is_loop
        );
        assert!(
            a.edges
                .iter()
                .any(|e| e.kind == EdgeKind::BackEdge && e.from == e.to)
        );

        // Scale guard: >400 blocks refused unless forced.
        let mut big = diamond();
        big.blocks.clear();
        for i in 0..405u64 {
            big.blocks.insert(
                BlockId::new(i),
                block(
                    i,
                    vec![],
                    if i + 1 < 405 {
                        MirTerminator::Fallthrough(BlockId::new(i + 1))
                    } else {
                        MirTerminator::Return
                    },
                ),
            );
        }
        match compute(&big, None, &BTreeMap::new(), false) {
            Err(LayoutError::TooLarge { block_count }) => assert_eq!(block_count, 405),
            other => panic!("expected TooLarge, got {other:?}"),
        }
        assert!(compute(&big, None, &BTreeMap::new(), true).is_ok());
    }

    /// Rule 25 regression (v12.2 #4): a >=3-layer jump edge must route
    /// through distinct per-layer dummies with strictly increasing y
    /// (the old `Dummy(edge)` key overwrote coords per layer), and a
    /// 200-line block must render at most MAX_NODE_LINES lines/height.
    #[test]
    fn multi_layer_long_edge_has_strictly_increasing_waypoints_and_bounded_height() {
        // Chain B0 -> B1 -> B2 -> B3 plus a long edge B0 -> B3.
        let mut mir = MirFunction {
            func_id: FuncId::new(0x4000),
            addr: 0x4000,
            name: "chain".into(),
            entry: BlockId::new(0),
            params: vec![],
            blocks: BTreeMap::new(),
            instructions: vec![],
            value_info: BTreeMap::new(),
            owner_class_id: None,
            this_value: None,
            opaque_count: 0,
            unresolved_reg_count: 0,
        };
        let one =
            |id: u64, addr: u64| ins(id as usize, addr, MirOp::ConstInt { value: 1 }, Some(id));
        mir.blocks.insert(
            BlockId::new(0),
            block(
                0,
                vec![one(0, 0x4000)],
                MirTerminator::Branch {
                    cond: BranchCond::Zero(MirArg::Val(ValueId::new(0))),
                    then: BlockId::new(1),
                    otherwise: BlockId::new(3),
                },
            ),
        );
        mir.blocks.insert(
            BlockId::new(1),
            block(
                1,
                vec![one(1, 0x4010)],
                MirTerminator::Fallthrough(BlockId::new(2)),
            ),
        );
        mir.blocks.insert(
            BlockId::new(2),
            block(
                2,
                vec![one(2, 0x4020)],
                MirTerminator::Fallthrough(BlockId::new(3)),
            ),
        );
        mir.blocks.insert(
            BlockId::new(3),
            block(
                3,
                vec![ins(3, 0x4030, MirOp::Return(None), None)],
                MirTerminator::Return,
            ),
        );
        mir.instructions = mir
            .blocks
            .values()
            .flat_map(|b| b.instructions.clone())
            .collect();

        let mut node_texts = texts(&mir);
        node_texts.insert(
            BlockId::new(1),
            (0..200).map(|i| format!("asm line {i}")).collect(),
        );
        let layout = compute(&mir, None, &node_texts, false).unwrap();

        let edge = layout
            .edges
            .iter()
            .find(|e| e.from == BlockId::new(0) && e.to == BlockId::new(3))
            .expect("long edge B0->B3 present");
        assert!(
            edge.points.len() >= 4,
            "long edge must route through per-layer waypoints: {:?}",
            edge.points
        );
        // v12.3 orthogonal routing: y is non-decreasing (horizontal
        // track segments keep y), never folds back upward.
        for w in edge.points.windows(2) {
            assert!(
                w[1].1 >= w[0].1,
                "waypoint y must be non-decreasing (no fold-back): {:?}",
                edge.points
            );
        }
        assert!(
            edge.points.last().unwrap().1 > edge.points.first().unwrap().1,
            "long edge must end below its start: {:?}",
            edge.points
        );
        let b1 = layout
            .nodes
            .iter()
            .find(|n| n.block == BlockId::new(1))
            .unwrap();
        assert_eq!(b1.lines.len(), MAX_NODE_LINES);
        assert!(
            b1.lines.last().unwrap().contains("+177 more lines"),
            "truncation summary: {:?}",
            b1.lines.last()
        );
        assert!(
            b1.h <= 22.0 + (MAX_NODE_LINES as f64) * 13.0 + 16.0,
            "node height {} exceeds MAX_NODE_LINES budget",
            b1.h
        );
    }

    /// v12.3 #3 regression: on a branching graph with a long edge and a
    /// back-edge, every edge must be axis-aligned (Manhattan), no two
    /// nodes may overlap, and no segment may cut through the interior
    /// of an unrelated node.
    #[test]
    fn orthogonal_routing_no_overlap_no_through_nodes() {
        let mk = |name: &str, addr: u64| MirFunction {
            func_id: FuncId::new(addr),
            addr,
            name: name.into(),
            entry: BlockId::new(0),
            params: vec![],
            blocks: BTreeMap::new(),
            instructions: vec![],
            value_info: BTreeMap::new(),
            owner_class_id: None,
            this_value: None,
            opaque_count: 0,
            unresolved_reg_count: 0,
        };
        let one =
            |id: u64, addr: u64| ins(id as usize, addr, MirOp::ConstInt { value: 1 }, Some(id));
        let mut mir = mk("branchy", 0x8000);
        let br = |then: u64, otherwise: u64| MirTerminator::Branch {
            cond: BranchCond::Zero(MirArg::Val(ValueId::new(0))),
            then: BlockId::new(then),
            otherwise: BlockId::new(otherwise),
        };
        mir.blocks
            .insert(BlockId::new(0), block(0, vec![one(0, 0x8000)], br(1, 2)));
        mir.blocks.insert(
            BlockId::new(1),
            block(
                1,
                vec![one(1, 0x8010)],
                MirTerminator::Fallthrough(BlockId::new(3)),
            ),
        );
        // B2 jumps long into B4 (skipping B3's layer) via a fallthrough.
        mir.blocks.insert(
            BlockId::new(2),
            block(
                2,
                vec![one(2, 0x8020)],
                MirTerminator::Fallthrough(BlockId::new(4)),
            ),
        );
        // B3 loops back to B1, otherwise exits to B4.
        mir.blocks
            .insert(BlockId::new(3), block(3, vec![one(3, 0x8030)], br(1, 4)));
        mir.blocks.insert(
            BlockId::new(4),
            block(
                4,
                vec![ins(4, 0x8040, MirOp::Return(None), None)],
                MirTerminator::Return,
            ),
        );
        mir.instructions = mir
            .blocks
            .values()
            .flat_map(|b| b.instructions.clone())
            .collect();
        // Give B1 a long ASM line so its node width grows dynamically.
        let mut node_texts = texts(&mir);
        node_texts.insert(
            BlockId::new(1),
            vec!["ldr x0, [x0, #0x12345678] ; a fairly long comment here".into()],
        );
        let layout = compute(&mir, None, &node_texts, false).unwrap();

        // Dynamic width: B1's long line widens it beyond the minimum.
        let b1 = layout
            .nodes
            .iter()
            .find(|n| n.block == BlockId::new(1))
            .unwrap();
        assert!(
            b1.w > NODE_MIN_W,
            "long line must widen node beyond minimum, w={}",
            b1.w
        );
        assert!(b1.w <= NODE_MAX_W);

        // Zero node overlap.
        for i in 0..layout.nodes.len() {
            for j in (i + 1)..layout.nodes.len() {
                let (p, q) = (&layout.nodes[i], &layout.nodes[j]);
                let overlap =
                    p.x < q.x + q.w && q.x < p.x + p.w && p.y < q.y + q.h && q.y < p.y + p.h;
                assert!(!overlap, "nodes {:?} and {:?} overlap", p.block, q.block);
            }
        }

        fn crosses_interior(p: (f64, f64), q: (f64, f64), n: &GraphNode) -> bool {
            let (x1, y1) = p;
            let (x2, y2) = q;
            if x1 == x2 {
                // vertical: x strictly inside, y-intervals overlap interior
                x1 > n.x && x1 < n.x + n.w && y1.min(y2) < n.y + n.h && y1.max(y2) > n.y
            } else if y1 == y2 {
                y1 > n.y && y1 < n.y + n.h && x1.min(x2) < n.x + n.w && x1.max(x2) > n.x
            } else {
                true // diagonal counts as crossing (also fails orthogonality below)
            }
        }

        for e in &layout.edges {
            for w in e.points.windows(2) {
                assert!(
                    w[0].0 == w[1].0 || w[0].1 == w[1].1,
                    "edge {:?}->{:?} segment {:?} must be orthogonal",
                    e.from,
                    e.to,
                    w
                );
                for n in &layout.nodes {
                    if n.block == e.from || n.block == e.to {
                        continue;
                    }
                    assert!(
                        !crosses_interior(w[0], w[1], n),
                        "edge {:?}->{:?} segment {:?} cuts node {:?}",
                        e.from,
                        e.to,
                        w,
                        n.block
                    );
                }
            }
        }
        // The back-edge exists and was routed (left gutter).
        assert!(
            layout
                .edges
                .iter()
                .any(|e| e.kind == EdgeKind::BackEdge && e.from == BlockId::new(3)),
            "back-edge B3->B1 present: {:?}",
            layout.edges
        );
    }
}
