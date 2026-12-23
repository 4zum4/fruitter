//! Cross-reference index (Plan v12 Phase 1, risk #3): **direct call**
//! xrefs (from `LirOp::Call` with a concrete target) are kept strictly
//! separate from **selector/pool candidates** (GDT / switchable calls and
//! pool mentions), so the UI never presents a guess as a proven edge.

use fruitter_core::ids::{ClassId, FuncId, PoolIdx};
use fruitter_core::lir::LirOp;
use fruitter_core::snapshot::{PoolEntry, SnapshotModel};
use std::collections::BTreeMap;

/// Pool indices at/above this are supplementary heap strings, not
/// ObjectPool slots (mirrors the GUI `HEAP_POOL_BASE`, v12.3 #4).
pub const HEAP_POOL_BASE: u64 = 0x4000_0000;

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub struct CallXref {
    pub func: FuncId,
    pub addr: u64,
}

#[derive(Debug, Default, Clone, serde::Serialize, serde::Deserialize)]
pub struct XrefIndex {
    /// Proven `bl` targets: callee -> call sites.
    pub direct_callers: BTreeMap<FuncId, Vec<CallXref>>,
    /// Proven `bl` targets: caller -> callees.
    pub direct_callees: BTreeMap<FuncId, Vec<CallXref>>,
    /// Pool entries referenced by a function (`[pp+0x..]` / structured refs).
    pub pool_xrefs: BTreeMap<PoolIdx, Vec<FuncId>>,
    /// Plan v13 #4: exact `[pp+0x..]` load sites per pool entry
    /// (`(referencing function, instruction address)`), so clicking a
    /// string xref lands on the very instruction that loads it instead
    /// of the function entry. Built from `LirInstruction::pool_refs()`;
    /// `pool_xrefs`/`pool_users` are kept unchanged for older callers.
    pub pool_xref_sites: BTreeMap<PoolIdx, Vec<CallXref>>,
    /// Exact instruction sites where a function loads a `PoolEntry::FunctionRef`
    /// or `PoolEntry::Closure` targeting this `FuncId` (strictly separate from
    /// proven `direct_callers`).
    #[serde(default)]
    pub func_pool_refs: BTreeMap<FuncId, Vec<CallXref>>,
    /// Selector-name mentions (NOT proven calls): selector -> functions.
    pub selector_matches: BTreeMap<String, Vec<FuncId>>,
    pub class_methods: BTreeMap<ClassId, Vec<FuncId>>,
    pub library_classes: BTreeMap<String, Vec<ClassId>>,
}

impl XrefIndex {
    pub fn build(model: &SnapshotModel) -> Self {
        let mut idx = XrefIndex::default();
        for f in model.functions.values() {
            let internal_addrs: std::collections::HashSet<u64> =
                f.instructions.iter().map(|i| i.addr).collect();
            for ins in &f.instructions {
                if let LirOp::Call(c) = &ins.op
                    && let Some(target) = c.target
                {
                    let callee = FuncId::new(target);
                    idx.direct_callers
                        .entry(callee)
                        .or_default()
                        .push(CallXref {
                            func: f.id,
                            addr: ins.addr,
                        });
                    idx.direct_callees.entry(f.id).or_default().push(CallXref {
                        func: callee,
                        addr: ins.addr,
                    });
                } else if let LirOp::Branch {
                    target: Some(target),
                    ..
                } = &ins.op
                {
                    let callee = FuncId::new(*target);
                    if callee != f.id
                        && !internal_addrs.contains(target)
                        && model.functions.contains_key(&callee)
                    {
                        idx.direct_callers
                            .entry(callee)
                            .or_default()
                            .push(CallXref {
                                func: f.id,
                                addr: ins.addr,
                            });
                        idx.direct_callees.entry(f.id).or_default().push(CallXref {
                            func: callee,
                            addr: ins.addr,
                        });
                    }
                }
            }
            for p in &f.pool_refs {
                idx.pool_xrefs.entry(*p).or_default().push(f.id);
            }
            // Plan v13 #4: exact instruction sites for `[pp+0x..]` refs.
            for ins in &f.instructions {
                for p in ins.pool_refs() {
                    idx.pool_xref_sites.entry(p).or_default().push(CallXref {
                        func: f.id,
                        addr: ins.addr,
                    });
                    if let Some(entry) = model.pool.get(&p) {
                        let target_addr = match entry {
                            PoolEntry::FunctionRef { addr, .. }
                            | PoolEntry::Closure { addr, .. }
                                if *addr != 0 =>
                            {
                                Some(*addr)
                            }
                            _ => None,
                        };
                        if let Some(addr) = target_addr {
                            idx.func_pool_refs
                                .entry(FuncId::new(addr))
                                .or_default()
                                .push(CallXref {
                                    func: f.id,
                                    addr: ins.addr,
                                });
                        }
                    }
                }
            }
            for s in &f.selector_calls {
                idx.selector_matches
                    .entry(s.clone())
                    .or_default()
                    .push(f.id);
            }
        }
        for v in idx.direct_callers.values_mut() {
            v.sort();
            v.dedup();
        }
        for v in idx.direct_callees.values_mut() {
            v.sort();
            v.dedup();
        }
        for v in idx.pool_xrefs.values_mut() {
            v.sort();
            v.dedup();
        }
        for v in idx.pool_xref_sites.values_mut() {
            v.sort();
            v.dedup();
        }
        for v in idx.func_pool_refs.values_mut() {
            v.sort();
            v.dedup();
        }
        for v in idx.selector_matches.values_mut() {
            v.sort();
            v.dedup();
        }
        for c in model.classes.values() {
            let mut methods: Vec<FuncId> = c.function_ids.iter().copied().collect();
            methods.sort();
            idx.class_methods.insert(c.id, methods);
            idx.library_classes
                .entry(c.library_uri.clone())
                .or_default()
                .push(c.id);
        }
        for v in idx.library_classes.values_mut() {
            v.sort();
            v.dedup();
        }
        // Plan v14 #3: return Vec over-allocation from push-doubling.
        idx.shrink_to_fit();
        idx
    }

    /// Plan v14 #3: shrink every posting vec to its exact length.
    pub fn shrink_to_fit(&mut self) {
        for v in self.direct_callers.values_mut() {
            v.shrink_to_fit();
        }
        for v in self.direct_callees.values_mut() {
            v.shrink_to_fit();
        }
        for v in self.pool_xrefs.values_mut() {
            v.shrink_to_fit();
        }
        for v in self.pool_xref_sites.values_mut() {
            v.shrink_to_fit();
        }
        for v in self.func_pool_refs.values_mut() {
            v.shrink_to_fit();
        }
        for v in self.selector_matches.values_mut() {
            v.shrink_to_fit();
        }
        for v in self.class_methods.values_mut() {
            v.shrink_to_fit();
        }
        for v in self.library_classes.values_mut() {
            v.shrink_to_fit();
        }
    }

    pub fn rebuild(&mut self, model: &SnapshotModel) {
        *self = Self::build(model);
    }

    pub fn callers(&self, f: FuncId) -> &[CallXref] {
        self.direct_callers
            .get(&f)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }
    pub fn callees(&self, f: FuncId) -> &[CallXref] {
        self.direct_callees
            .get(&f)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }
    pub fn pool_users(&self, p: PoolIdx) -> &[FuncId] {
        self.pool_xrefs.get(&p).map(Vec::as_slice).unwrap_or(&[])
    }
    /// Plan v13 #4: exact `[pp+0x..]` load sites for a pool entry
    /// (empty when the snapshot only recorded function-level refs).
    pub fn pool_sites(&self, p: PoolIdx) -> &[CallXref] {
        self.pool_xref_sites
            .get(&p)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }
    /// Exact sites loading a `FunctionRef`/`Closure` pool entry targeting `f`.
    pub fn func_pool_refs(&self, f: FuncId) -> &[CallXref] {
        self.func_pool_refs
            .get(&f)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }
    /// Plan v13 #4: ObjectPool entries (`idx < HEAP_POOL_BASE`) whose
    /// string value equals `text` — lets a `[heap]` string (which never
    /// has direct `[pp+..]` sites) resolve to its real pool twins.
    pub fn matching_pp_pools(&self, model: &SnapshotModel, text: &str) -> Vec<PoolIdx> {
        let _ = self;
        model
            .pool
            .iter()
            .filter(|(idx, entry)| {
                u64::from(idx.get()) < HEAP_POOL_BASE
                    && matches!(entry, PoolEntry::String(s) if s == text)
            })
            .map(|(idx, _)| *idx)
            .collect()
    }
    pub fn selector_users(&self, selector: &str) -> &[FuncId] {
        self.selector_matches
            .get(selector)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }
    pub fn direct_edge_count(&self) -> usize {
        self.direct_callees.values().map(Vec::len).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fruitter_core::lir::LirInstruction;
    use fruitter_core::snapshot::{ClassInfo, FunctionInfo};
    use std::collections::BTreeSet;

    #[test]
    fn direct_calls_separated_from_selector_matches() {
        let mut m = SnapshotModel::default();
        let mut caller = FunctionInfo::new(0x1000);
        caller.instructions = vec![LirInstruction::new(
            0x1004,
            "r0 = callee()",
            vec!["bl #0x2000 ; callee".to_owned()],
        )];
        caller.selector_calls.insert("maybeDynamic".into());
        caller.pool_refs.insert(PoolIdx::new(0x20));
        let mut callee = FunctionInfo::new(0x2000);
        callee.raw_name = "callee".into();
        m.functions.insert(caller.id, caller);
        m.functions.insert(callee.id, callee);
        let mut class = ClassInfo {
            id: ClassId::new(7),
            name: "Auth".into(),
            library_uri: "package:app/auth.dart".into(),
            super_name: None,
            interfaces: vec![],
            mixins: vec![],
            size: None,
            source_file: String::new(),
            fields: BTreeSet::new(),
            function_ids: BTreeSet::from([FuncId::new(0x1000)]),
        };
        class.function_ids.insert(FuncId::new(0x2000));
        m.classes.insert(class.id, class);

        let idx = XrefIndex::build(&m);
        // Direct call: caller 0x1000 @0x1004 -> callee 0x2000.
        let callers = idx.callers(FuncId::new(0x2000));
        assert_eq!(callers.len(), 1, "{callers:?}");
        assert_eq!(callers[0].func, FuncId::new(0x1000));
        assert_eq!(callers[0].addr, 0x1004);
        assert_eq!(idx.callees(FuncId::new(0x1000)).len(), 1);
        // Selector mention is NOT a direct edge.
        assert!(
            idx.selector_users("maybeDynamic")
                .contains(&FuncId::new(0x1000))
        );
        assert!(!idx.direct_callers.contains_key(&FuncId::new(0x1000)));
        // Pool + class indexes.
        assert_eq!(idx.pool_users(PoolIdx::new(0x20)), [FuncId::new(0x1000)]);
        assert_eq!(idx.class_methods[&ClassId::new(7)].len(), 2);
        assert_eq!(
            idx.library_classes["package:app/auth.dart"],
            vec![ClassId::new(7)]
        );
    }

    /// Plan v13 #4: pool sites carry the exact `[pp+0x..]` instruction
    /// address, and a `[heap]` string resolves to its ObjectPool twin.
    #[test]
    fn pool_xref_sites_record_exact_instruction_addrs_and_heap_alias() {
        let mut m = SnapshotModel::default();
        let mut caller = FunctionInfo::new(0x1000);
        caller.instructions = vec![
            LirInstruction::new(
                0x1008,
                "r0 = [pp+0x20]",
                vec!["ldr x0, [x27, #0x20]".to_owned()],
            ),
            LirInstruction::new(
                0x1010,
                "r1 = [pp+0x20]",
                vec!["ldr x1, [x27, #0x20]".to_owned()],
            ),
        ];
        caller.pool_refs.insert(PoolIdx::new(0x20));
        m.functions.insert(caller.id, caller);
        m.pool
            .insert(PoolIdx::new(0x20), PoolEntry::String("hello-pp".to_owned()));
        m.pool.insert(
            PoolIdx::new(0x4000_0005),
            PoolEntry::String("hello-pp".to_owned()),
        );
        m.pool
            .insert(PoolIdx::new(0x30), PoolEntry::String("other".to_owned()));

        let idx = XrefIndex::build(&m);
        let sites = idx.pool_sites(PoolIdx::new(0x20));
        assert_eq!(
            sites.iter().map(|s| (s.func, s.addr)).collect::<Vec<_>>(),
            vec![(FuncId::new(0x1000), 0x1008), (FuncId::new(0x1000), 0x1010),],
            "{sites:?}"
        );
        // Legacy function-level index is unchanged.
        assert_eq!(idx.pool_users(PoolIdx::new(0x20)), [FuncId::new(0x1000)]);
        // Heap string has no direct sites but matches its pp twin.
        assert!(idx.pool_sites(PoolIdx::new(0x4000_0005)).is_empty());
        assert_eq!(
            idx.matching_pp_pools(&m, "hello-pp"),
            vec![PoolIdx::new(0x20)]
        );
        assert!(idx.matching_pp_pools(&m, "absent").is_empty());
    }

    #[test]
    fn cross_function_tail_call_branches_are_indexed() {
        let mut m = SnapshotModel::default();
        let mut caller = FunctionInfo::new(0x1000);
        caller.instructions = vec![
            LirInstruction::new(0x1000, "b #0x1008", vec![]), // internal branch
            LirInstruction::new(0x1004, "b #0x2000", vec![]), // tail-call to known func
            LirInstruction::new(0x1008, "b #0x9999", vec![]), // unknown target
        ];
        let mut callee = FunctionInfo::new(0x2000);
        callee.raw_name = "tail_target".into();
        m.functions.insert(caller.id, caller);
        m.functions.insert(callee.id, callee);

        let idx = XrefIndex::build(&m);
        let callers = idx.callers(FuncId::new(0x2000));
        assert_eq!(callers.len(), 1, "{callers:?}");
        assert_eq!(callers[0].func, FuncId::new(0x1000));
        assert_eq!(callers[0].addr, 0x1004);
        assert_eq!(
            idx.callees(FuncId::new(0x1000)),
            &[CallXref {
                func: FuncId::new(0x2000),
                addr: 0x1004
            }]
        );
        assert!(idx.callers(FuncId::new(0x1008)).is_empty());
        assert!(idx.callers(FuncId::new(0x9999)).is_empty());
    }

    #[test]
    fn function_ref_and_closure_pool_entries_tracked_separately() {
        let mut m = SnapshotModel::default();
        let mut f = FunctionInfo::new(0x1000);
        f.instructions = vec![
            LirInstruction::new(
                0x1004,
                "r0 = [pp+0x10]",
                vec!["ldr x0, [x27, #0x10]".to_owned()],
            ),
            LirInstruction::new(
                0x1008,
                "r1 = [pp+0x18]",
                vec!["ldr x1, [x27, #0x18]".to_owned()],
            ),
        ];
        m.functions.insert(f.id, f);
        m.pool.insert(
            PoolIdx::new(0x10),
            PoolEntry::FunctionRef {
                name: "cb".to_owned(),
                addr: 0x3000,
            },
        );
        m.pool.insert(
            PoolIdx::new(0x18),
            PoolEntry::Closure {
                addr: 0x4000,
                owner: "main".to_owned(),
            },
        );
        let idx = XrefIndex::build(&m);
        assert_eq!(
            idx.func_pool_refs(FuncId::new(0x3000)),
            &[CallXref {
                func: FuncId::new(0x1000),
                addr: 0x1004
            }]
        );
        assert_eq!(
            idx.func_pool_refs(FuncId::new(0x4000)),
            &[CallXref {
                func: FuncId::new(0x1000),
                addr: 0x1008
            }]
        );
        assert!(idx.callers(FuncId::new(0x3000)).is_empty());
        assert!(idx.callers(FuncId::new(0x4000)).is_empty());
    }
}
