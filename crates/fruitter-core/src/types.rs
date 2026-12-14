//! Finite-height Dart type lattice with mandatory widening. Because the
//! lattice has a fixed maximum height, the worklist dataflow analysis stops by
//! construction — not by an arbitrary iteration cap.

use crate::ids::{ClassId, FuncId, ValueId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const MAX_TYPE_DEPTH: usize = 3;
pub const MAX_UNION_SIZE: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Nullability {
    Unknown,
    NonNull,
    Nullable,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
pub enum Representation {
    #[default]
    Unknown,
    /// Dart object / Smi pointer.
    Tagged,
    /// Raw 64-bit integer in a general purpose register.
    UnboxedInt64,
    /// Raw IEEE-754 f64 in a FP register.
    UnboxedDouble,
    /// Only used when irreconcilable representations meet at a Phi.
    Conflict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PrimitiveKind {
    Smi,
    Int,
    Double,
    Bool,
    String,
    Null,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CoreType {
    Bottom,
    Primitive(PrimitiveKind),
    ExactClass(ClassId),
    List(Box<DartType>),
    Map(Box<DartType>, Box<DartType>),
    Closure {
        arity: u16,
    },
    Union(BTreeSet<CoreType>),
    /// Top.
    Dynamic,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DartType {
    pub core: CoreType,
    pub nullability: Nullability,
}

/// A non-binding type suggestion (e.g. `Map<String, dynamic>` on a JSON
/// receiver). Soft constraints NEVER change `hard_type`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftConstraint {
    pub suggested_type: DartType,
    pub provenance: crate::provenance::Provenance,
    pub score_bps: u32,
}

/// Per-value type info: representation lives here, NOT inside `DartType`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ValueTypeInfo {
    pub repr: Representation,
    pub hard_type: DartType,
    pub soft_hints: Vec<SoftConstraint>,
}

impl ValueTypeInfo {
    pub fn new(hard_type: DartType, repr: Representation) -> Self {
        Self {
            repr,
            hard_type,
            soft_hints: Vec::new(),
        }
    }
}

impl Default for DartType {
    fn default() -> Self {
        Self::bottom()
    }
}

impl DartType {
    pub fn bottom() -> Self {
        Self {
            core: CoreType::Bottom,
            nullability: Nullability::Unknown,
        }
    }
    pub fn dynamic() -> Self {
        Self {
            core: CoreType::Dynamic,
            nullability: Nullability::Nullable,
        }
    }
    pub fn primitive(kind: PrimitiveKind) -> Self {
        Self {
            core: CoreType::Primitive(kind),
            nullability: if kind == PrimitiveKind::Null {
                Nullability::Nullable
            } else {
                Nullability::NonNull
            },
        }
    }
    pub fn exact_class(id: ClassId) -> Self {
        Self {
            core: CoreType::ExactClass(id),
            nullability: Nullability::Nullable,
        }
    }
    pub fn list(elem: DartType) -> Self {
        Self {
            core: CoreType::List(Box::new(elem)),
            nullability: Nullability::Nullable,
        }
    }
    pub fn map(key: DartType, value: DartType) -> Self {
        Self {
            core: CoreType::Map(Box::new(key), Box::new(value)),
            nullability: Nullability::Nullable,
        }
    }

    pub fn depth(&self) -> usize {
        fn core_depth(c: &CoreType) -> usize {
            match c {
                CoreType::List(inner) => 1 + inner.depth(),
                CoreType::Map(k, v) => 1 + k.depth().max(v.depth()),
                CoreType::Union(set) => set.iter().map(core_depth).max().unwrap_or(0),
                _ => 0,
            }
        }
        core_depth(&self.core)
    }

    pub fn widened(&self) -> Self {
        if self.depth() >= MAX_TYPE_DEPTH {
            Self::dynamic()
        } else {
            self.clone()
        }
    }
}

/// Diagnostic kept outside the lattice so `join` stays monotone.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TypeConflict {
    pub func_id: FuncId,
    pub value_id: ValueId,
    pub lhs: DartType,
    pub rhs: DartType,
    pub reason: String,
}

fn join_nullability(a: Nullability, b: Nullability) -> Nullability {
    match (a, b) {
        (Nullability::Unknown, x) | (x, Nullability::Unknown) => x,
        (Nullability::NonNull, Nullability::NonNull) => Nullability::NonNull,
        _ => Nullability::Nullable,
    }
}

fn join_repr(a: Representation, b: Representation) -> Representation {
    match (a, b) {
        (x, y) if x == y => x,
        (Representation::Unknown, y) | (y, Representation::Unknown) => y,
        // Never silently widen differing representations to Tagged: a Phi
        // merging UnboxedInt64 with Tagged is a genuine conflict unless an
        // explicit Box/Unbox was modelled.
        _ => Representation::Conflict,
    }
}

/// Join two `ValueTypeInfo`s; differing representations become `Conflict`
/// and a `RepresentationMismatch` diagnostic is recorded.
pub fn join_value_info(
    a: &ValueTypeInfo,
    b: &ValueTypeInfo,
    func_id: FuncId,
    value_id: ValueId,
    conflicts: &mut Vec<TypeConflict>,
) -> ValueTypeInfo {
    let repr = join_repr(a.repr, b.repr);
    if repr == Representation::Conflict
        && !matches!(a.hard_type.core, CoreType::Bottom)
        && !matches!(b.hard_type.core, CoreType::Bottom)
    {
        conflicts.push(TypeConflict {
            func_id,
            value_id,
            lhs: a.hard_type.clone(),
            rhs: b.hard_type.clone(),
            reason: "RepresentationMismatch".to_owned(),
        });
    }
    let mut soft_hints = a.soft_hints.clone();
    for h in &b.soft_hints {
        if !soft_hints.contains(h) {
            soft_hints.push(h.clone());
        }
    }
    soft_hints.sort_by(|x, y| {
        y.score_bps
            .cmp(&x.score_bps)
            .then_with(|| format!("{:?}", x.suggested_type).cmp(&format!("{:?}", y.suggested_type)))
    });
    soft_hints.dedup();
    ValueTypeInfo {
        repr,
        hard_type: join(&a.hard_type, &b.hard_type),
        soft_hints,
    }
}

fn normalize_union(set: BTreeSet<CoreType>) -> CoreType {
    if set.len() > MAX_UNION_SIZE || set.iter().any(|c| matches!(c, CoreType::Dynamic)) {
        return CoreType::Dynamic;
    }
    CoreType::Union(set)
}

fn union_with(set: &BTreeSet<CoreType>, item: CoreType) -> CoreType {
    let mut next = set.clone();
    next.insert(item);
    normalize_union(next)
}

/// Least upper bound. Widening is applied *inside* this function so every
/// call site gets the same convergent behaviour.
pub fn join_core(a: &CoreType, b: &CoreType) -> CoreType {
    use CoreType::*;
    if a == b {
        return a.clone();
    }
    match (a, b) {
        (Bottom, x) | (x, Bottom) => x.clone(),
        (Dynamic, _) | (_, Dynamic) => Dynamic,
        (Primitive(p), Primitive(q)) => {
            let mut set = BTreeSet::new();
            set.insert(Primitive(*p));
            set.insert(Primitive(*q));
            normalize_union(set)
        }
        (ExactClass(_), Primitive(PrimitiveKind::Null)) => a.clone(),
        (Primitive(PrimitiveKind::Null), ExactClass(_)) => b.clone(),
        (List(x), List(y)) => {
            let inner = join(x, y);
            if inner.depth() + 1 >= MAX_TYPE_DEPTH {
                Dynamic
            } else {
                List(Box::new(inner))
            }
        }
        (Map(k1, v1), Map(k2, v2)) => {
            let k = join(k1, k2);
            let v = join(v1, v2);
            if k.depth() + 1 >= MAX_TYPE_DEPTH || v.depth() + 1 >= MAX_TYPE_DEPTH {
                Dynamic
            } else {
                Map(Box::new(k), Box::new(v))
            }
        }
        (Closure { arity: x }, Closure { arity: y }) => Closure {
            arity: if x == y { *x } else { u16::MAX },
        },
        (Union(x), Union(y)) => {
            let mut merged = x.clone();
            merged.extend(y.iter().cloned());
            normalize_union(merged)
        }
        (Union(s), x) | (x, Union(s)) => union_with(s, x.clone()),
        (ExactClass(_), ExactClass(_)) => Dynamic, // no hierarchy available -> LUB is Object
        _ => {
            let mut set = BTreeSet::new();
            set.insert(a.clone());
            set.insert(b.clone());
            normalize_union(set)
        }
    }
}

pub fn join(a: &DartType, b: &DartType) -> DartType {
    let core = join_core(&a.core, &b.core);
    let mut out = DartType {
        core,
        nullability: join_nullability(a.nullability, b.nullability),
    };
    out = out.widened();
    out
}

/// Representation implied by a hard type fact (used when seeding ValueTypeInfo).
pub fn repr_of(ty: &DartType) -> Representation {
    match &ty.core {
        CoreType::Primitive(PrimitiveKind::Double) => Representation::UnboxedDouble,
        CoreType::Primitive(PrimitiveKind::Int | PrimitiveKind::Smi) => Representation::Tagged,
        CoreType::Bottom => Representation::Unknown,
        _ => Representation::Tagged,
    }
}

type ClassMap = std::collections::BTreeMap<crate::ids::ClassId, crate::snapshot::ClassInfo>;

fn class_by_name(name: &str, classes: &ClassMap) -> Option<ClassId> {
    classes.values().find(|c| c.name == name).map(|c| c.id)
}

/// Ancestor chain over `extends` only, starting at `id`.
fn extends_chain(id: ClassId, classes: &ClassMap) -> Vec<ClassId> {
    let mut out = vec![id];
    let mut seen = BTreeSet::new();
    let mut current = id;
    while seen.insert(current) {
        let Some(next) = classes.get(&current).and_then(|c| c.super_name.clone()) else {
            break;
        };
        let Some(found) = class_by_name(&next, classes) else {
            break;
        };
        out.push(found);
        current = found;
    }
    out
}

/// All supertypes of `id` (extends chain + transitive interfaces/mixins),
/// as class ids where resolvable.
fn all_supertypes(id: ClassId, classes: &ClassMap) -> BTreeSet<ClassId> {
    let mut out: BTreeSet<ClassId> = BTreeSet::new();
    let mut queue: Vec<ClassId> = extends_chain(id, classes);
    while let Some(cur) = queue.pop() {
        if !out.insert(cur) {
            continue;
        }
        if let Some(info) = classes.get(&cur) {
            for name in info.interfaces.iter().chain(info.mixins.iter()) {
                if let Some(found) = class_by_name(name, classes) {
                    queue.push(found);
                }
            }
            if let Some(sup) = &info.super_name
                && let Some(found) = class_by_name(sup, classes)
            {
                queue.push(found);
            }
        }
    }
    out
}

/// Deterministic multi-supertype LUB:
/// 1. LCA on the `extends` chain (if not `Object`, that is the answer).
/// 2. Otherwise the minimal common supertypes over interfaces+mixins:
///    exactly one -> that class; >=2 incomparable -> `Union` (bounded size)
///    or `Object`.
pub fn lub_classes(a: ClassId, b: ClassId, classes: &ClassMap) -> CoreType {
    if a == b {
        return CoreType::ExactClass(a);
    }
    let chain_a = extends_chain(a, classes);
    let set_b: BTreeSet<ClassId> = extends_chain(b, classes).into_iter().collect();
    let lca = chain_a.iter().copied().find(|c| set_b.contains(c));
    let object_id = classes.values().find(|c| c.name == "Object").map(|c| c.id);
    if let Some(lca) = lca
        && Some(lca) != object_id
    {
        return CoreType::ExactClass(lca);
    }
    // LCA is Object (or unknown): minimal common supertypes.
    let sup_a = all_supertypes(a, classes);
    let sup_b = all_supertypes(b, classes);
    let common: Vec<ClassId> = sup_a.intersection(&sup_b).copied().collect();
    let mut minimal: Vec<ClassId> = Vec::new();
    for cand in &common {
        let dominated = common
            .iter()
            .any(|other| other != cand && all_supertypes(*other, classes).contains(cand));
        if !dominated {
            minimal.push(*cand);
        }
    }
    minimal.sort();
    minimal.dedup();
    // Drop Object if there are more specific commons.
    if minimal.len() > 1
        && let Some(obj) = object_id
    {
        minimal.retain(|c| *c != obj);
    }
    match minimal.len() {
        0 => match object_id {
            Some(obj) => CoreType::ExactClass(obj),
            None => CoreType::Dynamic,
        },
        1 => CoreType::ExactClass(minimal[0]),
        _ => {
            if minimal.len() <= MAX_UNION_SIZE {
                CoreType::Union(minimal.into_iter().map(CoreType::ExactClass).collect())
            } else if let Some(obj) = object_id {
                CoreType::ExactClass(obj)
            } else {
                CoreType::Dynamic
            }
        }
    }
}

/// Least upper bound on the Dart class hierarchy (multi-supertype aware).
pub fn join_with_hierarchy(a: &DartType, b: &DartType, classes: &ClassMap) -> DartType {
    let mut out = join(a, b);
    if let (CoreType::ExactClass(x), CoreType::ExactClass(y)) = (&a.core, &b.core)
        && x != y
    {
        out.core = lub_classes(*x, *y, classes);
    }
    out
}

/// Convenience wrapper that also records a diagnostic when widening to Top.
pub fn join_diagnosed(
    a: &DartType,
    b: &DartType,
    func_id: FuncId,
    value_id: ValueId,
    conflicts: &mut Vec<TypeConflict>,
) -> DartType {
    let result = join(a, b);
    if matches!(result.core, CoreType::Dynamic)
        && !matches!(a.core, CoreType::Dynamic)
        && !matches!(b.core, CoreType::Dynamic)
        && !matches!(a.core, CoreType::Bottom)
        && !matches!(b.core, CoreType::Bottom)
    {
        conflicts.push(TypeConflict {
            func_id,
            value_id,
            lhs: a.clone(),
            rhs: b.clone(),
            reason: "widened to Dynamic (depth/union cap or incompatible cores)".to_owned(),
        });
    }
    result
}

/// Hierarchy-aware diagnosed join used throughout the worklist (Phase D).
pub fn join_with_hierarchy_diagnosed(
    a: &DartType,
    b: &DartType,
    classes: &ClassMap,
    func_id: FuncId,
    value_id: ValueId,
    conflicts: &mut Vec<TypeConflict>,
) -> DartType {
    let result = join_with_hierarchy(a, b, classes);
    if matches!(result.core, CoreType::Dynamic)
        && !matches!(a.core, CoreType::Dynamic)
        && !matches!(b.core, CoreType::Dynamic)
        && !matches!(a.core, CoreType::Bottom)
        && !matches!(b.core, CoreType::Bottom)
    {
        conflicts.push(TypeConflict {
            func_id,
            value_id,
            lhs: a.clone(),
            rhs: b.clone(),
            reason: "widened to Dynamic (depth/union cap or incompatible cores)".to_owned(),
        });
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_lists_converge_after_finite_steps() {
        let mut t = DartType::primitive(PrimitiveKind::Int);
        for _ in 0..12 {
            let next = join(&t, &DartType::list(t.clone()));
            assert!(next.depth() <= MAX_TYPE_DEPTH || matches!(next.core, CoreType::Dynamic));
            // Width may fluctuate while the union grows, but it can never
            // exceed the finite height of the lattice.
            assert!(next.depth() <= MAX_TYPE_DEPTH);
            t = next;
            if matches!(t.core, CoreType::Dynamic) {
                break;
            }
        }
        assert!(matches!(t.core, CoreType::Dynamic));
    }

    #[test]
    fn union_is_capped() {
        let mut t = DartType::bottom();
        for p in [
            PrimitiveKind::Smi,
            PrimitiveKind::Int,
            PrimitiveKind::Double,
            PrimitiveKind::Bool,
            PrimitiveKind::String,
            PrimitiveKind::Null,
        ] {
            t = join(&t, &DartType::primitive(p));
        }
        assert!(matches!(t.core, CoreType::Dynamic));
    }

    #[test]
    fn nullability_is_orthogonal() {
        let a = DartType {
            core: CoreType::Primitive(PrimitiveKind::String),
            nullability: Nullability::NonNull,
        };
        let b = DartType {
            core: CoreType::Primitive(PrimitiveKind::String),
            nullability: Nullability::Nullable,
        };
        let j = join(&a, &b);
        assert_eq!(j.nullability, Nullability::Nullable);
        assert_eq!(j.core, CoreType::Primitive(PrimitiveKind::String));
    }

    #[test]
    fn representation_mismatch_is_diagnosed() {
        let mut conflicts = Vec::new();
        let tagged = ValueTypeInfo::new(
            DartType::primitive(PrimitiveKind::Int),
            Representation::Tagged,
        );
        let unboxed = ValueTypeInfo::new(
            DartType::primitive(PrimitiveKind::Int),
            Representation::UnboxedInt64,
        );
        let joined = join_value_info(
            &tagged,
            &unboxed,
            FuncId::new(1),
            ValueId::new(1),
            &mut conflicts,
        );
        assert_eq!(joined.repr, Representation::Conflict);
        assert!(
            conflicts
                .iter()
                .any(|c| c.reason.contains("RepresentationMismatch")),
            "{conflicts:?}"
        );
    }

    #[test]
    fn hierarchy_lub_finds_common_ancestor() {
        use crate::snapshot::ClassInfo;
        use std::collections::{BTreeMap, BTreeSet};
        let mut classes = BTreeMap::new();
        for (id, name, sup) in [
            (1u64, "Object", None),
            (2, "Animal", Some("Object")),
            (3, "Dog", Some("Animal")),
            (4, "Cat", Some("Animal")),
        ] {
            classes.insert(
                crate::ids::ClassId::new(id),
                ClassInfo {
                    id: crate::ids::ClassId::new(id),
                    name: name.to_owned(),
                    library_uri: String::new(),
                    super_name: sup.map(str::to_owned),
                    interfaces: Vec::new(),
                    mixins: Vec::new(),
                    size: None,
                    source_file: String::new(),
                    fields: BTreeSet::new(),
                    function_ids: BTreeSet::new(),
                },
            );
        }
        let dog = DartType::exact_class(ClassId::new(3));
        let cat = DartType::exact_class(ClassId::new(4));
        let lub = join_with_hierarchy(&dog, &cat, &classes);
        assert_eq!(lub.core, CoreType::ExactClass(ClassId::new(2)));
    }

    #[test]
    fn conflict_does_not_break_monotonicity() {
        let mut conflicts = Vec::new();
        let a = DartType::exact_class(ClassId::new(1));
        let b = DartType::exact_class(ClassId::new(2));
        let j = join_diagnosed(&a, &b, FuncId::new(1), ValueId::new(1), &mut conflicts);
        assert_eq!(conflicts.len(), 1);
        assert!(matches!(j.core, CoreType::Dynamic));
    }
}
