//! Unified symbol/string/address search index (Plan v12 Phase 1).
//! Precomputed lowercase keys; substring scans are linear over the
//! pre-lowercased entries (155k functions scan in a few ms) and address
//! lookups binary-search the `[addr, addr+size)` ranges.

use fruitter_core::ids::{ClassId, FuncId, PoolIdx};
use fruitter_core::provenance::{AnnotatedName, NameOverlay};
use fruitter_core::snapshot::{PoolEntry, SnapshotModel};
use std::collections::BTreeMap;

/// Which corpus a search runs over (`f:`/`s:`/`c:`/`d:`/`a:` prefixes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SearchFilter {
    #[default]
    All,
    Functions,
    Strings,
    Classes,
    Fields,
    Addresses,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HitKind {
    Function,
    String,
    Class,
    Field,
    Selector,
    Address,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchHit {
    pub kind: HitKind,
    /// Primary identity (func addr / class id / pool idx / field offset).
    pub id: u64,
    pub func: Option<FuncId>,
    pub display: String,
    pub detail: String,
    /// Owning class for `HitKind::Function` hits (v12.3 #7: disambiguates
    /// same-named methods such as `List.add` vs `Set.add` in the results
    /// table); empty for other kinds.
    pub class_name: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct FuncEntry {
    id: FuncId,
    addr: u64,
    size: u64,
    // Plan v14 #3: Box<str> — 8 bytes less per string than String
    // (no spare capacity) across >1.5M index strings (~12 MB).
    raw_name: Box<str>,
    class_name: Box<str>,
    library_uri: Box<str>,
    /// `raw_lower \x01 class_lower \x01 lib_lower` — one memmem per entry
    /// instead of three field checks + per-entry lowercasing allocs.
    haystack: Box<str>,
}

/// Plan v14 #3: flat CSR trigram postings — one contiguous
/// `Vec<u32>` (shrunk to fit) plus `(start, len)` ranges, replacing
/// tens of thousands of small over-allocated `Vec<u32>`s.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct TrigramIndex {
    postings: Vec<u32>,
    ranges: BTreeMap<u32, (u32, u32)>,
}

impl TrigramIndex {
    fn from_map(map: BTreeMap<u32, Vec<u32>>) -> Self {
        let total: usize = map.values().map(Vec::len).sum();
        let mut postings = Vec::with_capacity(total);
        let mut ranges = BTreeMap::new();
        for (key, list) in map {
            let start = postings.len() as u32;
            postings.extend_from_slice(&list);
            ranges.insert(key, (start, list.len() as u32));
        }
        postings.shrink_to_fit();
        Self { postings, ranges }
    }

    pub fn get(&self, key: u32) -> Option<&[u32]> {
        let &(start, len) = self.ranges.get(&key)?;
        Some(&self.postings[start as usize..(start + len) as usize])
    }

    pub fn len(&self) -> usize {
        self.ranges.len()
    }
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }
    pub fn postings_len(&self) -> usize {
        self.postings.len()
    }
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct SearchIndex {
    funcs: Vec<FuncEntry>, // sorted by addr (FuncId == addr)
    func_pos: BTreeMap<FuncId, usize>,
    strings: Vec<(PoolIdx, Box<str>, Box<str>)>, // idx, value, lower
    /// Byte-trigram inverted index over lowercased pool strings:
    /// packed `(b0<<16)|(b1<<8)|b2` -> sorted positions in `strings`
    /// (CSR flat postings, plan v14 #3).
    string_trigrams: TrigramIndex,
    /// Same trigram index over function haystacks.
    func_trigrams: TrigramIndex,
    classes: Vec<(ClassId, Box<str>, Box<str>)>, // id, name, lower
    fields: Vec<(ClassId, i64, Box<str>, Box<str>)>, // class, byte offset, name, lower
    selectors: Vec<(Box<str>, Box<str>, Vec<FuncId>)>, // lower, orig, funcs
}

/// `library :: class` detail for function hits, skipping empty parts.
fn join_detail(library_uri: &str, class_name: &str) -> String {
    match (library_uri.is_empty(), class_name.is_empty()) {
        (true, true) => String::new(),
        (true, false) => class_name.to_owned(),
        (false, true) => library_uri.to_owned(),
        (false, false) => format!("{library_uri} :: {class_name}"),
    }
}

fn pack_trigram(b: &[u8]) -> u32 {
    ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32
}

fn parse_hex_addr(s: &str) -> Option<u64> {
    let t = s.trim();
    let hex = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X"))?;
    if hex.is_empty() || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(hex, 16).ok()
}

impl SearchIndex {
    pub fn build(model: &SnapshotModel) -> Self {
        let mut funcs = Vec::with_capacity(model.functions.len());
        let mut func_pos = BTreeMap::new();
        for f in model.functions.values() {
            func_pos.insert(f.id, funcs.len());
            funcs.push(FuncEntry {
                id: f.id,
                addr: f.addr,
                size: f.size,
                raw_name: f.raw_name.clone().into_boxed_str(),
                class_name: f.class_name.clone().into_boxed_str(),
                library_uri: f.library_uri.clone().into_boxed_str(),
                haystack: format!(
                    "{}\u{1}{}\u{1}{}",
                    f.raw_name.to_lowercase(),
                    f.class_name.to_lowercase(),
                    f.library_uri.to_lowercase()
                )
                .into_boxed_str(),
            });
        }
        funcs.sort_by_key(|e| e.addr);
        func_pos = funcs.iter().enumerate().map(|(i, e)| (e.id, i)).collect();

        let mut strings = Vec::new();
        for (idx, entry) in &model.pool {
            if let PoolEntry::String(s) = entry {
                strings.push((
                    *idx,
                    s.clone().into_boxed_str(),
                    s.to_lowercase().into_boxed_str(),
                ));
            }
        }
        strings.sort_by_key(|(i, _, _)| *i);

        let mut classes = Vec::new();
        for c in model.classes.values() {
            classes.push((
                c.id,
                c.name.clone().into_boxed_str(),
                c.name.to_lowercase().into_boxed_str(),
            ));
        }
        classes.sort_by_key(|(i, _, _)| *i);

        let mut fields = Vec::new();
        for f in &model.field_catalog {
            if let (Some(cid), Some(off)) = (f.owner_class_id, f.byte_offset()) {
                fields.push((
                    cid,
                    off,
                    f.name.clone().into_boxed_str(),
                    f.name.to_lowercase().into_boxed_str(),
                ));
            }
        }
        fields.sort();

        let mut sel_map: BTreeMap<String, Vec<FuncId>> = BTreeMap::new();
        for f in model.functions.values() {
            for s in &f.selector_calls {
                sel_map.entry(s.to_lowercase()).or_default().push(f.id);
            }
        }
        let mut selectors: Vec<(Box<str>, Box<str>, Vec<FuncId>)> = sel_map
            .into_iter()
            .map(|(lower, funcs)| {
                let orig = funcs
                    .first()
                    .and_then(|id| model.functions.get(id))
                    .and_then(|f| f.selector_calls.iter().find(|s| s.to_lowercase() == lower))
                    .cloned()
                    .unwrap_or_default();
                (lower.into_boxed_str(), orig.into_boxed_str(), funcs)
            })
            .collect();
        for (_, _, v) in &mut selectors {
            v.shrink_to_fit();
        }

        // Trigram postings over lowercased strings (unique per string).
        let mut string_trigrams: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        for (pos, (_, _, lower)) in strings.iter().enumerate() {
            let bytes = lower.as_bytes();
            if bytes.len() < 3 {
                continue;
            }
            let mut seen: Vec<u32> = Vec::new();
            for w in bytes.windows(3) {
                let key = pack_trigram(w);
                if !seen.contains(&key) {
                    seen.push(key);
                }
            }
            for key in seen {
                string_trigrams.entry(key).or_default().push(pos as u32);
            }
        }

        // Trigram postings over function haystacks (unique per function).
        let mut func_trigrams: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        for (pos, e) in funcs.iter().enumerate() {
            let bytes = e.haystack.as_bytes();
            if bytes.len() < 3 {
                continue;
            }
            let mut seen: Vec<u32> = Vec::new();
            for w in bytes.windows(3) {
                let key = pack_trigram(w);
                if key == pack_trigram(b"\x01\x01\x01") {
                    continue;
                }
                if !seen.contains(&key) {
                    seen.push(key);
                }
            }
            for key in seen {
                func_trigrams.entry(key).or_default().push(pos as u32);
            }
        }

        Self {
            funcs,
            func_pos,
            strings,
            string_trigrams: TrigramIndex::from_map(string_trigrams),
            func_trigrams: TrigramIndex::from_map(func_trigrams),
            classes,
            fields,
            selectors,
        }
    }

    pub fn rebuild(&mut self, model: &SnapshotModel) {
        *self = Self::build(model);
    }

    pub fn len(&self) -> usize {
        self.funcs.len()
    }
    pub fn is_empty(&self) -> bool {
        self.funcs.is_empty()
    }
    pub fn functions(&self) -> usize {
        self.funcs.len()
    }
    pub fn strings(&self) -> usize {
        self.strings.len()
    }

    /// Function containing `addr` via binary search over `[addr, addr+size)`.
    pub fn func_at_addr(&self, addr: u64) -> Option<FuncId> {
        let idx = self.funcs.partition_point(|e| e.addr <= addr);
        if idx == 0 {
            return None;
        }
        let e = &self.funcs[idx - 1];
        if (e.size > 0 && addr < e.addr + e.size) || e.addr == addr {
            Some(e.id)
        } else {
            None
        }
    }

    /// Rarest-trigram candidate list for `q`: `None` = full scan
    /// (query < 3 bytes), `Some(None)` = trigram absent corpus-wide,
    /// `Some(Some(list))` = candidate positions to verify.
    fn trigram_candidates<'a>(index: &'a TrigramIndex, q: &str) -> Option<Option<&'a [u32]>> {
        let qbytes = q.as_bytes();
        if qbytes.len() < 3 {
            return None;
        }
        let mut best: Option<&[u32]> = None;
        let mut seen: Vec<u32> = Vec::new();
        for w in qbytes.windows(3) {
            let key = pack_trigram(w);
            if seen.contains(&key) {
                continue;
            }
            seen.push(key);
            match index.get(key) {
                Some(list) => {
                    if best.is_none_or(|b| list.len() < b.len()) {
                        best = Some(list);
                    }
                }
                None => return Some(None),
            }
        }
        Some(best)
    }

    /// Unified search. Prefixes: `f:` functions, `s:` strings/selectors,
    /// `c:` classes, `d:` fields, `a:` addresses (also bare `0x...`).
    pub fn search(
        &self,
        query: &str,
        filter: SearchFilter,
        overlay: &NameOverlay,
        resolved: &BTreeMap<FuncId, AnnotatedName>,
        limit: usize,
    ) -> Vec<SearchHit> {
        self.search_options(query, filter, overlay, resolved, limit, false)
    }

    /// Search with an explicit case-sensitivity choice (v12.3 #7). The
    /// trigram indexes are built over lowercased text, so they stay a
    /// valid candidate superset for case-sensitive queries too (a
    /// case-sensitive match always lower-case-matches); verification
    /// then runs against the original-case fields.
    pub fn search_options(
        &self,
        query: &str,
        filter: SearchFilter,
        overlay: &NameOverlay,
        resolved: &BTreeMap<FuncId, AnnotatedName>,
        limit: usize,
        case_sensitive: bool,
    ) -> Vec<SearchHit> {
        let mut filter = filter;
        let mut q_owned = query.trim().to_owned();
        for (prefix, f) in [
            ("f:", SearchFilter::Functions),
            ("s:", SearchFilter::Strings),
            ("c:", SearchFilter::Classes),
            ("d:", SearchFilter::Fields),
            ("a:", SearchFilter::Addresses),
        ] {
            if q_owned.len() >= prefix.len() && q_owned[..prefix.len()].eq_ignore_ascii_case(prefix)
            {
                filter = f;
                q_owned = q_owned[prefix.len()..].trim().to_owned();
                break;
            }
        }
        let q: &str = &q_owned;
        let mut out: Vec<SearchHit> = Vec::new();
        if q.is_empty() {
            return out;
        }
        // Address mode: bare 0x… or a:/filter Addresses with a hex query.
        if let Some(addr) = parse_hex_addr(q) {
            if matches!(
                filter,
                SearchFilter::All | SearchFilter::Addresses | SearchFilter::Functions
            ) && let Some(fid) = self.func_at_addr(addr)
            {
                out.push(SearchHit {
                    kind: HitKind::Address,
                    id: addr,
                    func: Some(fid),
                    display: format!("{addr:#x}"),
                    detail: format!("inside function {:#x}", fid.get()),
                    class_name: String::new(),
                });
            }
            if matches!(filter, SearchFilter::Addresses) {
                return out.into_iter().take(limit).collect();
            }
        }
        let ql = q.to_lowercase();
        let want = |f: SearchFilter| matches!(filter, SearchFilter::All) || filter == f;
        if want(SearchFilter::Functions) {
            // Extra searchable names (overlay renames + deobf-resolved
            // renames), lowercased once per query instead of per entry.
            // `(lower, original)` keeps case-sensitive verification exact.
            let mut extra: BTreeMap<FuncId, (String, String)> = BTreeMap::new();
            for (id, name) in &overlay.funcs {
                extra.insert(*id, (name.to_lowercase(), name.clone()));
            }
            for (id, a) in resolved {
                if a.resolved_name != a.raw_name && !extra.contains_key(id) {
                    extra.insert(
                        *id,
                        (a.resolved_name.to_lowercase(), a.resolved_name.clone()),
                    );
                }
            }
            let func_positions: Box<dyn Iterator<Item = usize> + '_> =
                match Self::trigram_candidates(&self.func_trigrams, &ql) {
                    Some(Some(list)) => Box::new(list.iter().map(|p| *p as usize)),
                    Some(None) => Box::new(std::iter::empty()),
                    None => Box::new(0..self.funcs.len()),
                };
            for pos in func_positions {
                if out.len() >= limit {
                    break;
                }
                let e = &self.funcs[pos];
                let matched = if case_sensitive {
                    e.raw_name.contains(q)
                        || e.class_name.contains(q)
                        || e.library_uri.contains(q)
                        || extra.get(&e.id).is_some_and(|(_, orig)| orig.contains(q))
                } else {
                    e.haystack.contains(&ql)
                        || extra
                            .get(&e.id)
                            .is_some_and(|(lower, _)| lower.contains(&ql))
                };
                if matched {
                    let display = overlay
                        .func_name(e.id)
                        .map(str::to_owned)
                        .or_else(|| {
                            resolved
                                .get(&e.id)
                                .filter(|a| a.resolved_name != a.raw_name)
                                .map(|a| a.resolved_name.clone())
                        })
                        .unwrap_or_else(|| e.raw_name.to_string());
                    out.push(SearchHit {
                        kind: HitKind::Function,
                        id: e.addr,
                        func: Some(e.id),
                        display,
                        detail: join_detail(&e.library_uri, &e.class_name),
                        class_name: e.class_name.to_string(),
                    });
                }
            }
            // Overlay/resolved-only names are not in any haystack, so
            // trigram candidates can miss them: sweep `extra` directly.
            for (id, (lower_name, orig_name)) in &extra {
                if out.len() >= limit {
                    break;
                }
                let hit = if case_sensitive {
                    orig_name.contains(q)
                } else {
                    lower_name.contains(&ql)
                };
                if !hit || out.iter().any(|h| h.func == Some(*id)) {
                    continue;
                }
                if let Some(&pos) = self.func_pos.get(id) {
                    let e = &self.funcs[pos];
                    let display = overlay
                        .func_name(e.id)
                        .map(str::to_owned)
                        .or_else(|| {
                            resolved
                                .get(&e.id)
                                .filter(|a| a.resolved_name != a.raw_name)
                                .map(|a| a.resolved_name.clone())
                        })
                        .unwrap_or_else(|| e.raw_name.to_string());
                    out.push(SearchHit {
                        kind: HitKind::Function,
                        id: e.addr,
                        func: Some(e.id),
                        display,
                        detail: join_detail(&e.library_uri, &e.class_name),
                        class_name: e.class_name.to_string(),
                    });
                }
            }
        }
        if want(SearchFilter::Strings) {
            // Candidate positions: rarest query trigram when available,
            // else the full list (short queries < 3 bytes). Outer `None`
            // = full scan; `Some(None)` = a query trigram is absent
            // corpus-wide, so no string can match.
            let candidates: Option<Option<&[u32]>> = {
                let qbytes = ql.as_bytes();
                if qbytes.len() >= 3 {
                    let mut best: Option<&[u32]> = None;
                    let mut absent = false;
                    let mut seen: Vec<u32> = Vec::new();
                    for w in qbytes.windows(3) {
                        let key = pack_trigram(w);
                        if seen.contains(&key) {
                            continue;
                        }
                        seen.push(key);
                        match self.string_trigrams.get(key) {
                            Some(list) => {
                                if best.is_none_or(|b| list.len() < b.len()) {
                                    best = Some(list);
                                }
                            }
                            None => {
                                absent = true;
                                break;
                            }
                        }
                    }
                    if absent { Some(None) } else { Some(best) }
                } else {
                    None
                }
            };
            let positions: Box<dyn Iterator<Item = usize> + '_> = match candidates {
                Some(Some(list)) => Box::new(list.iter().map(|p| *p as usize)),
                Some(None) => Box::new(std::iter::empty()),
                None => Box::new(0..self.strings.len()),
            };
            for pos in positions {
                if out.len() >= limit {
                    break;
                }
                let (idx, value, lower) = &self.strings[pos];
                if if case_sensitive {
                    value.contains(q)
                } else {
                    lower.contains(&ql)
                } {
                    out.push(SearchHit {
                        kind: HitKind::String,
                        id: idx.get() as u64,
                        func: None,
                        display: value.to_string(),
                        detail: format!("pool {:#x}", idx.get()),
                        class_name: String::new(),
                    });
                }
            }
            for (lower, orig, funcs) in &self.selectors {
                if out.len() >= limit {
                    break;
                }
                if if case_sensitive {
                    orig.contains(q)
                } else {
                    lower.contains(&ql)
                } {
                    out.push(SearchHit {
                        kind: HitKind::Selector,
                        id: 0,
                        func: funcs.first().copied(),
                        display: orig.to_string(),
                        detail: format!("selector in {} functions", funcs.len()),
                        class_name: String::new(),
                    });
                }
            }
        }
        if want(SearchFilter::Classes) {
            for (cid, name, lower) in &self.classes {
                if out.len() >= limit {
                    break;
                }
                let overlay_name = overlay.class_name(*cid);
                let matched = if case_sensitive {
                    name.contains(q) || overlay_name.is_some_and(|n| n.contains(q))
                } else {
                    lower.contains(&ql)
                        || overlay_name.is_some_and(|n| n.to_lowercase().contains(&ql))
                };
                if matched {
                    let display = overlay_name
                        .map(str::to_owned)
                        .unwrap_or_else(|| name.to_string());
                    out.push(SearchHit {
                        kind: HitKind::Class,
                        id: cid.get(),
                        func: None,
                        display,
                        detail: format!("class {}", cid.get()),
                        class_name: String::new(),
                    });
                }
            }
        }
        if want(SearchFilter::Fields) {
            for (cid, off, name, lower) in &self.fields {
                if out.len() >= limit {
                    break;
                }
                let overlay_name = overlay.field_name(*cid, *off as u32);
                let matched = if case_sensitive {
                    name.contains(q) || overlay_name.is_some_and(|n| n.contains(q))
                } else {
                    lower.contains(&ql)
                        || overlay_name.is_some_and(|n| n.to_lowercase().contains(&ql))
                };
                if matched {
                    let display = overlay_name
                        .map(str::to_owned)
                        .unwrap_or_else(|| name.to_string());
                    out.push(SearchHit {
                        kind: HitKind::Field,
                        id: *off as u64,
                        func: None,
                        display,
                        detail: format!("class {} field {:#x}", cid.get(), *off),
                        class_name: String::new(),
                    });
                }
            }
        }
        out
    }

    /// O(1) existence check used by rename propagation (index entries are
    /// name-agnostic: overlay/resolved names are consulted at query time).
    pub fn func_index(&self, id: FuncId) -> Option<usize> {
        self.func_pos.get(&id).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fruitter_core::snapshot::{FunctionInfo, SnapshotModel};

    fn model() -> SnapshotModel {
        let mut m = SnapshotModel::default();
        let mut a = FunctionInfo::new(0x1000);
        a.raw_name = "loginUser".into();
        a.class_name = "Auth".into();
        a.library_uri = "package:app/auth.dart".into();
        a.size = 0x40;
        let mut b = FunctionInfo::new(0x2000);
        b.raw_name = "xYz".into();
        b.size = 0x20;
        b.selector_calls.insert("invokeMethod".into());
        m.functions.insert(a.id, a);
        m.functions.insert(b.id, b);
        m.pool.insert(
            PoolIdx::new(0x10),
            PoolEntry::String("hello-secret-token".into()),
        );
        m
    }

    #[test]
    fn search_by_substring_prefix_and_mid_function_addr() {
        let m = model();
        let idx = SearchIndex::build(&m);
        let overlay = NameOverlay::new();
        let resolved = BTreeMap::new();
        // substring, case-insensitive
        let hits = idx.search("LOGIN", SearchFilter::All, &overlay, &resolved, 10);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].func, Some(FuncId::new(0x1000)));
        // s: prefix hits the pool string only
        let hits = idx.search("s:secret", SearchFilter::All, &overlay, &resolved, 10);
        assert!(hits.iter().any(|h| h.kind == HitKind::String), "{hits:?}");
        assert!(hits.iter().all(|h| h.kind != HitKind::Function), "{hits:?}");
        // address in the middle of a function body
        assert_eq!(idx.func_at_addr(0x1010), Some(FuncId::new(0x1000)));
        assert_eq!(idx.func_at_addr(0x1040), None);
        let hits = idx.search("0x1018", SearchFilter::All, &overlay, &resolved, 10);
        assert!(
            hits.iter()
                .any(|h| h.kind == HitKind::Address && h.func == Some(FuncId::new(0x1000))),
            "{hits:?}"
        );
        // overlay rename is searchable immediately
        let mut ov = NameOverlay::new();
        ov.set_func(FuncId::new(0x2000), "renamedTarget");
        let hits = idx.search("renamedTarget", SearchFilter::All, &ov, &resolved, 10);
        assert!(
            hits.iter().any(|h| h.func == Some(FuncId::new(0x2000))),
            "{hits:?}"
        );
        // selector searchable under strings
        let hits = idx.search("s:invoke", SearchFilter::All, &overlay, &resolved, 10);
        assert!(hits.iter().any(|h| h.kind == HitKind::Selector), "{hits:?}");
    }

    #[test]
    fn search_returns_structured_hits_with_class_context() {
        // v12.3 #7: >60 structured hits, class context on functions,
        // and exact case-sensitive matching.
        let mut m = SnapshotModel::default();
        for i in 0..150u64 {
            let mut f = FunctionInfo::new(0x10000 + i * 0x100);
            f.raw_name = format!("add{i}");
            f.class_name = if i % 2 == 0 { "List" } else { "Set" }.into();
            f.library_uri = "dart:collection".into();
            f.size = 0x40;
            m.functions.insert(f.id, f);
        }
        let idx = SearchIndex::build(&m);
        let overlay = NameOverlay::new();
        let resolved = BTreeMap::new();
        let hits = idx.search("add", SearchFilter::Functions, &overlay, &resolved, 2000);
        assert_eq!(hits.len(), 150, "limit raised well past the old 60 cap");
        assert!(
            hits.iter().all(|h| !h.class_name.is_empty()),
            "every function hit carries class context: {hits:?}"
        );
        assert!(
            hits.iter()
                .any(|h| h.class_name == "List" && h.display == "add0"),
            "{hits:?}"
        );
        // detail carries library :: class
        assert!(hits[0].detail.contains("dart:collection"), "{hits:?}");
        // case-sensitive: `ADD` must not match `add…`, exact case must.
        let hits = idx.search_options(
            "ADD",
            SearchFilter::Functions,
            &overlay,
            &resolved,
            10,
            true,
        );
        assert!(hits.is_empty(), "case-sensitive ADD hits nothing: {hits:?}");
        let hits = idx.search_options(
            "add1",
            SearchFilter::Functions,
            &overlay,
            &resolved,
            10,
            true,
        );
        assert!(!hits.is_empty(), "exact-case add1 must hit: {hits:?}");
        // case-insensitive default still matches ADD.
        let hits = idx.search("ADD", SearchFilter::Functions, &overlay, &resolved, 2000);
        assert_eq!(hits.len(), 150);
    }

    /// Plan v14 #3: CSR trigram index returns exactly the same hits
    /// as a linear scan, and counts are preserved.
    #[test]
    fn compact_trigram_index_matches_exact_results() {
        let mut m = SnapshotModel::default();
        for i in 0..80u64 {
            let mut f = FunctionInfo::new(0x10000 + i * 0x100);
            f.raw_name = format!("fetchUserData{i}");
            f.class_name = "Api".into();
            f.size = 0x40;
            m.functions.insert(f.id, f);
        }
        m.pool.insert(
            PoolIdx::new(0x20),
            PoolEntry::String("xx-fetchUserData-token".into()),
        );
        m.pool
            .insert(PoolIdx::new(0x24), PoolEntry::String("unrelated-zz".into()));
        let idx = SearchIndex::build(&m);
        assert_eq!(idx.functions(), 80);
        assert_eq!(idx.strings(), 2);
        // CSR invariant: every range slices within postings.
        for tri in [&idx.string_trigrams, &idx.func_trigrams] {
            assert!(!tri.is_empty());
            assert!(tri.postings_len() > 0);
            for (key, &(start, len)) in &tri.ranges {
                assert_eq!(tri.get(*key).unwrap().len(), len as usize);
                assert!((start + len) as usize <= tri.postings_len());
            }
        }
        assert!(idx.string_trigrams.get(pack_trigram(b"fet")).is_some());
        assert!(idx.string_trigrams.get(pack_trigram(b"qqq")).is_none());

        let overlay = NameOverlay::new();
        let resolved = BTreeMap::new();
        // Trigram path (>=3 bytes) must equal a brute-force scan.
        let hits = idx.search("fetchUserData", SearchFilter::All, &overlay, &resolved, 500);
        let brute_funcs = (0..80u64)
            .filter(|i| format!("fetchUserData{i}").contains("fetchUserData"))
            .count();
        assert_eq!(
            hits.iter().filter(|h| h.kind == HitKind::Function).count(),
            brute_funcs
        );
        assert!(
            hits.iter()
                .any(|h| h.kind == HitKind::String && h.display == "xx-fetchUserData-token"),
            "{hits:?}"
        );
        // Short query (<3 bytes) falls back to full scan and still hits.
        let hits = idx.search("fe", SearchFilter::Strings, &overlay, &resolved, 10);
        assert!(hits.iter().any(|h| h.kind == HitKind::String), "{hits:?}");
        // Absent trigram -> no candidates, no hits.
        let hits = idx.search("qqqqq", SearchFilter::All, &overlay, &resolved, 10);
        assert!(hits.is_empty(), "{hits:?}");
    }

    #[test]
    fn search_finds_overlay_renamed_classes_and_fields() {
        use fruitter_core::snapshot::{ClassInfo, FieldCatalogEntry};
        let mut m = SnapshotModel::default();
        m.classes.insert(
            ClassId::new(42),
            ClassInfo {
                id: ClassId::new(42),
                name: "OrigClass".into(),
                library_uri: "package:app/main.dart".into(),
                super_name: None,
                interfaces: vec![],
                mixins: vec![],
                size: None,
                source_file: String::new(),
                fields: Default::default(),
                function_ids: Default::default(),
            },
        );
        m.field_catalog.push(FieldCatalogEntry {
            name: "origField".into(),
            owner_class_id: Some(ClassId::new(42)),
            host_offset: 2, // word offset 2 -> byte offset 8
            kind_bits: 0,
        });
        let idx = SearchIndex::build(&m);
        let mut overlay = NameOverlay::new();
        overlay.set_class(ClassId::new(42), "AuthService");
        overlay.set_field(ClassId::new(42), 8, "sessionToken");
        let resolved = BTreeMap::new();

        let cls_hits = idx.search("c:authserv", SearchFilter::All, &overlay, &resolved, 10);
        assert!(
            cls_hits
                .iter()
                .any(|h| h.kind == HitKind::Class && h.display == "AuthService"),
            "{cls_hits:?}"
        );
        let fld_hits = idx.search("d:sessiontok", SearchFilter::All, &overlay, &resolved, 10);
        assert!(
            fld_hits
                .iter()
                .any(|h| h.kind == HitKind::Field && h.display == "sessionToken"),
            "{fld_hits:?}"
        );
        let all_hits = idx.search("sessionToken", SearchFilter::All, &overlay, &resolved, 10);
        assert!(
            all_hits
                .iter()
                .any(|h| h.kind == HitKind::Field && h.display == "sessionToken"),
            "{all_hits:?}"
        );
        // Case-sensitive checks respect the overlay name too.
        assert!(
            idx.search_options(
                "AUTHSERVICE",
                SearchFilter::Classes,
                &overlay,
                &resolved,
                10,
                true
            )
            .is_empty()
        );
        assert!(
            !idx.search_options(
                "AuthService",
                SearchFilter::Classes,
                &overlay,
                &resolved,
                10,
                true
            )
            .is_empty()
        );
    }
}
