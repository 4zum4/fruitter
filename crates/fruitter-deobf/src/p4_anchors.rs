//! Stage A pass 4b: MethodChannel / endpoint anchors from Object Pool strings.

use fruitter_core::ids::FuncId;
use fruitter_core::lir::LirOp;
use fruitter_core::pass::{Pass, PassStage};
use fruitter_core::provenance::{Provenance, RenameVote, SymbolKey, to_millis};
use fruitter_core::snapshot::SnapshotModel;
use std::collections::BTreeSet;

/// Strings from every pool entry, including nested `Obj!Class { off_8: "..." }`
/// dumps. Top-level `String:` entries alone miss MethodChannel names in AOT
/// builds where the channel object is constant-folded into the pool.
pub fn all_string_literals(model: &SnapshotModel) -> BTreeSet<String> {
    let mut out: BTreeSet<String> = model
        .string_pool_entries()
        .into_iter()
        .map(|(_, s)| s.to_owned())
        .collect();
    for (_, value) in model.object_fields() {
        for s in fruitter_frontend_quoted(&value) {
            out.insert(s);
        }
    }
    for entry in model.pool.values() {
        if let fruitter_core::snapshot::PoolEntry::Object { fields, .. } = entry {
            for (_, value) in fields {
                for s in fruitter_frontend_quoted(value) {
                    out.insert(s);
                }
            }
        }
    }
    out
}

fn fruitter_frontend_quoted(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut n = 0;
    while n < bytes.len() {
        if bytes[n] == b'"'
            && let Some(end) = s[n + 1..].find('"')
        {
            out.push(s[n + 1..n + 1 + end].to_owned());
            n += end + 2;
        } else {
            n += 1;
        }
    }
    out
}

pub fn channel_strings(model: &SnapshotModel) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for s in all_string_literals(model) {
        if s.len() > 160 || s.contains(' ') || !s.contains('/') {
            continue;
        }
        let lower = s.to_ascii_lowercase();
        if lower.starts_with("plugins.flutter.io/")
            || lower.starts_with("com.")
            || lower.starts_with("io.flutter/")
            || lower.contains("channel")
        {
            out.insert(s.to_owned());
        }
    }
    out
}

pub fn endpoint_strings(model: &SnapshotModel) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for s in all_string_literals(model) {
        if s.starts_with("http://") || s.starts_with("https://") {
            out.insert(s.to_owned());
        }
    }
    out
}

pub fn sanitize(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_alphanumeric() || c == '_' {
            out.push(c);
        } else if !out.ends_with('_') {
            out.push('_');
        }
    }
    out.trim_matches('_').to_owned()
}

/// Channel/endpoint anchor pass. The literal sets are computed once at
/// construction from the model (previously rebuilt per function — an
/// O(functions × pool) scan that dominated analyze wall time on large
/// binaries: 240s of 250s on wger). Behavior is unchanged.
pub struct ChannelAndEndpointExtractor {
    channels: BTreeSet<String>,
    endpoints: BTreeSet<String>,
}

impl ChannelAndEndpointExtractor {
    pub fn new(model: &SnapshotModel) -> Self {
        let mut channels = BTreeSet::new();
        let mut endpoints = BTreeSet::new();
        for s in all_string_literals(model) {
            if s.starts_with("http://") || s.starts_with("https://") {
                endpoints.insert(s.clone());
            }
            if s.len() > 160 || s.contains(' ') || !s.contains('/') {
                continue;
            }
            let lower = s.to_ascii_lowercase();
            if lower.starts_with("plugins.flutter.io/")
                || lower.starts_with("com.")
                || lower.starts_with("io.flutter/")
                || lower.contains("channel")
            {
                channels.insert(s);
            }
        }
        Self {
            channels,
            endpoints,
        }
    }
}

impl Pass for ChannelAndEndpointExtractor {
    fn name(&self) -> &'static str {
        "p4_anchors"
    }

    fn stage(&self) -> PassStage {
        PassStage::StageA
    }

    fn run_func(&self, model: &SnapshotModel, func_id: FuncId) -> Vec<RenameVote> {
        let Some(f) = model.functions.get(&func_id) else {
            return Vec::new();
        };
        if f.is_stub {
            return Vec::new();
        }
        let mut votes = Vec::new();
        let channels = &self.channels;
        let endpoints = &self.endpoints;

        for channel in channels.iter() {
            if f.constants.contains(channel) {
                let tail = channel.rsplit('/').next().unwrap_or(channel);
                votes.push(RenameVote::new(
                    SymbolKey::Function { addr: f.addr },
                    format!("channel_{}", sanitize(tail)),
                    Provenance::PlatformChannel {
                        channel: channel.clone(),
                    },
                    // Hint only: the channel name does not by itself prove the
                    // enclosing function's name, so it must not auto-rename.
                    to_millis(0.70),
                    "MethodChannel literal referenced by function",
                ));
            }
        }

        // `invokeMethod` itself is renamed by --obfuscate (e.g. KFb), but the
        // callee annotation still names the class: `MethodChannel::KFb`.
        // Anchor on the nearest constant string before such a call.
        let mut anchored_methods: BTreeSet<String> = BTreeSet::new();
        for (n, ins) in f.instructions.iter().enumerate() {
            let LirOp::Call(c) = &ins.op else {
                continue;
            };
            let is_channel_call = &*c.selector == "invokeMethod"
                || ins.text.contains("MethodChannel::")
                || ins
                    .asm_lines()
                    .iter()
                    .any(|a| a.contains("MethodChannel::"));
            if !is_channel_call {
                continue;
            }
            let method = f.instructions[..n]
                .iter()
                .rev()
                .take(8)
                .find_map(|prev| match &prev.op {
                    LirOp::ConstString { value, .. } => Some(value.to_string()),
                    _ => prev.strings().into_iter().next(),
                });
            if let Some(s) = method
                && s != "invokeMethod"
                && !channels.contains(&s)
                && !s.contains("://")
                && s.len() <= 60
                && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                && anchored_methods.insert(s.clone())
            {
                votes.push(RenameVote::new(
                    SymbolKey::Function { addr: f.addr },
                    format!("invokeMethod_{}", sanitize(&s)),
                    Provenance::StringAnchor { literal: s },
                    to_millis(0.70),
                    "string argument of a MethodChannel call",
                ));
            }
        }

        // Anchor-context propagation: a caller of an anchor-referencing
        // function inherits a decayed hint (0.80x per hop, BasisPoints),
        // up to 2 hops over resolved call-graph edges.
        {
            let mut frontier: BTreeSet<FuncId> =
                model.call_graph.get(&func_id).cloned().unwrap_or_default();
            let mut visited: BTreeSet<FuncId> = BTreeSet::from([func_id]);
            for hop in 1..=2u32 {
                let mut next_frontier: BTreeSet<FuncId> = BTreeSet::new();
                for callee_id in &frontier {
                    if !visited.insert(*callee_id) {
                        continue;
                    }
                    let Some(callee) = model.functions.get(callee_id) else {
                        continue;
                    };
                    if let Some(next) = model.call_graph.get(callee_id) {
                        next_frontier.extend(next.iter().copied());
                    }
                    let decay = [10_000u32, 8000, 6400][hop as usize];
                    for channel in channels.iter() {
                        if callee.constants.contains(channel) {
                            let tail = channel.rsplit('/').next().unwrap_or(channel);
                            votes.push(RenameVote::new(
                                SymbolKey::Function { addr: f.addr },
                                format!("channel_{}", sanitize(tail)),
                                Provenance::PlatformChannel {
                                    channel: channel.clone(),
                                },
                                700 * decay / 10_000,
                                format!("anchor propagated {hop} hop(s) via call graph"),
                            ));
                        }
                    }
                    for url in endpoints.iter() {
                        if callee.constants.contains(url) {
                            votes.push(RenameVote::new(
                                SymbolKey::Function { addr: f.addr },
                                format!("endpoint_{}", sanitize(url)),
                                Provenance::StringAnchor {
                                    literal: url.clone(),
                                },
                                700 * decay / 10_000,
                                format!("anchor propagated {hop} hop(s) via call graph"),
                            ));
                        }
                    }
                }
                frontier = next_frontier;
                if frontier.is_empty() {
                    break;
                }
            }
        }

        for url in endpoints.iter() {
            if f.constants.contains(url) {
                let host = url
                    .trim_start_matches("https://")
                    .trim_start_matches("http://")
                    .split('/')
                    .next()
                    .unwrap_or(url);
                votes.push(RenameVote::new(
                    SymbolKey::Function { addr: f.addr },
                    format!("endpoint_{}", sanitize(host)),
                    Provenance::StringAnchor {
                        literal: url.clone(),
                    },
                    to_millis(0.70),
                    "HTTP endpoint literal referenced by function",
                ));
            }
        }
        votes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fruitter_core::ids::PoolIdx;
    use fruitter_core::snapshot::{FunctionInfo, PoolEntry};

    #[test]
    fn extracts_channel_anchor() {
        let mut m = SnapshotModel::default();
        m.pool.insert(
            PoolIdx::new(8),
            PoolEntry::String("plugins.flutter.io/firebase_messaging".to_owned()),
        );
        let mut f = FunctionInfo::new(0x1000);
        f.constants
            .insert("plugins.flutter.io/firebase_messaging".to_owned());
        m.functions.insert(f.id, f);
        let votes = ChannelAndEndpointExtractor::new(&m).run_func(&m, FuncId::new(0x1000));
        assert!(
            votes
                .iter()
                .any(|v| v.candidate == "channel_firebase_messaging")
        );
        assert!(matches!(
            votes[0].provenance,
            Provenance::PlatformChannel { .. }
        ));
    }
}
