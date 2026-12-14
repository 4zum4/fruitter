//! Deterministic two-stage pass manager. Work is parallelized with rayon but
//! results are collected into ordered maps and sorted before being merged.

use crate::ids::FuncId;
use crate::provenance::RenameVote;
use crate::snapshot::SnapshotModel;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PassStage {
    /// Runs on `SnapshotModel + LIR`, before SSA exists.
    StageA,
    /// Runs on typed SSA MIR.
    StageB,
}

pub trait Pass: Send + Sync {
    fn name(&self) -> &'static str;
    fn stage(&self) -> PassStage;
    fn run_func(&self, model: &SnapshotModel, func_id: FuncId) -> Vec<RenameVote>;
    fn run_global(&self, _model: &SnapshotModel) -> Vec<RenameVote> {
        Vec::new()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PassReport {
    pub votes: Vec<RenameVote>,
    pub per_pass: BTreeMap<String, usize>,
    pub elapsed_ms: u128,
}

pub struct PassManager {
    passes: Vec<Box<dyn Pass>>,
}

impl Default for PassManager {
    fn default() -> Self {
        Self::new()
    }
}

impl PassManager {
    pub fn new() -> Self {
        Self { passes: Vec::new() }
    }

    pub fn add(&mut self, pass: Box<dyn Pass>) {
        // Stable order: Stage A first, then lexicographic by name.
        self.passes.push(pass);
        self.passes
            .sort_by_key(|p| (p.stage() as u8, p.name().to_owned()));
    }

    pub fn pass_names(&self) -> Vec<&'static str> {
        self.passes.iter().map(|p| p.name()).collect()
    }

    pub fn run(&self, model: &SnapshotModel, func_ids: &[FuncId]) -> PassReport {
        let started = Instant::now();
        let mut ids: Vec<FuncId> = func_ids.to_vec();
        ids.sort();
        ids.dedup();

        let mut votes: BTreeMap<(String, FuncId, String), RenameVote> = BTreeMap::new();
        let mut per_pass: BTreeMap<String, usize> = BTreeMap::new();

        for pass in &self.passes {
            let global = pass.run_global(model);
            let per_func: Vec<Vec<RenameVote>> =
                ids.par_iter().map(|id| pass.run_func(model, *id)).collect();

            let mut pass_votes: Vec<RenameVote> = global;
            for mut v in per_func.into_iter().flatten() {
                v.reason = format!("{}: {}", pass.name(), v.reason);
                pass_votes.push(v);
            }
            // Deterministic sort before insertion: order of rayon completion
            // can never influence the result.
            pass_votes.sort_by(|a, b| {
                a.key
                    .sort_key()
                    .cmp(&b.key.sort_key())
                    .then_with(|| a.candidate.cmp(&b.candidate))
                    .then_with(|| a.provenance.cmp(&b.provenance))
                    .then_with(|| a.score_millis.cmp(&b.score_millis))
            });
            per_pass.insert(pass.name().to_owned(), pass_votes.len());
            for v in pass_votes {
                let key = (
                    pass.name().to_owned(),
                    v.func_id.unwrap_or(FuncId::new(u64::MAX)),
                    format!("{}|{}|{}", v.key.sort_key(), v.candidate, v.reason),
                );
                votes.insert(key, v);
            }
        }

        let mut all: Vec<RenameVote> = votes.into_values().collect();
        all.sort_by(|a, b| {
            a.key
                .sort_key()
                .cmp(&b.key.sort_key())
                .then_with(|| a.candidate.cmp(&b.candidate))
                .then_with(|| a.provenance.cmp(&b.provenance))
        });
        PassReport {
            votes: all,
            per_pass,
            elapsed_ms: started.elapsed().as_millis(),
        }
    }
}
