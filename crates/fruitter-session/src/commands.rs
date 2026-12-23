//! Navigation history, undoable edit commands and the Dart identifier
//! validator (Plan v12, Rule 24). Pure value types + rules, no I/O: the
//! session applies commands to its overlay/indexes/cache.

use fruitter_core::ids::{ClassId, FuncId, ValueId};
use fruitter_core::provenance::{AnnotatedName, NameOverlay};
use fruitter_core::types::DartType;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Which side-by-side arrangement the GUI shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ViewMode {
    #[default]
    AsmHir,
    GraphHir,
    FullGraph,
}

impl ViewMode {
    pub fn label(self) -> &'static str {
        match self {
            ViewMode::AsmHir => "ASM + HIR",
            ViewMode::GraphHir => "Graph + HIR",
            ViewMode::FullGraph => "Full Graph",
        }
    }
}

/// One navigation stop: function + optional address + view arrangement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NavEntry {
    pub func: FuncId,
    pub addr: Option<u64>,
    pub view: ViewMode,
}

/// Back/forward history (`Esc` / `Alt+Left` / `Alt+Right`).
#[derive(Debug, Clone, Default)]
pub struct NavHistory {
    back: Vec<NavEntry>,
    forward: Vec<NavEntry>,
    current: Option<NavEntry>,
}

impl NavHistory {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn current(&self) -> Option<NavEntry> {
        self.current
    }
    pub fn can_back(&self) -> bool {
        self.current.is_some() && !self.back.is_empty()
    }
    pub fn can_forward(&self) -> bool {
        !self.forward.is_empty()
    }
    /// Record a new stop (forward stack cleared, duplicates collapsed).
    pub fn push(&mut self, entry: NavEntry) {
        if self.current == Some(entry) {
            return;
        }
        if let Some(cur) = self.current.take() {
            self.back.push(cur);
        }
        self.current = Some(entry);
        self.forward.clear();
    }
    /// Same-function address moves update in place without history noise.
    pub fn set_addr(&mut self, addr: Option<u64>) {
        if let Some(cur) = &mut self.current {
            cur.addr = addr;
        }
    }
    pub fn back(&mut self) -> Option<NavEntry> {
        let prev = self.back.pop()?;
        if let Some(cur) = self.current.take() {
            self.forward.push(cur);
        }
        self.current = Some(prev);
        Some(prev)
    }
    pub fn forward(&mut self) -> Option<NavEntry> {
        let next = self.forward.pop()?;
        if let Some(cur) = self.current.take() {
            self.back.push(cur);
        }
        self.current = Some(next);
        Some(next)
    }
}

/// Snapshot of the analysis-layer tables replaced by an Auto-Deobf run,
/// so the whole run undoes as one command (Plan v12 Phase 5).
#[derive(Debug, Clone, Default)]
pub struct DeobfSnapshot {
    pub resolved_funcs: BTreeMap<FuncId, AnnotatedName>,
    pub resolved_fields: BTreeMap<String, AnnotatedName>,
    pub return_types: BTreeMap<FuncId, DartType>,
    pub field_types: BTreeMap<String, DartType>,
}

/// One undoable edit. `old`/`new` hold overlay values (`""` = cleared).
#[derive(Debug, Clone)]
pub enum Command {
    RenameFunc {
        id: FuncId,
        old: String,
        new: String,
    },
    RenameClass {
        id: ClassId,
        old: String,
        new: String,
    },
    RenameField {
        class: ClassId,
        raw_offset: u32,
        old: String,
        new: String,
    },
    RenameLocal {
        func: FuncId,
        value: ValueId,
        old: String,
        new: String,
    },
    SetComment {
        func: FuncId,
        addr: u64,
        old: String,
        new: String,
    },
    ApplyDeobf {
        before: DeobfSnapshot,
        after: DeobfSnapshot,
    },
}

impl Command {
    pub fn label(&self) -> String {
        match self {
            Command::RenameFunc { id, new, .. } => format!("rename func {:#x} -> {new}", id.get()),
            Command::RenameClass { id, new, .. } => format!("rename class {id} -> {new}"),
            Command::RenameField {
                class,
                raw_offset,
                new,
                ..
            } => {
                format!("rename field {class}:{raw_offset:#x} -> {new}")
            }
            Command::RenameLocal { value, new, .. } => format!("rename v{} -> {new}", value.get()),
            Command::SetComment { addr, .. } => format!("comment @{addr:#x}"),
            Command::ApplyDeobf { .. } => "apply auto-deobf".to_owned(),
        }
    }
}

/// Undo/redo stacks. Applying a fresh command clears the redo stack.
#[derive(Debug, Clone, Default)]
pub struct CommandStack {
    undo: Vec<Command>,
    redo: Vec<Command>,
}

impl CommandStack {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn push(&mut self, cmd: Command) {
        self.undo.push(cmd);
        self.redo.clear();
    }
    pub fn pop_undo(&mut self) -> Option<Command> {
        self.undo.pop()
    }
    pub fn pop_redo(&mut self) -> Option<Command> {
        self.redo.pop()
    }
    pub fn push_redo(&mut self, cmd: Command) {
        self.redo.push(cmd);
    }
    pub fn push_undo(&mut self, cmd: Command) {
        self.undo.push(cmd);
    }
    pub fn can_undo(&self) -> bool {
        !self.undo.is_empty()
    }
    pub fn can_redo(&self) -> bool {
        !self.redo.is_empty()
    }
    pub fn undo_label(&self) -> Option<String> {
        self.undo.last().map(Command::label)
    }
    pub fn clear(&mut self) {
        self.undo.clear();
        self.redo.clear();
    }
    pub fn len(&self) -> usize {
        self.undo.len()
    }
    pub fn is_empty(&self) -> bool {
        self.undo.is_empty()
    }
}

/// Apply `cmd` in the given direction to an overlay/tables pair. Kept free
/// of session state so it is unit-testable in isolation.
pub fn apply_to_overlay(overlay: &mut NameOverlay, cmd: &Command, forward: bool) {
    let pick = |old: &str, new: &str| if forward { new } else { old }.to_owned();
    match cmd {
        Command::RenameFunc { id, old, new } => {
            overlay.set_func(*id, &pick(old, new));
        }
        Command::RenameClass { id, old, new } => {
            overlay.set_class(*id, &pick(old, new));
        }
        Command::RenameField {
            class,
            raw_offset,
            old,
            new,
        } => {
            overlay.set_field(*class, *raw_offset, &pick(old, new));
        }
        Command::RenameLocal {
            func,
            value,
            old,
            new,
        } => {
            overlay.set_local(*func, *value, &pick(old, new));
        }
        Command::SetComment {
            func,
            addr,
            old,
            new,
        } => {
            overlay.set_comment(*func, *addr, &pick(old, new));
        }
        Command::ApplyDeobf { .. } => {}
    }
}

/// Dart reserved words (cannot be identifiers) + built-in identifiers
/// (cannot be local variable names), Plan v12 Rule 24 validator set.
pub const DART_RESERVED: &[&str] = &[
    "abstract",
    "as",
    "assert",
    "async",
    "await",
    "base",
    "break",
    "case",
    "catch",
    "class",
    "const",
    "continue",
    "covariant",
    "default",
    "deferred",
    "do",
    "dynamic",
    "else",
    "enum",
    "export",
    "extends",
    "extension",
    "external",
    "factory",
    "false",
    "final",
    "finally",
    "for",
    "get",
    "hide",
    "if",
    "implements",
    "import",
    "in",
    "interface",
    "is",
    "late",
    "library",
    "mixin",
    "new",
    "null",
    "of",
    "operator",
    "part",
    "required",
    "rethrow",
    "return",
    "sealed",
    "set",
    "show",
    "static",
    "super",
    "switch",
    "sync",
    "this",
    "throw",
    "true",
    "try",
    "type",
    "typedef",
    "var",
    "void",
    "when",
    "while",
    "with",
    "yield",
];

pub const DART_BUILTIN: &[&str] = &[
    "Function", "List", "Map", "Set", "Object", "Never", "Record", "String", "bool", "double",
    "int", "num", "Future", "Stream", "Iterable", "Enum", "Pattern", "Uri", "DateTime",
];

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ValidateError {
    #[error("empty name")]
    Empty,
    #[error("invalid Dart identifier {0:?} (expected [a-zA-Z_$][a-zA-Z0-9_$]*)")]
    BadChars(String),
    #[error("{0:?} is a Dart reserved word")]
    Reserved(String),
    #[error("{0:?} is a Dart built-in identifier and cannot name a local variable")]
    Builtin(String),
    #[error("local name {0:?} already used in this function")]
    DuplicateLocal(String),
}

/// Validate a user rename (Rule 24): identifier shape, keyword sets, and
/// (for locals) collision with another renamed local in the same function.
/// `existing_locals` are the currently renamed local names in that scope.
pub fn validate_dart_identifier(
    name: &str,
    existing_locals: &BTreeSet<String>,
) -> Result<(), ValidateError> {
    let name = name.trim();
    if name.is_empty() {
        return Err(ValidateError::Empty);
    }
    let mut chars = name.chars();
    let first = chars.next().unwrap();
    if !(first.is_ascii_alphabetic() || first == '_' || first == '$') {
        return Err(ValidateError::BadChars(name.to_owned()));
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$') {
        return Err(ValidateError::BadChars(name.to_owned()));
    }
    if DART_RESERVED.contains(&name) {
        return Err(ValidateError::Reserved(name.to_owned()));
    }
    if DART_BUILTIN.contains(&name) {
        return Err(ValidateError::Builtin(name.to_owned()));
    }
    if existing_locals.contains(name) {
        return Err(ValidateError::DuplicateLocal(name.to_owned()));
    }
    Ok(())
}

/// Local-variable validation convenience: existing names come from the
/// overlay's renames for this function (excluding the value being renamed).
pub fn validate_local_name(
    overlay: &NameOverlay,
    func: FuncId,
    value: ValueId,
    name: &str,
) -> Result<(), ValidateError> {
    let mut existing = BTreeSet::new();
    for ((f, v), n) in &overlay.locals {
        if *f == func && *v != value {
            existing.insert(n.clone());
        }
    }
    validate_dart_identifier(name, &existing)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validator_blocks_keywords_and_duplicates() {
        let none = BTreeSet::new();
        assert!(validate_dart_identifier("myVar", &none).is_ok());
        assert!(validate_dart_identifier("_private", &none).is_ok());
        assert!(validate_dart_identifier("$tmp", &none).is_ok());
        assert!(validate_dart_identifier("User2", &none).is_ok());
        for kw in [
            "try", "catch", "finally", "class", "final", "var", "if", "else", "while", "for",
            "return", "void", "null", "this", "super", "true", "false",
        ] {
            assert_eq!(
                validate_dart_identifier(kw, &none),
                Err(ValidateError::Reserved(kw.into())),
                "{kw}"
            );
        }
        assert_eq!(
            validate_dart_identifier("int", &none),
            Err(ValidateError::Builtin("int".into()))
        );
        assert_eq!(
            validate_dart_identifier("2bad", &none),
            Err(ValidateError::BadChars("2bad".into()))
        );
        assert_eq!(
            validate_dart_identifier("has space", &none),
            Err(ValidateError::BadChars("has space".into()))
        );
        assert_eq!(
            validate_dart_identifier("", &none),
            Err(ValidateError::Empty)
        );
        let existing = BTreeSet::from(["taken".to_owned()]);
        assert_eq!(
            validate_dart_identifier("taken", &existing),
            Err(ValidateError::DuplicateLocal("taken".into()))
        );
    }

    #[test]
    fn nav_history_back_forward() {
        let mut h = NavHistory::new();
        let a = NavEntry {
            func: FuncId::new(0x10),
            addr: None,
            view: ViewMode::AsmHir,
        };
        let b = NavEntry {
            func: FuncId::new(0x20),
            addr: Some(0x24),
            view: ViewMode::GraphHir,
        };
        h.push(a);
        h.push(a); // duplicate collapses
        assert!(!h.can_back());
        h.push(b);
        assert!(h.can_back());
        assert_eq!(h.back(), Some(a));
        assert!(h.can_forward());
        assert_eq!(h.forward(), Some(b));
        assert_eq!(h.current(), Some(b));
    }

    #[test]
    fn command_stack_undo_redo_roundtrip() {
        let mut overlay = NameOverlay::new();
        let mut stack = CommandStack::new();
        let cmd = Command::RenameFunc {
            id: FuncId::new(0x10),
            old: String::new(),
            new: "login".into(),
        };
        apply_to_overlay(&mut overlay, &cmd, true);
        stack.push(cmd);
        assert_eq!(overlay.func_name(FuncId::new(0x10)), Some("login"));
        let undone = stack.pop_undo().unwrap();
        apply_to_overlay(&mut overlay, &undone, false);
        assert_eq!(overlay.func_name(FuncId::new(0x10)), None);
        stack.push_redo(undone);
        let redone = stack.pop_redo().unwrap();
        apply_to_overlay(&mut overlay, &redone, true);
        assert_eq!(overlay.func_name(FuncId::new(0x10)), Some("login"));
    }
}
