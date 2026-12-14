//! Frontend-neutral snapshot model. All collections that are ever emitted are
//! `BTreeMap`/`BTreeSet` so serialization is byte-for-byte deterministic.

use crate::ids::{ClassId, FieldId, FuncId, LibraryId, PoolIdx};
use crate::lir::LirInstruction;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum PointerMode {
    /// Compressed pointers: 32-bit heap offset, base kept in X28.
    Compressed32 {
        heap_base_reg: String,
    },
    Uncompressed64,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum SnapshotSource {
    #[default]
    Blutter,
    Jadart,
    NativeElfStub,
    Merged,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Library {
    pub id: LibraryId,
    pub uri: String,
    pub source_file: String,
    pub is_app: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassInfo {
    pub id: ClassId,
    pub name: String,
    pub library_uri: String,
    pub super_name: Option<String>,
    #[serde(default)]
    pub interfaces: Vec<String>,
    #[serde(default)]
    pub mixins: Vec<String>,
    pub size: Option<u64>,
    pub source_file: String,
    pub fields: BTreeSet<FieldId>,
    pub function_ids: BTreeSet<FuncId>,
}

/// Decoded `FunctionType` (cid 50) signature metadata (Phase P).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct FunctionSignature {
    #[serde(default)]
    pub num_fixed_params: u32,
    #[serde(default)]
    pub num_optional_params: u32,
    #[serde(default)]
    pub has_named_params: bool,
    #[serde(default)]
    pub num_implicit_params: u32,
    /// Named-parameter names from `named_parameter_names` (may be empty).
    #[serde(default)]
    pub param_names: Vec<String>,
    /// Resolved class names for `parameter_types` entries (empty if the
    /// refs are not plain class objects).
    #[serde(default)]
    pub param_type_names: Vec<String>,
    #[serde(default)]
    pub result_type_name: Option<String>,
}

/// One `ExceptionHandlers` entry (cid 28, Phase P).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExceptionHandlerEntry {
    pub handler_pc_offset: u64,
    pub outer_try_index: i32,
    pub needs_stacktrace: bool,
    pub has_catch_all: bool,
    pub is_generated: bool,
}

/// One try region derived from PcDescriptors + ExceptionHandlers
/// (Phase P ranges, consumed by the structurer's try emission).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TryRange {
    pub try_index: i32,
    /// First pc offset (from code entry) whose descriptor has this
    /// try_index.
    pub start_pc_offset: u64,
    /// First pc offset after the last descriptor with this try_index
    /// (or function size when the try runs to the end).
    pub end_pc_offset: u64,
    pub handler_pc_offset: u64,
    pub outer_try_index: i32,
}

/// One decoded `Field` object (cid 11, Phase P).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldCatalogEntry {
    pub name: String,
    pub owner_class_id: Option<ClassId>,
    /// `host_offset_or_field_id` Smi value: word offset for instance
    /// fields (byte offset = words * 4 on compressed-pointer ARM64),
    /// field-table index for static fields.
    pub host_offset: i64,
    pub kind_bits: u32,
}

impl FieldCatalogEntry {
    pub fn is_static(&self) -> bool {
        self.kind_bits & 0b10 != 0
    }
    pub fn is_final(&self) -> bool {
        self.kind_bits & 0b100 != 0
    }
    pub fn is_const(&self) -> bool {
        self.kind_bits & 0b1 != 0
    }
    pub fn is_late(&self) -> bool {
        self.kind_bits & (1 << 10) != 0
    }
    /// Byte offset for instance fields (words * 4), None for statics.
    pub fn byte_offset(&self) -> Option<i64> {
        if self.is_static() {
            None
        } else {
            Some(self.host_offset * 4)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionInfo {
    pub id: FuncId,
    pub addr: u64,
    pub raw_name: String,
    pub class_name: String,
    pub class_id: Option<ClassId>,
    pub library_uri: String,
    pub source_file: String,
    pub modifiers: String,
    pub params: String,
    pub size: u64,
    pub is_closure: bool,
    pub is_stub: bool,
    pub instructions: Vec<LirInstruction>,
    /// Stable fingerprint inputs, extracted while parsing.
    pub constants: BTreeSet<String>,
    pub selector_calls: BTreeSet<String>,
    pub pool_refs: BTreeSet<PoolIdx>,
    pub callees: BTreeSet<FuncId>,
    /// Decoded FunctionType signature (Phase P; None for stub/Blutter paths
    /// that do not carry snapshot metadata).
    #[serde(default)]
    pub signature: Option<FunctionSignature>,
    /// Exception handler regions from the function's Code object (Phase P).
    #[serde(default)]
    pub exception_handlers: Vec<ExceptionHandlerEntry>,
    /// For closures: entry VA of the parent function (Phase P).
    #[serde(default)]
    pub closure_parent_addr: Option<u64>,
    /// Try regions from PcDescriptors (Phase P/Q).
    #[serde(default)]
    pub try_ranges: Vec<TryRange>,
}

impl FunctionInfo {
    pub fn new(addr: u64) -> Self {
        Self {
            id: FuncId::new(addr),
            addr,
            raw_name: String::new(),
            class_name: String::new(),
            class_id: None,
            library_uri: String::new(),
            source_file: String::new(),
            modifiers: String::new(),
            params: String::new(),
            size: 0,
            is_closure: false,
            is_stub: false,
            instructions: Vec::new(),
            constants: BTreeSet::new(),
            selector_calls: BTreeSet::new(),
            pool_refs: BTreeSet::new(),
            callees: BTreeSet::new(),
            signature: None,
            exception_handlers: Vec::new(),
            closure_parent_addr: None,
            try_ranges: Vec::new(),
        }
    }

    /// Qualified identity used in reports: `uri::Class::name@addr`.
    pub fn qualified_name(&self) -> String {
        let mut s = String::new();
        if !self.library_uri.is_empty() {
            s.push_str(&self.library_uri);
            s.push_str("::");
        }
        if !self.class_name.is_empty() {
            s.push_str(&self.class_name);
            s.push_str("::");
        }
        s.push_str(if self.raw_name.is_empty() {
            "<anonymous>"
        } else {
            &self.raw_name
        });
        s
    }

    pub fn identity_without_name(&self) -> String {
        format!(
            "{}::{}::{:08x}",
            self.library_uri, self.class_name, self.addr
        )
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum PoolEntry {
    String(String),
    Smi(i64),
    Mint(i64),
    /// IEEE-754 bits, kept as `u64` to keep `Ord` and JSON stable.
    Double(u64),
    Bool(bool),
    Null,
    ClassRef(String),
    FieldRef(String),
    FunctionRef {
        name: String,
        addr: u64,
    },
    Closure {
        addr: u64,
        owner: String,
    },
    UnlinkedCall {
        selector: String,
        args_desc: Option<PoolIdx>,
    },
    SubtypeTestCache,
    ImmutableList(Vec<PoolIdx>),
    ImmutableMap(Vec<(PoolIdx, PoolIdx)>),
    TypeArgs(String),
    Object {
        class_name: String,
        addr: u64,
        fields: Vec<(String, String)>,
    },
    Unknown(String),
}

impl PoolEntry {
    /// Terms used by the weighted fuzzy fingerprint pass. Common boilerplate
    /// strings (URIs, type argument dumps) are deliberately down-weighted by
    /// the caller, not here.
    pub fn constant_terms(&self) -> Vec<String> {
        match self {
            Self::String(s) => vec![s.clone()],
            Self::Smi(n) => vec![format!("int:{n}")],
            Self::Mint(n) => vec![format!("int64:{n}")],
            Self::Double(bits) => vec![format!("double:{bits:x}")],
            Self::Bool(b) => vec![format!("bool:{b}")],
            Self::Null => vec!["null".to_owned()],
            Self::ClassRef(s) => vec![format!("class:{s}")],
            Self::FieldRef(s) => vec![format!("field:{s}")],
            Self::FunctionRef { name, .. } => vec![format!("func:{name}")],
            Self::Closure { owner, .. } => vec![format!("closure:{owner}")],
            Self::UnlinkedCall { selector, .. } => vec![format!("selector:{selector}")],
            Self::SubtypeTestCache => vec!["subtype-cache".to_owned()],
            Self::ImmutableList(_) => vec!["list".to_owned()],
            Self::ImmutableMap(_) => vec!["map".to_owned()],
            Self::TypeArgs(t) => vec![format!("typeargs:{t}")],
            Self::Object { class_name, .. } => vec![format!("obj:{class_name}")],
            Self::Unknown(raw) => vec![format!("raw:{raw}")],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotModel {
    pub source: SnapshotSource,
    pub dart_version: Option<String>,
    pub pointer_mode: PointerMode,
    pub libraries: std::collections::BTreeMap<LibraryId, Library>,
    pub classes: std::collections::BTreeMap<ClassId, ClassInfo>,
    pub functions: std::collections::BTreeMap<FuncId, FunctionInfo>,
    pub pool: std::collections::BTreeMap<PoolIdx, PoolEntry>,
    pub call_graph: std::collections::BTreeMap<FuncId, BTreeSet<FuncId>>,
    pub warnings: Vec<String>,
    /// Decoded Field catalog (Phase P), sorted by (owner cid, host offset).
    #[serde(default)]
    pub field_catalog: Vec<FieldCatalogEntry>,
    /// Global Dispatch Table entries (Phase P): instructions-table code
    /// index per entry, `u64::MAX` for null-error-stub entries.
    #[serde(default)]
    pub dispatch_table: Vec<u64>,
    #[serde(default)]
    pub dispatch_first_code_id: u64,
}

impl Default for SnapshotModel {
    fn default() -> Self {
        Self {
            source: SnapshotSource::Blutter,
            dart_version: None,
            pointer_mode: PointerMode::Unknown,
            libraries: std::collections::BTreeMap::new(),
            classes: std::collections::BTreeMap::new(),
            functions: std::collections::BTreeMap::new(),
            pool: std::collections::BTreeMap::new(),
            call_graph: std::collections::BTreeMap::new(),
            warnings: Vec::new(),
            field_catalog: Vec::new(),
            dispatch_table: Vec::new(),
            dispatch_first_code_id: 0,
        }
    }
}

impl SnapshotModel {
    pub fn functions_by_uri(&self, uri: &str) -> Vec<&FunctionInfo> {
        let mut v: Vec<_> = self
            .functions
            .values()
            .filter(|f| f.library_uri == uri)
            .collect();
        v.sort_by_key(|f| f.addr);
        v
    }

    pub fn app_functions(&self) -> Vec<&FunctionInfo> {
        let mut v: Vec<_> = self.functions.values().filter(|f| !f.is_stub).collect();
        v.sort_by_key(|f| f.addr);
        v
    }

    pub fn string_pool_entries(&self) -> Vec<(PoolIdx, &str)> {
        let mut out = Vec::new();
        for (idx, entry) in &self.pool {
            if let PoolEntry::String(s) = entry {
                out.push((*idx, s.as_str()));
            }
        }
        out.sort_by_key(|(idx, _)| *idx);
        out
    }

    /// All objs.txt object fields, keyed by `Class@addr : field`.
    pub fn object_fields(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for entry in self.pool.values() {
            if let PoolEntry::Object {
                class_name,
                addr,
                fields,
            } = entry
            {
                for (key, value) in fields {
                    out.push((format!("{class_name}@{addr:x}:{key}"), value.clone()));
                }
            }
        }
        out.sort();
        out
    }
}
