//! Opaque, ordered newtype IDs. Every ID is `Ord` so it can be used as a key in
//! `BTreeMap`/`BTreeSet`, which is what makes all emitted output deterministic.

use serde::{Deserialize, Serialize};
use std::fmt;

macro_rules! id_newtype {
    ($name:ident, $inner:ty, $doc:expr) => {
        #[doc = $doc]
        #[derive(
            Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
        )]
        pub struct $name(pub $inner);

        impl $name {
            pub const fn new(value: $inner) -> Self {
                Self(value)
            }
            pub const fn get(self) -> $inner {
                self.0
            }
        }

        impl From<$inner> for $name {
            fn from(value: $inner) -> Self {
                Self(value)
            }
        }

        impl From<$name> for $inner {
            fn from(value: $name) -> Self {
                value.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}", self.0)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), self.0)
            }
        }
    };
}

id_newtype!(
    LibraryId,
    u32,
    "Identity of a Dart library (`// lib: ..., url:`)."
);
id_newtype!(
    ClassId,
    u64,
    "Dart VM class ID, or a synthetic stable ID for snapshot classes."
);
id_newtype!(
    FuncId,
    u64,
    "Function identity = code address in `libapp.so` (stable within one build)."
);
id_newtype!(
    FieldId,
    u64,
    "Field identity = (class id << 32) | byte offset."
);
id_newtype!(PoolIdx, u32, "Object pool offset in bytes (`[pp+0x...]`).");
id_newtype!(BlockId, u64, "Basic block identity inside a function.");
id_newtype!(ValueId, u64, "SSA value identity inside a function.");
