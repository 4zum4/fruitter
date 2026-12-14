//! Deterministic, zero-loss emission file naming (Plan v10, Rule 18).
//!
//! URIs are assigned file names grouped by `(group, lowercase(filename))`:
//! a group with a single URI keeps the short name; colliding groups (same
//! basename in different packages, or names differing only by case, which
//! collide on case-insensitive filesystems such as NTFS/APFS) get an
//! 8-hex-digit FNV-1a hash of the full URI inserted before the extension.
//! Empty URIs become `anonymous`; Windows device names (`CON`, `PRN`, ...)
//! get a `_` prefix. Assignment iterates URIs in sorted order, so output
//! is byte-for-byte deterministic regardless of thread count.

use std::collections::{BTreeMap, BTreeSet};

/// FNV-1a 64-bit over the full URI; rendered as 8 lowercase hex digits
/// (low 32 bits) for the collision suffix.
fn hash8(uri: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in uri.as_bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{:08x}", hash as u32)
}

const WINDOWS_DEVICE_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Sanitize a URI basename into a safe file stem: invalid characters become
/// `_`, trailing dots/spaces are trimmed (Windows), an empty/all-dots stem
/// becomes `anonymous`, and Windows device names get a `_` prefix.
pub fn sanitize_stem(uri: &str) -> String {
    let base = uri.rsplit(['/', '\\']).next().unwrap_or("");
    let mut stem: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    while stem.ends_with('.') || stem.ends_with(' ') {
        stem.pop();
    }
    if stem.is_empty() || stem.chars().all(|c| c == '.') {
        return "anonymous".to_owned();
    }
    let head = stem.split('.').next().unwrap_or("");
    if WINDOWS_DEVICE_NAMES.contains(&head.to_ascii_uppercase().as_str()) {
        stem = format!("_{stem}");
    }
    stem
}

/// Final file name for `stem` in the given dialect (`hir` => `<stem>.hir.dart`,
/// `linear` => `<stem>.dart` unless the stem already ends in `.dart`).
fn final_name(stem: &str, hir: bool, hash_suffix: Option<&str>) -> String {
    match (hir, hash_suffix) {
        (true, None) => format!("{stem}.hir.dart"),
        (true, Some(h)) => format!("{stem}__{h}.hir.dart"),
        (false, None) => {
            if stem.ends_with(".dart") {
                stem.to_owned()
            } else {
                format!("{stem}.dart")
            }
        }
        (false, Some(h)) => {
            let base = stem.strip_suffix(".dart").unwrap_or(stem);
            format!("{base}__{h}.dart")
        }
    }
}

/// Assign a unique (case-insensitively, within each group) file name to
/// every URI. `group` separates directories whose collisions do not matter
/// against each other (e.g. `app` vs `packages` for linear output; use ""
/// for the single flat `hir/` directory). URIs must be unique in the input;
/// duplicates are de-duplicated (first wins after sorting).
pub fn assign_file_names<'a>(
    entries: impl IntoIterator<Item = (&'a str, &'a str)>,
    hir: bool,
) -> BTreeMap<String, String> {
    let mut uris: Vec<(&str, &str)> = entries.into_iter().collect();
    uris.sort();
    uris.dedup();
    // Group key: (group, lowercase final short name).
    let mut groups: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut stems: Vec<(String, String, String)> = Vec::with_capacity(uris.len()); // (uri, group, stem)
    for (uri, group) in &uris {
        let stem = sanitize_stem(uri);
        let short = final_name(&stem, hir, None).to_ascii_lowercase();
        *groups.entry((group.to_string(), short)).or_default() += 1;
        stems.push((uri.to_string(), group.to_string(), stem));
    }
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    // Track assigned names per group (lowercase) to guarantee uniqueness
    // even against a second-level hash collision.
    let mut taken: BTreeSet<(String, String)> = BTreeSet::new();
    for (uri, group, stem) in &stems {
        let short = final_name(stem, hir, None).to_ascii_lowercase();
        let colliding = groups.get(&(group.clone(), short)).copied().unwrap_or(0) > 1;
        let mut name = if colliding {
            final_name(stem, hir, Some(&hash8(uri)))
        } else {
            final_name(stem, hir, None)
        };
        let mut n = 2usize;
        while !taken.insert((group.clone(), name.to_ascii_lowercase())) {
            name = if hir {
                format!("{stem}__{}__{n}.hir.dart", hash8(uri))
            } else {
                let base = stem.strip_suffix(".dart").unwrap_or(stem);
                format!("{base}__{}__{n}.dart", hash8(uri))
            };
            n += 1;
        }
        out.insert(uri.clone(), name);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn case_only_differences_get_distinct_files() {
        let uris = ["kSm", "Ksm", "ksM"];
        let m = assign_file_names(uris.iter().copied().zip(std::iter::repeat("")), true);
        let names: BTreeSet<&String> = m.values().collect();
        assert_eq!(names.len(), 3, "{m:?}");
        assert!(m.values().all(|n| n.ends_with(".hir.dart")), "{m:?}");
    }

    #[test]
    fn same_basename_different_package_gets_distinct_files() {
        let uris = ["package:a/u.dart", "package:b/u.dart"];
        let m = assign_file_names(uris.iter().copied().zip(std::iter::repeat("")), false);
        let names: BTreeSet<&String> = m.values().collect();
        assert_eq!(names.len(), 2, "{m:?}");
        assert!(names.iter().all(|n| n.contains("__")), "{m:?}");
    }

    #[test]
    fn empty_uri_and_windows_device_names_are_safe() {
        let uris = ["", "CON", "con.dart", "package:x/NUL.dart"];
        let m = assign_file_names(uris.iter().copied().zip(std::iter::repeat("")), true);
        let names: BTreeSet<&String> = m.values().collect();
        assert_eq!(names.len(), uris.len(), "{m:?}");
        assert_eq!(m[""], "anonymous.hir.dart");
        assert_eq!(m["CON"], "_CON.hir.dart");
        assert!(m["con.dart"].starts_with("_con"), "{m:?}");
    }

    #[test]
    fn unique_names_stay_short_and_groups_do_not_collide() {
        let entries = [
            ("package:a/u.dart", "app"),
            ("package:b/u.dart", "packages"),
        ];
        let m = assign_file_names(entries.iter().copied(), false);
        assert_eq!(m["package:a/u.dart"], "u.dart");
        assert_eq!(m["package:b/u.dart"], "u.dart");
        let single = assign_file_names([("dart:core/list.dart", "")].iter().copied(), false);
        assert_eq!(single["dart:core/list.dart"], "list.dart");
    }

    #[test]
    fn assignment_is_deterministic() {
        let uris = ["package:b/u.dart", "package:a/u.dart", "u.dart", ""];
        let a = assign_file_names(uris.iter().copied().zip(std::iter::repeat("")), true);
        let mut shuffled = uris;
        shuffled.reverse();
        let b = assign_file_names(shuffled.iter().copied().zip(std::iter::repeat("")), true);
        assert_eq!(a, b);
    }
}
