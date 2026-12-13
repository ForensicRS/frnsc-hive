//! `cargo +nightly fuzz run hive_reader`: a hostile hive file opened, walked, looked up and
//! carved through the public reader. No input may panic, hang or allocate without bound: a
//! timeout or an out-of-memory report from libFuzzer is a finding, like a crash.
//!
//! Seeds: the fixture hives under `artifacts/` (copy them into `fuzz/corpus/hive_reader/`).
#![no_main]

use forensic_rs::prelude::testing::InMemoryVirtualFileSystem;
use forensic_rs::prelude::*;
use frnsc_hive::reader::{HiveFiles, HiveRegistryReader};
use libfuzzer_sys::fuzz_target;

/// Keys opened per input, and how deep: a hive whose subkeys name an ancestor is an infinite
/// tree, and bounding that is the caller's job, not the parser's.
const MAX_KEYS: usize = 512;
const MAX_DEPTH: usize = 16;
/// Items taken from each lazy iterator.
const MAX_ITEMS: usize = 256;

fuzz_target!(|data: &[u8]| {
    let fs = InMemoryVirtualFileSystem::new().with_file("hive", data.to_vec());
    let Ok(file) = fs.open(FPath::new("hive")) else {
        return;
    };
    let Ok(hive) = HiveFiles::new(FPathBuf::new(), file) else {
        return;
    };
    let mut reader = HiveRegistryReader::new();
    reader.set_sam(hive);
    let reader: &dyn Registry = &reader;
    if let Ok(root) = reader.key(r"HKLM\SAM") {
        let mut budget = MAX_KEYS;
        walk(&root, 0, &mut budget);
    }
    // Fixed-path lookups, the way parsers reach their artifacts.
    for path in [
        r"HKLM\SAM\SAM\Domains\Account\Users",
        r"HKLM\SAM\Policy\Secrets",
        r"HKLM\SAM\a\b\c\d",
    ] {
        if let Ok(key) = reader.key(path) {
            let _ = key.values();
            let _ = key.info();
        }
    }
    if let Some(recovery) = reader.as_recovery() {
        let _ = recovery.deleted_keys();
        let _ = recovery.deleted_values();
    }
});

fn walk(key: &RegKey<'_>, depth: usize, budget: &mut usize) {
    if depth >= MAX_DEPTH || *budget == 0 {
        return;
    }
    let _ = key.info();
    // Every value with its data, eagerly, then each one again by name (the `read` path).
    if let Ok(values) = key.values() {
        for (name, _) in values.iter().take(MAX_ITEMS) {
            let _ = key.value(name.to_string().as_str());
        }
    }
    if let Ok(values) = key.values_iter() {
        values.take(MAX_ITEMS).for_each(drop);
    }
    if let Ok(keys) = key.keys_iter() {
        keys.take(MAX_ITEMS).for_each(drop);
    }
    let Ok(children) = key.keys() else {
        return;
    };
    for child in children.iter().take(64) {
        if *budget == 0 {
            return;
        }
        *budget -= 1;
        if let Ok(child_key) = key.open(&child.name) {
            walk(&child_key, depth + 1, budget);
        }
    }
}
