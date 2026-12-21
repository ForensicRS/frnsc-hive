//! A listing that cannot give everything a key claims to hold says so. Each hive here is built by
//! hand with one thing wrong.

use forensic_rs::prelude::*;
use frnsc_hive::reader::{HiveFiles, HiveRegistryReader};

const NONE: u32 = 0xFFFF_FFFF;

/// One hive bin: cells are appended and addressed by their offset from its start.
struct Bin(Vec<u8>);

impl Bin {
    fn new() -> Self {
        Self(vec![0; 32])
    }

    fn cell(&mut self, data: &[u8]) -> u32 {
        let size = (data.len() + 4 + 7) & !7;
        let at = self.0.len();
        self.0.extend_from_slice(&(-(size as i32)).to_le_bytes());
        self.0.extend_from_slice(data);
        self.0.resize(at + size, 0);
        at as u32
    }

    fn patch(&mut self, cell: u32, offset: usize, value: u32) {
        let at = cell as usize + 4 + offset;
        self.0[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn key(&mut self, name: &str, parent: u32) -> u32 {
        let mut d = b"nk".to_vec();
        d.extend_from_slice(&0x20u16.to_le_bytes());
        d.extend_from_slice(&133_800_000_000_000_000u64.to_le_bytes());
        for v in [0, parent, 0, 0, NONE, NONE, 0, NONE, NONE, NONE, 0, 0, 0, 0, 0] {
            d.extend_from_slice(&v.to_le_bytes());
        }
        d.extend_from_slice(&(name.len() as u16).to_le_bytes());
        d.extend_from_slice(&0u16.to_le_bytes());
        d.extend_from_slice(name.as_bytes());
        self.cell(&d)
    }

    fn list_keys(&mut self, key: u32, keys: &[u32]) -> u32 {
        let mut d = b"li".to_vec();
        d.extend_from_slice(&(keys.len() as u16).to_le_bytes());
        keys.iter().for_each(|k| d.extend_from_slice(&k.to_le_bytes()));
        let list = self.cell(&d);
        self.patch(key, 20, keys.len() as u32);
        self.patch(key, 28, list);
        list
    }

    /// A DWORD value, its data held in the value cell.
    fn value(&mut self, name: &str) -> u32 {
        let mut d = b"vk".to_vec();
        d.extend_from_slice(&(name.len() as u16).to_le_bytes());
        for v in [0x8000_0004u32, 7, 4] {
            d.extend_from_slice(&v.to_le_bytes());
        }
        d.extend_from_slice(&1u16.to_le_bytes());
        d.extend_from_slice(&0u16.to_le_bytes());
        d.extend_from_slice(name.as_bytes());
        self.cell(&d)
    }

    fn list_values(&mut self, key: u32, values: &[u32]) {
        let d: Vec<u8> = values.iter().flat_map(|v| v.to_le_bytes()).collect();
        let list = self.cell(&d);
        self.patch(key, 36, values.len() as u32);
        self.patch(key, 40, list);
    }

    fn file(mut self, root: u32) -> Vec<u8> {
        let size = (self.0.len() + 8).next_multiple_of(4096);
        let free = (size - self.0.len()) as i32;
        self.0.extend_from_slice(&free.to_le_bytes());
        self.0.resize(size, 0);
        self.0[..4].copy_from_slice(b"hbin");
        self.0[8..12].copy_from_slice(&(size as u32).to_le_bytes());
        let mut head = vec![0u8; 4096];
        head[..4].copy_from_slice(b"regf");
        for (at, v) in [
            (4, 1u32),
            (8, 1),
            (20, 1),
            (24, 5),
            (32, 1),
            (36, root),
            (40, size as u32),
            (44, 1),
        ] {
            head[at..at + 4].copy_from_slice(&v.to_le_bytes());
        }
        let checksum = head[..508]
            .chunks_exact(4)
            .fold(0u32, |x, w| x ^ u32::from_le_bytes([w[0], w[1], w[2], w[3]]));
        head[508..512].copy_from_slice(&checksum.to_le_bytes());
        head.extend(self.0);
        head
    }
}

/// ROOT with two subkeys, `a` (values `one`, `two`) and `b`.
struct Tree {
    bin: Bin,
    root: u32,
    a: u32,
    b: u32,
}

fn tree() -> Tree {
    let mut bin = Bin::new();
    let root = bin.key("ROOT", NONE);
    let a = bin.key("a", root);
    let b = bin.key("b", root);
    bin.list_keys(root, &[a, b]);
    let values = [bin.value("one"), bin.value("two")];
    bin.list_values(a, &values);
    Tree { bin, root, a, b }
}

fn open(tree: Tree) -> (HiveRegistryReader, RawKey) {
    let data = tree.bin.file(tree.root);
    let file = StdVirtualFS::new();
    let path = std::env::temp_dir().join(format!(
        "frnsc-hive-incomplete-{}-{:?}.hive",
        std::process::id(),
        std::thread::current().id()
    ));
    std::fs::write(&path, data).unwrap();
    let path = path.to_str().unwrap();
    let hive = HiveFiles::new(FPathBuf::from(path), file.open(FPath::new(path)).unwrap()).unwrap();
    std::fs::remove_file(path).ok();
    let mut reader = HiveRegistryReader::new();
    reader.add_other("h", hive);
    let root = reader.other_hive_root("h").unwrap();
    (reader, root)
}

fn key_names(reader: &HiveRegistryReader, key: &RawKey) -> (Vec<String>, usize) {
    let listing = reader.keys_partial_raw(key).unwrap();
    let names = listing.entries.iter().map(|e| e.name.as_str().to_string()).collect();
    (names, listing.unreadable)
}

fn value_names(reader: &HiveRegistryReader, key: &RawKey) -> (Vec<String>, usize) {
    let listing = reader.values_partial_raw(key).unwrap();
    let names = listing.entries.iter().map(|(n, _)| n.as_str().to_string()).collect();
    (names, listing.unreadable)
}

fn names(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

#[test]
fn a_whole_hive_lists_with_nothing_unreadable() {
    let (reader, root) = open(tree());
    assert_eq!((names(&["a", "b"]), 0), key_names(&reader, &root));
    let a = reader.open_raw(&root, "a").unwrap();
    assert_eq!((names(&["one", "two"]), 0), value_names(&reader, &a));
}

#[test]
fn a_subkey_list_that_cannot_be_read_is_reported() {
    let mut t = tree();
    t.bin.patch(t.root, 28, 0x7FFF_FFF0);
    let (reader, root) = open(t);
    let (listed, unreadable) = key_names(&reader, &root);
    assert!(listed.is_empty() && unreadable > 0, "{listed:?} {unreadable}");
}

#[test]
fn a_declared_subkey_that_is_not_listed_is_reported() {
    let mut t = tree();
    t.bin.patch(t.root, 20, 5);
    let (reader, root) = open(t);
    let (listed, unreadable) = key_names(&reader, &root);
    assert_eq!(names(&["a", "b"]), listed);
    assert!(unreadable > 0);
}

#[test]
fn a_subkey_named_twice_is_listed_once_and_reported() {
    let mut t = tree();
    t.bin.list_keys(t.root, &[t.a, t.a]);
    let (reader, root) = open(t);
    let (listed, unreadable) = key_names(&reader, &root);
    assert_eq!(names(&["a"]), listed);
    assert!(unreadable > 0);
}

#[test]
fn a_list_that_names_an_enclosing_key_does_not_make_a_cycle() {
    let mut t = tree();
    t.bin.list_keys(t.b, &[t.root]);
    let (reader, root) = open(t);
    let b = reader.open_raw(&root, "b").unwrap();
    let (listed, unreadable) = key_names(&reader, &b);
    assert!(listed.is_empty() && unreadable > 0, "{listed:?} {unreadable}");
    assert!(reader.open_raw(&b, "ROOT").is_err());
    assert!(reader.keys_raw(&b).unwrap().is_empty());
}

#[test]
fn a_value_past_the_declared_count_is_not_a_value() {
    let mut t = tree();
    t.bin.patch(t.a, 36, 1);
    let (reader, root) = open(t);
    let a = reader.open_raw(&root, "a").unwrap();
    assert_eq!((names(&["one"]), 0), value_names(&reader, &a));
    assert_eq!(1, reader.values_raw(&a).unwrap().len());
    assert!(reader.read_raw(&a, "two").is_err());
}

#[test]
fn a_declared_value_that_cannot_be_read_is_reported() {
    let mut t = tree();
    t.bin.patch(t.a, 36, u32::MAX);
    let (reader, root) = open(t);
    let a = reader.open_raw(&root, "a").unwrap();
    let (listed, unreadable) = value_names(&reader, &a);
    assert_eq!(names(&["one", "two"]), listed);
    assert!(unreadable > 0);
}

#[test]
fn a_value_named_twice_is_listed_once_and_reported() {
    let mut t = tree();
    let one = t.bin.value("one");
    t.bin.list_values(t.a, &[one, one]);
    let (reader, root) = open(t);
    let a = reader.open_raw(&root, "a").unwrap();
    let (listed, unreadable) = value_names(&reader, &a);
    assert_eq!(names(&["one"]), listed);
    assert!(unreadable > 0);
}

#[test]
fn one_value_claiming_an_impossible_size_does_not_hide_the_others() {
    let mut t = tree();
    let huge = t.bin.value("huge");
    t.bin.patch(huge, 4, 0x7FFF_FFFF);
    let values = [huge, t.bin.value("one")];
    t.bin.list_values(t.a, &values);
    let (reader, root) = open(t);
    let a = reader.open_raw(&root, "a").unwrap();
    let (listed, unreadable) = value_names(&reader, &a);
    assert_eq!(names(&["one"]), listed);
    assert_eq!(1, unreadable);
    assert_eq!(1, reader.values_raw(&a).unwrap().len());
}
