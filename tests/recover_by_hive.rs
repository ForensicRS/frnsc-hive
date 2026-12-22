//! Deleted keys and values come back attributed to the hive they were carved from.

use forensic_rs::prelude::*;
use frnsc_hive::reader::{HiveFiles, HiveRegistryReader};

#[allow(dead_code)]
const NONE: u32 = 0xFFFF_FFFF;

/// One hive bin: cells are appended and addressed by their offset from its start.
struct Bin(Vec<u8>);

#[allow(dead_code)]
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

/// A hive whose root has one live subkey, plus `gone`: a key with a live neighbour, freed.
fn hive_with_a_deleted_key(gone: &str) -> HiveFiles {
    let mut bin = Bin::new();
    let root = bin.key("ROOT", NONE);
    let deleted = bin.key(gone, root);
    let at = deleted as usize;
    let size = i32::from_le_bytes([bin.0[at], bin.0[at + 1], bin.0[at + 2], bin.0[at + 3]]).unsigned_abs();
    bin.0[at..at + 4].copy_from_slice(&size.to_le_bytes());
    let live = bin.key("live", root);
    bin.list_keys(root, &[live]);
    let path = std::env::temp_dir().join(format!("frnsc-hive-recover-{}-{gone}.hive", std::process::id()));
    std::fs::write(&path, bin.file(root)).unwrap();
    let fs = StdVirtualFS::new();
    let path = path.to_str().unwrap();
    let hive = HiveFiles::new(FPathBuf::from(path), fs.open(FPath::new(path)).unwrap()).unwrap();
    std::fs::remove_file(path).ok();
    hive
}

#[test]
fn each_hive_reports_its_own_deleted_keys() {
    let mut reader = HiveRegistryReader::new();
    reader.set_software(hive_with_a_deleted_key("machine-gone"));
    reader.add_user("S-1-5-21-1", hive_with_a_deleted_key("user-gone"));
    let mut seen = Vec::new();
    reader.for_each_deleted(|hive, found| {
        let found = found.unwrap();
        for key in &found.keys {
            seen.push((hive.to_string(), key.value().name.as_str().to_string()));
        }
        assert!(found.values.is_empty());
    });
    assert_eq!(
        vec![
            ("SOFTWARE".to_string(), "machine-gone".to_string()),
            ("User:S-1-5-21-1".to_string(), "user-gone".to_string()),
        ],
        seen
    );
}
