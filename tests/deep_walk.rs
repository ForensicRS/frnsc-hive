//! What walking a hive key by key keeps in memory, and that it still knows where each key is.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use forensic_rs::prelude::*;
use frnsc_hive::reader::{HiveFiles, HiveRegistryReader};

/// Bytes allocated and not yet freed.
struct Counting;
static LIVE: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        LIVE.fetch_add(layout.size(), Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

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

/// The hive mounted as SAM: `ROOT\k\k\…`, `depth` keys under the root.
fn chain(depth: usize) -> HiveRegistryReader {
    let mut bin = Bin::new();
    let root = bin.key("ROOT", NONE);
    let mut parent = root;
    for _ in 0..depth {
        let child = bin.key("k", parent);
        bin.list_keys(parent, &[child]);
        parent = child;
    }
    let path = std::env::temp_dir().join(format!("frnsc-hive-deep-{}-{depth}.hive", std::process::id()));
    std::fs::write(&path, bin.file(root)).unwrap();
    let fs = StdVirtualFS::new();
    let path = path.to_str().unwrap();
    let hive = HiveFiles::new(FPathBuf::from(path), fs.open(FPath::new(path)).unwrap()).unwrap();
    std::fs::remove_file(path).ok();
    let mut reader = HiveRegistryReader::new();
    reader.set_sam(hive);
    reader
}

fn walk_down(reader: &HiveRegistryReader, depth: usize) -> RawKey {
    let hklm = reader.root(PredefinedHive::LocalMachine).unwrap();
    let mut key = reader.open_raw(&hklm, "SAM").unwrap();
    for _ in 0..depth {
        key = reader.open_raw(&key, "k").unwrap();
    }
    key
}

// One test, so that nothing else allocates while the walk is measured.
#[test]
fn a_walk_keeps_memory_linear_in_depth_and_still_merges_mounted_values() {
    const DEPTH: usize = 4000;
    let reader = chain(DEPTH);
    let before = LIVE.load(Ordering::Relaxed);
    let bottom = walk_down(&reader, DEPTH);
    let kept = LIVE.load(Ordering::Relaxed).saturating_sub(before);
    // A full path per key is 16 MB here; a name and a parent per key is well under 2 MB.
    assert!(kept < 4 << 20, "a walk {DEPTH} keys deep keeps {kept} bytes");
    let _ = bottom;

    // A value mounted on a key is found however that key was reached, also when it was opened
    // before the value was mounted.
    let mut reader = chain(3);
    let opened_before = walk_down(&reader, 3);
    reader.add_reg_key(r"HKEY_LOCAL_MACHINE\SAM\k\k\k", "injected", RegValue::DWord(7));
    assert_eq!(RegValue::DWord(7), reader.read_raw(&opened_before, "injected").unwrap());
    let again = walk_down(&reader, 3);
    assert_eq!(1, reader.values_raw(&again).unwrap().len());
}
