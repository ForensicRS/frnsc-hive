use super::*;
use crate::{
    hive::read_base_block,
    log::{MARVIN32_SEED, marvin32},
    tst::*,
};

#[test]
fn read_hive_bin() {
    let fs = init_virtual_fs();
    let mut sam_file = read_sam_hive(&fs);
    let base_block = read_base_block(&mut sam_file, &mut Vec::new()).unwrap();
    sam_file
        .seek(std::io::SeekFrom::Start(4096 + base_block.root_cell_offset as u64))
        .unwrap();
}

#[test]
fn should_cache_reg_value() {
    let mut reader = HiveRegistryReader::new();
    reader.add_reg_key(
        r"HKEY_LOCAL_MACHINE\HARDWARE\DESCRIPTION\System",
        r"Identifier",
        RegValue::SZ(r"AT/AT COMPATIBLE".into()),
    );
    let key = reader.key(r"HKLM\HARDWARE\DESCRIPTION\System").unwrap();
    assert_eq!(
        RegValue::SZ(r"AT/AT COMPATIBLE".into()),
        key.value("Identifier").unwrap()
    );
}

fn prepare_sam_reader() -> HiveRegistryReader {
    let mut reader = HiveRegistryReader::new();
    let fs = init_virtual_fs();
    let sam_file = read_sam_hive(&fs);
    reader.set_sam(HiveFiles::new(FPathBuf::new(), sam_file).unwrap());
    reader
}

fn prepare_software_reader() -> HiveRegistryReader {
    let mut reader = HiveRegistryReader::new();
    let fs = init_virtual_fs();
    let sftw_file = read_software_hive(&fs);
    reader.set_software(HiveFiles::new(FPathBuf::new(), sftw_file).unwrap());
    reader
}
fn prepare_full_reader() -> Box<dyn Registry> {
    HiveRegistryReader::from_fs(init_virtual_fs()).unwrap()
}

#[test]
fn should_open_keys_in_sam_hive() {
    let reader = prepare_sam_reader();
    open_keys_sam_hive(&reader);
}

#[test]
fn should_enumerate_values_in_sam_hive() {
    let reader = prepare_sam_reader();
    enumerate_keys_test(&reader);
}

#[test]
#[ignore = "requires the large ./artifacts/.../SOFTWARE fixture"]
fn should_enumerate_values_in_software_hive() {
    // SOFTWARE is a Big file, should be migrated to Git LFS
    let reader = prepare_software_reader();
    enumerate_software_keys_test(&reader);
}

#[test]
#[ignore = "requires the large ./artifacts/.../SOFTWARE fixture"]
fn should_not_panic_on_unexistent_key() {
    let reader = prepare_full_reader();
    let reader: &dyn Registry = &*reader;
    let _ = reader
        .key(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunUnexistent")
        .unwrap_err();
    let winlogon = reader
        .key(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon")
        .unwrap();
    println!("{:?}", winlogon.values().unwrap());
    let run_key = reader
        .key(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run")
        .unwrap();
    let _ = run_key.value("NonExistent").unwrap_err();
    let ifeo = reader
        .key(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options")
        .unwrap();
    for key in ifeo.keys().unwrap() {
        let subkey = ifeo.open(&key.name).unwrap();
        for (value_name, value) in subkey.values().unwrap() {
            println!(
                "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\{}\\{}={:?}",
                key.name, value_name, value
            );
        }
    }
    let hku = reader.key("HKU").unwrap();
    for user in hku.keys().unwrap() {
        println!("User: {}", user.name);
        let winlogon_path = format!(
            "{}\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
            user.name
        );
        let ukey = match hku.open(&winlogon_path) {
            Ok(v) => v,
            Err(_) => continue,
        };
        for (name, value) in ukey.values().unwrap() {
            println!("HKU\\{}.{} = {:?}", winlogon_path, name, value);
        }
    }
}

#[test]
fn should_load_hives_from_fs() {
    let reader = HiveRegistryReader::from_fs(init_virtual_fs()).unwrap();
    let reader: &dyn Registry = &*reader;
    enumerate_keys_test(reader);
    enumerate_keys_local_machine(reader);
}
#[test]
#[ignore]
fn should_load_hives_from_fs_in_local() {
    let reader = HiveRegistryReader::from_fs(init_virtual_fs()).unwrap();
    let reader: &dyn Registry = &*reader;
    enumerate_keys_test(reader);
    open_keys_user_super_secret_admin(reader);
}

fn enumerate_keys_test(reader: &dyn Registry) {
    let builtin = reader.key(r"HKLM\SAM\SAM\Domains\Builtin").unwrap();
    let values = builtin.values().unwrap();
    assert_eq!("F", values[0].0);
    assert_eq!("V", values[1].0);
    let aliases = reader.key(r"HKLM\SAM\SAM\Domains\Builtin\Aliases").unwrap();
    let names = aliases.keys().unwrap();
    assert_eq!(26, names.len());
}

fn enumerate_keys_local_machine(reader: &dyn Registry) {
    let hklm = reader.key("HKLM").expect("Should open HKLM");
    let subkeys = hklm.keys().expect("Should enumerate HKLM subkeys");
    println!("{:?}", subkeys.iter().map(|k| &k.name).collect::<Vec<_>>());
    assert!(!subkeys.is_empty());
    let values = hklm.values().expect("Should enumerate HKLM values");
    assert!(values.is_empty());
}

fn open_keys_sam_hive(reader: &dyn Registry) {
    let key_pairs: [(&str, u64); 9] = [
        (r"SAM\SAM\Domains", 976),
        (r"SAM\SAM\Domains\Builtin", 1112),
        (r"SAM\SAM\Domains\Builtin\Aliases", 2472),
        (r"SAM\SAM\Domains\Builtin\Users", 1944),
        (r"SAM\SAM\Domains\Builtin\Groups", 2208),
        (r"SAM\SAM\Domains\Builtin\Users\Names", 2072),
        (r"SAM\SAM\Domains\Account", 9336),
        (r"SAM\SAM\Domains\Account\Users", 10248),
        (r"SAM\SAM\Domains\Account\Users\Names", 10376),
    ];
    let lm_root = reader.root(PredefinedHive::LocalMachine).unwrap();
    for (key_name, offset) in key_pairs {
        let raw = reader
            .open_raw(&lm_root, key_name)
            .unwrap_or_else(|e| panic!("Error with key: {key_name}: {e:?}"));
        assert_eq!(pack_raw_key(HiveKind::Sam, offset), raw, "mismatch for {key_name}");
        reader.close_raw(&raw);
    }
    let user_names_key = reader
        .key(r"HKLM\SAM\SAM\Domains\Account\Users\Names")
        .expect("Should list all user names");
    let _admin = user_names_key.open("Administrador").unwrap();
    let users: Vec<String> = user_names_key
        .keys()
        .expect("Should enumerate users")
        .into_iter()
        .map(|k| k.name.into_string())
        .collect();
    println!("Users: {:?}", users);
    assert_eq!("Administrador", users[0]);
    assert_eq!("DefaultAccount", users[1]);
    assert_eq!("Invitado", users[2]);
    assert_eq!("maria.feliz.secret", users[3]);
    assert_eq!("pepe.contento.secret", users[4]);
    assert_eq!("SuperSecretAdmin", users[5]);
}

fn open_keys_user_super_secret_admin(reader: &dyn Registry) {
    let user_key = reader
        .key(r"HKU\S-1-5-21-3656677704-2377210397-1510584988-1004")
        .expect("Should open SuperSecretAdmin profile");
    let admin_keys: Vec<String> = user_key
        .keys()
        .expect("Should enumerate all user profiles")
        .into_iter()
        .map(|k| k.name.into_string())
        .collect();
    assert_eq!(
        vec![
            "AppEvents",
            "Console",
            "Control Panel",
            "Environment",
            "EUDC",
            "Keyboard Layout",
            "Network",
            "Printers",
            "SOFTWARE",
            "System"
        ],
        admin_keys
    );
    // Volatile Environment is populated when logon
}

fn enumerate_software_keys_test(reader: &dyn Registry) {
    let current_version_run = reader
        .key(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run")
        .unwrap();
    let values = current_version_run.values().unwrap();
    assert_eq!(2, values.len());
    assert_eq!("SecurityHealth", values[0].0);
    assert_eq!("VBoxTray", values[1].0);
}

// --- RawKey bit-packing round-trip tests -----------------------------------------------------
//
// `unpack_raw_key` is the inverse of `pack_raw_key`. These are hand-crafted, fixture-independent
// tests covering the exact bit-packing scheme those functions implement.

#[test]
fn should_round_trip_sam_security_software_system_hkeys() {
    match unpack_raw_key(&pack_raw_key(HiveKind::Sam, 1234)) {
        Ok((HiveKind::Sam, offset)) => assert_eq!(1234, offset),
        other => panic!("expected Sam, got {:?}", other),
    }
    match unpack_raw_key(&pack_raw_key(HiveKind::Security, 5678)) {
        Ok((HiveKind::Security, offset)) => assert_eq!(5678, offset),
        other => panic!("expected Security, got {:?}", other),
    }
    match unpack_raw_key(&pack_raw_key(HiveKind::Software, 91011)) {
        Ok((HiveKind::Software, offset)) => assert_eq!(91011, offset),
        other => panic!("expected Software, got {:?}", other),
    }
    match unpack_raw_key(&pack_raw_key(HiveKind::System, 121314)) {
        Ok((HiveKind::System, offset)) => assert_eq!(121314, offset),
        other => panic!("expected System, got {:?}", other),
    }
}

#[test]
fn should_round_trip_mounted_hkey() {
    match unpack_raw_key(&pack_raw_key(HiveKind::Cached, 42)) {
        Ok((HiveKind::Cached, offset)) => assert_eq!(42, offset),
        other => panic!("expected Cached, got {:?}", other),
    }
}

#[test]
fn should_round_trip_user_and_other_hkeys_by_position() {
    for position in [0u16, 1, 500] {
        match unpack_raw_key(&pack_raw_key(HiveKind::User(position), 4096)) {
            Ok((HiveKind::User(pos), offset)) => {
                assert_eq!(position, pos);
                assert_eq!(4096, offset);
            }
            other => panic!("expected User, got {:?}", other),
        }
        match unpack_raw_key(&pack_raw_key(HiveKind::Other(position), 8192)) {
            Ok((HiveKind::Other(pos), offset)) => {
                assert_eq!(position, pos);
                assert_eq!(8192, offset);
            }
            other => panic!("expected Other, got {:?}", other),
        }
    }
}

#[test]
fn unpack_raw_key_rejects_foreign_garbage_key() {
    // Tag value 63 (the max representable in 6 bits) doesn't correspond to any `HiveKind`
    // variant — must error rather than silently mapping to some `HiveKind`.
    let garbage = RawKey::from_raw(0x3Fu64 << KIND_SHIFT);
    assert!(unpack_raw_key(&garbage).is_err());
}

// --- mounted/other keys with no matching entry return Err, not panic -----------------------

#[test]
fn should_error_not_panic_when_mounted_hkey_is_unregistered() {
    let reader = HiveRegistryReader::new();
    let hkey = pack_raw_key(HiveKind::Cached, 0);
    assert!(reader.values_raw(&hkey).is_err());
    assert!(reader.keys_raw(&hkey).is_err());
    assert!(reader.info_raw(&hkey).is_err());
    assert!(reader.read_raw(&hkey, "AnyValue").is_err());
}

#[test]
fn should_error_not_panic_when_other_hkey_is_unregistered() {
    let reader = HiveRegistryReader::new();
    let hkey = pack_raw_key(HiveKind::Other(0), 32);
    assert!(reader.values_raw(&hkey).is_err());
    assert!(reader.keys_raw(&hkey).is_err());
    assert!(reader.info_raw(&hkey).is_err());
    assert!(reader.read_raw(&hkey, "AnyValue").is_err());
}

// --- Mounted key traversal (reader-level HiveKind::Cached) -------------------------------------

#[test]
fn should_open_and_enumerate_subkeys_of_a_mounted_key() {
    let mut reader = HiveRegistryReader::new();
    reader.add_reg_key(r"HKEY_LOCAL_MACHINE\HARDWARE\A\X", "V", RegValue::DWord(1));
    reader.add_reg_key(r"HKEY_LOCAL_MACHINE\HARDWARE\A\Y", "V", RegValue::DWord(2));
    let a = reader
        .key(r"HKLM\HARDWARE\A")
        .expect("mounted intermediate key should open");
    let mut names: Vec<String> = a
        .keys()
        .expect("should enumerate subkeys")
        .into_iter()
        .map(|k| k.name.into_string())
        .collect();
    names.sort();
    assert_eq!(vec!["X", "Y"], names);
}

#[test]
fn should_read_values_of_a_mounted_key_via_values_raw() {
    let mut reader = HiveRegistryReader::new();
    reader.add_reg_key(r"HKEY_LOCAL_MACHINE\HARDWARE\A", "One", RegValue::DWord(1));
    reader.add_reg_key(r"HKEY_LOCAL_MACHINE\HARDWARE\A", "Two", RegValue::DWord(2));
    let a = reader.key(r"HKLM\HARDWARE\A").unwrap();
    let mut values = a.values().expect("should enumerate values");
    values.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        vec![
            (RegString::from("One"), RegValue::DWord(1)),
            (RegString::from("Two"), RegValue::DWord(2))
        ],
        values
    );
}

/// forensic-rs's backend-independent check: every listed key and value reopens by its stored
/// name and reads back the same, and the lazy and `Vec` enumerations agree.
///
/// Scoped to `Domains\Account`: `Domains\Builtin\Aliases\Names` holds names with non-ASCII
/// lowercase letters (`criptográficos`), which [crate::cell::HashLeafCell::hash_name] does not
/// upper-case as Windows does, so they list but do not reopen through a hash leaf.
#[test]
fn sam_account_passes_the_registry_walk() {
    let reader = prepare_sam_reader();
    forensic_rs::utils::testing::assert_registry_walk(&reader, r"HKLM\SAM\SAM\Domains\Account", 10_000);
}

#[test]
fn values_iter_and_keys_iter_match_the_vec_returning_methods() {
    let reader = prepare_sam_reader();
    let key = reader.key(r"HKLM\SAM\SAM\Domains\Builtin\Aliases").unwrap();

    let mut via_values = key.values().unwrap();
    let mut via_values_iter: Vec<_> = key.values_iter().unwrap().collect::<ForensicResult<_>>().unwrap();
    via_values.sort_by(|a, b| a.0.cmp(&b.0));
    via_values_iter.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(via_values, via_values_iter);

    let mut via_keys = key.keys().unwrap();
    let mut via_keys_iter: Vec<_> = key.keys_iter().unwrap().collect::<ForensicResult<_>>().unwrap();
    via_keys.sort_by(|a, b| a.name.cmp(&b.name));
    via_keys_iter.sort_by(|a, b| a.name.cmp(&b.name));
    assert_eq!(
        via_keys.iter().map(|k| &k.name).collect::<Vec<_>>(),
        via_keys_iter.iter().map(|k| &k.name).collect::<Vec<_>>()
    );
    assert!(!via_keys_iter.is_empty());
}

#[test]
fn should_navigate_into_intermediate_mounted_node_with_no_own_value() {
    let mut reader = HiveRegistryReader::new();
    reader.add_reg_key(r"HKEY_LOCAL_MACHINE\HARDWARE\A\B\C", "V", RegValue::DWord(1));
    let a = reader
        .key(r"HKLM\HARDWARE\A")
        .expect("intermediate node with no direct value should still open");
    let names: Vec<String> = a.keys().unwrap().into_iter().map(|k| k.name.into_string()).collect();
    assert_eq!(vec!["B"], names);
    assert!(a.values().unwrap().is_empty());
}

#[test]
fn sibling_mounted_keys_do_not_collide_when_opened_through_registry_trait() {
    let mut reader = HiveRegistryReader::new();
    reader.add_reg_key(r"HKEY_LOCAL_MACHINE\HARDWARE\Foo", "Ver", RegValue::DWord(1));
    reader.add_reg_key(r"HKEY_LOCAL_MACHINE\HARDWARE\Bar", "Ver", RegValue::DWord(2));
    let foo = reader.key(r"HKLM\HARDWARE\Foo").unwrap();
    let bar = reader.key(r"HKLM\HARDWARE\Bar").unwrap();
    assert_eq!(RegValue::DWord(1), foo.value("Ver").unwrap());
    assert_eq!(RegValue::DWord(2), bar.value("Ver").unwrap());
}

#[test]
fn should_error_not_panic_opening_nonexistent_child_of_mounted_key() {
    let mut reader = HiveRegistryReader::new();
    reader.add_reg_key(r"HKEY_LOCAL_MACHINE\HARDWARE\A", "V", RegValue::DWord(1));
    let a = reader.key(r"HKLM\HARDWARE\A").unwrap();
    assert!(a.open("DoesNotExist").is_err());
}

#[test]
fn info_raw_reports_subkey_and_value_counts_for_mounted_key() {
    let mut reader = HiveRegistryReader::new();
    reader.add_reg_key(r"HKEY_LOCAL_MACHINE\HARDWARE\A\B", "V", RegValue::DWord(1));
    reader.add_reg_key(r"HKEY_LOCAL_MACHINE\HARDWARE\A\C", "V", RegValue::DWord(1));
    reader.add_reg_key(r"HKEY_LOCAL_MACHINE\HARDWARE\A", "Own", RegValue::DWord(1));
    let a = reader.key(r"HKLM\HARDWARE\A").unwrap();
    let info = a.info().unwrap();
    assert_eq!(2, info.subkeys);
    assert_eq!(1, info.values);
}

// --- Mounted key traversal under a real, already-loaded hive (HiveOffset / per-hive mounted) ---

#[test]
fn should_round_trip_mounted_offset_flag() {
    match HiveOffset::from_payload(HiveOffset::Mounted(7).to_payload()) {
        HiveOffset::Mounted(id) => assert_eq!(7, id),
        other => panic!("expected Mounted, got {:?}", other),
    }
    // A real offset near u32::MAX must not collide with the mounted flag bit (bit 47).
    let near_max_real = HiveOffset::Real(u32::MAX as u64 - 1);
    match HiveOffset::from_payload(near_max_real.to_payload()) {
        HiveOffset::Real(offset) => assert_eq!(u32::MAX as u64 - 1, offset),
        other => panic!("expected Real, got {:?}", other),
    }
}

#[test]
#[ignore = "requires the large ./artifacts/.../SOFTWARE fixture"]
fn should_open_mounted_child_under_a_real_key() {
    let mut reader = prepare_software_reader();
    reader.add_reg_key(
        r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\InjectedMalware",
        "ImagePath",
        RegValue::SZ(r"C:\evil.exe".into()),
    );
    let injected = reader
        .key(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\InjectedMalware")
        .expect("mounted child under a real key should open");
    assert_eq!(
        RegValue::SZ(r"C:\evil.exe".into()),
        injected.value("ImagePath").unwrap()
    );
}

#[test]
#[ignore = "requires the large ./artifacts/.../SOFTWARE fixture"]
fn mounted_child_key_appears_in_real_parents_keys_enumeration() {
    let mut reader = prepare_software_reader();
    reader.add_reg_key(
        r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\InjectedMalware",
        "ImagePath",
        RegValue::SZ(r"C:\evil.exe".into()),
    );
    let run_key = reader
        .key(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run")
        .unwrap();
    let names: Vec<String> = run_key
        .keys()
        .unwrap()
        .into_iter()
        .map(|k| k.name.into_string())
        .collect();
    assert!(
        names.iter().any(|n| n == "InjectedMalware"),
        "expected InjectedMalware in {:?}",
        names
    );
}

#[test]
#[ignore = "requires the large ./artifacts/.../SOFTWARE fixture"]
fn real_key_lookup_still_wins_when_no_mounted_override_exists() {
    let reader = prepare_software_reader();
    let reader: &dyn Registry = &reader;
    enumerate_software_keys_test(reader);
}

#[test]
#[ignore = "requires the large ./artifacts/.../SOFTWARE fixture"]
fn mounted_grandchild_under_mounted_child_of_real_key() {
    let mut reader = prepare_software_reader();
    reader.add_reg_key(
        r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\InjectedMalware\SubKey",
        "V",
        RegValue::DWord(42),
    );
    let injected = reader
        .key(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\InjectedMalware")
        .unwrap();
    let sub = injected
        .open("SubKey")
        .expect("mounted grandchild of a mounted child should open");
    assert_eq!(RegValue::DWord(42), sub.value("V").unwrap());
}

#[test]
#[ignore = "requires the large ./artifacts/.../SOFTWARE fixture"]
fn should_error_not_panic_opening_unmounted_and_unreal_child() {
    let reader = prepare_software_reader();
    let run_key = reader
        .key(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run")
        .unwrap();
    assert!(run_key.open("TotallyMadeUp").is_err());
}

// --- LOG replay integration (synthetic .LOG1 patching a real hive fixture's own bytes) ---------
//
// No real Windows-produced .LOG1/.LOG2 fixtures are available (see src/log.rs's module doc), so
// this builds a synthetic HvLE entry (using the same `marvin32`/framing validated by log.rs's own
// unit tests) and marks a real fixture hive's in-memory copy "dirty", to exercise the full
// HiveFiles::new_with_logs -> apply_entries -> get_cell_at_offset(patched) path end-to-end.

fn build_hvle_entry(sequence_number: u32, hive_bins_data_size: u32, page_offset: u32, page_data: &[u8]) -> Vec<u8> {
    let mut refs = Vec::new();
    refs.extend_from_slice(&page_offset.to_le_bytes());
    refs.extend_from_slice(&(page_data.len() as u32).to_le_bytes());

    let header_size = 40usize;
    let unpadded_len = header_size + refs.len() + page_data.len();
    let padded_len = unpadded_len.div_ceil(512) * 512;

    let mut body_after_hashes = Vec::new();
    body_after_hashes.extend_from_slice(&refs);
    body_after_hashes.extend_from_slice(page_data);
    body_after_hashes.resize(padded_len - header_size, 0);
    let hash1 = marvin32(MARVIN32_SEED, &body_after_hashes);

    let mut entry = Vec::with_capacity(padded_len);
    entry.extend_from_slice(b"HvLE");
    entry.extend_from_slice(&(padded_len as u32).to_le_bytes());
    entry.extend_from_slice(&0u32.to_le_bytes()); // flags
    entry.extend_from_slice(&sequence_number.to_le_bytes());
    entry.extend_from_slice(&hive_bins_data_size.to_le_bytes());
    entry.extend_from_slice(&1u32.to_le_bytes()); // dirty_pages_count
    entry.extend_from_slice(&hash1.to_le_bytes());
    let hash2 = marvin32(MARVIN32_SEED, &entry[0..32]);
    entry.extend_from_slice(&hash2.to_le_bytes());
    entry.extend_from_slice(&body_after_hashes);
    entry
}

/// A log file as Windows lays it out: a base block whose primary sequence number is the one its
/// first entry carries, then the entries.
fn log_file(sequence: u32, entries: &[Vec<u8>]) -> Vec<u8> {
    let mut log = vec![0u8; 512];
    log[0..4].copy_from_slice(b"regf");
    log[4..8].copy_from_slice(&sequence.to_le_bytes());
    log[8..12].copy_from_slice(&sequence.to_le_bytes());
    log[28..32].copy_from_slice(&6u32.to_le_bytes());
    let mut checksum = log[..508]
        .chunks_exact(4)
        .fold(0u32, |c, w| c ^ u32::from_le_bytes([w[0], w[1], w[2], w[3]]));
    checksum = match checksum {
        u32::MAX => u32::MAX - 1,
        0 => 1,
        other => other,
    };
    log[508..512].copy_from_slice(&checksum.to_le_bytes());
    for entry in entries {
        log.extend_from_slice(entry);
    }
    log
}

/// What replaying `logs` onto a dirty SAM hive gives: the sequence reached, the root key's
/// timestamp and the findings. The primary's secondary sequence is returned so a test can place
/// the logs relative to it.
fn replay_on_dirty_sam(logs: impl FnOnce(u32, u32) -> [Option<Vec<u8>>; 2]) -> (u32, Option<u32>, u64, Vec<Finding>) {
    use forensic_rs::prelude::testing::InMemoryVirtualFileSystem;

    let fs = init_virtual_fs();
    let mut raw = Vec::new();
    read_sam_hive(&fs).read_to_end(&mut raw).unwrap();
    let base = read_base_block(&mut read_sam_hive(&fs), &mut Vec::new()).unwrap();
    let secondary = base.sec_sequence;
    raw[4..8].copy_from_slice(&secondary.wrapping_add(1).to_le_bytes());

    let [log1, log2] = logs(secondary, base.hive_bins_data_size);
    let mut mem = InMemoryVirtualFileSystem::new().with_file("primary", raw);
    for (name, log) in [("log1", &log1), ("log2", &log2)] {
        if let Some(bytes) = log {
            mem = mem.with_file(name, bytes.clone());
        }
    }
    let open = |name: &str| mem.open(FPath::new(name)).unwrap();
    let mut findings = Vec::new();
    let hive = HiveFiles::new_with_logs_and_findings(
        FPathBuf::new(),
        open("primary"),
        log1.is_some().then(|| open("log1")),
        log2.is_some().then(|| open("log2")),
        &mut findings,
    )
    .unwrap();
    (
        secondary,
        hive.log_recovery_applied(),
        hive.get_root_cell().unwrap().last_written_timestamp,
        findings,
    )
}

/// An entry that writes `value` over the root key's timestamp.
fn timestamp_entry(sequence: u32, bins_size: u32, value: u64) -> Vec<u8> {
    build_hvle_entry(sequence, bins_size, 40, &value.to_le_bytes())
}

fn unreplayed(findings: &[Finding]) -> usize {
    findings
        .iter()
        .filter(|f| f.metadata.keys().any(|k| k == UNREPLAYED_LOGS_METADATA))
        .count()
}

/// Windows writes the primary file late: the logs are often far ahead of it.
#[test]
fn replay_starts_at_the_log_s_own_sequence_however_far_the_primary_lags() {
    let (s, applied, timestamp, findings) = replay_on_dirty_sam(|s, size| {
        let first = s + 120;
        [
            Some(log_file(
                first,
                &[timestamp_entry(first, size, 1), timestamp_entry(first + 1, size, 2)],
            )),
            None,
        ]
    });
    assert_eq!(applied, Some(s + 121));
    assert_eq!(timestamp, 2);
    assert_eq!(unreplayed(&findings), 0, "{findings:?}");
}

#[test]
fn the_earlier_log_is_applied_first_and_the_other_continues_it() {
    let (s, applied, timestamp, _) = replay_on_dirty_sam(|s, size| {
        [
            Some(log_file(s + 12, &[timestamp_entry(s + 12, size, 3)])),
            Some(log_file(
                s + 10,
                &[timestamp_entry(s + 10, size, 1), timestamp_entry(s + 11, size, 2)],
            )),
        ]
    });
    assert_eq!(applied, Some(s + 12));
    assert_eq!(timestamp, 3);
}

/// Recovery stops at a gap. What lies past it was not applied, and that is said.
#[test]
fn entries_past_a_gap_between_the_logs_are_not_applied_and_are_reported() {
    let (s, applied, timestamp, findings) = replay_on_dirty_sam(|s, size| {
        [
            Some(log_file(s + 10, &[timestamp_entry(s + 10, size, 1)])),
            Some(log_file(s + 15, &[timestamp_entry(s + 15, size, 2)])),
        ]
    });
    assert_eq!(applied, Some(s + 10));
    assert_eq!(timestamp, 1);
    assert_eq!(unreplayed(&findings), 1, "{findings:?}");
}

/// A log older than what the primary already holds would roll it back.
#[test]
fn a_log_older_than_the_primary_is_not_applied() {
    let (_, applied, _, findings) = replay_on_dirty_sam(|s, size| {
        let old = s - 5;
        [Some(log_file(old, &[timestamp_entry(old, size, 9)])), Some(Vec::new())]
    });
    assert_eq!(applied, None);
    assert_eq!(unreplayed(&findings), 1, "{findings:?}");
    assert!(
        !findings.iter().any(|f| f.category == FindingCategory::ProcessingError),
        "{findings:?}"
    );
}

#[test]
fn a_log_without_a_valid_header_is_reported_and_not_applied() {
    let (_, applied, _, findings) = replay_on_dirty_sam(|s, size| {
        let mut log = log_file(s + 2, &[timestamp_entry(s + 2, size, 9)]);
        log[100] ^= 0xFF;
        [Some(log), None]
    });
    assert_eq!(applied, None);
    assert!(
        findings.iter().any(|f| f.category == FindingCategory::ProcessingError),
        "{findings:?}"
    );
}

/// Windows ignores case in names, so a collection can hold `ntuser.dat.LOG1` beside
/// `NTUSER.DAT`. Both ways of opening a hive must find it.
#[test]
fn a_log_named_in_another_case_is_found() {
    use forensic_rs::core::limits::{Limits, MemorySpillStore};
    use forensic_rs::core::locator::LocatorSegment;
    use forensic_rs::prelude::testing::InMemoryVirtualFileSystem;
    use forensic_rs::traits::format::{FormatFactory, MountContext, Mounted};

    let fs = init_virtual_fs();
    let mut raw = Vec::new();
    read_sam_hive(&fs).read_to_end(&mut raw).unwrap();
    let base = read_base_block(&mut read_sam_hive(&fs), &mut Vec::new()).unwrap();
    let next = base.sec_sequence.wrapping_add(1);
    raw[4..8].copy_from_slice(&next.to_le_bytes());
    let log = log_file(next, &[timestamp_entry(next, base.hive_bins_data_size, 7)]);
    let mem: Arc<dyn FileSystem> = Arc::new(
        InMemoryVirtualFileSystem::new()
            .with_file("Config/SAM", raw)
            .with_file("Config/sam.log1", log),
    );

    let mut findings = Vec::new();
    let hive = open_hive_with_logs(&mem, FPath::new("Config"), "SAM", &mut findings).unwrap();
    assert_eq!(hive.log_recovery_applied(), Some(next), "{findings:?}");

    let locator = EvidenceLocator::root().push(LocatorSegment::Path(FPathBuf::from("Config/SAM")));
    let (limits, spill) = (Limits::default(), MemorySpillStore::default());
    let cancel = forensic_rs::core::cancel::CancellationToken::default();
    let ctx = MountContext::new(&mem, &locator, &limits, 0, &spill, None, &cancel);
    let primary = mem.open(FPath::new("Config/SAM")).unwrap();
    let mounted = crate::factory::HiveFormatFactory::new().mount(primary, &ctx).unwrap();
    let Mounted::Registry(registry) = mounted else {
        panic!("not a registry");
    };
    let root = registry.key(r"HKLM\SAM").unwrap();
    let written = root.info().unwrap().last_write_time.unwrap();
    assert_eq!(written.to_win_filetime().unwrap(), 7);
}

#[test]
fn log_replay_patches_root_cell_timestamp_of_a_real_hive() {
    use forensic_rs::prelude::testing::InMemoryVirtualFileSystem;

    let fs = init_virtual_fs();
    let mut original = read_sam_hive(&fs);
    let mut raw = Vec::new();
    original.read_to_end(&mut raw).unwrap();

    let base_block = read_base_block(&mut read_sam_hive(&fs), &mut Vec::new()).unwrap();
    let original_sec_sequence = base_block.sec_sequence;
    let new_prim_sequence = original_sec_sequence.wrapping_add(1);

    // Mark the in-memory copy "dirty": prim_sequence (file bytes 4..8) != sec_sequence (bytes
    // 8..12, left untouched) — see hive::read_base_block_wxp/w10's field order.
    raw[4..8].copy_from_slice(&new_prim_sequence.to_le_bytes());

    // Root cell (offset ROOT_CELL_OFFSET=32) layout: 4-byte length prefix, 2-byte "nk" signature,
    // 2-byte flags, then an 8-byte last_written_timestamp (see cell::KeyNodeCell's FromBytes impl)
    // — i.e. hive-bins-data offset 32+4+2+2=40.
    let new_timestamp: u64 = 0x01D9_ABCD_1234_5678;
    let entry = build_hvle_entry(
        new_prim_sequence,
        base_block.hive_bins_data_size,
        40,
        &new_timestamp.to_le_bytes(),
    );
    let log1_bytes = log_file(new_prim_sequence, &[entry]);

    let mem_fs = InMemoryVirtualFileSystem::new()
        .with_file("primary", raw)
        .with_file("log1", log1_bytes);
    let primary_file = mem_fs.open(FPath::new("primary")).unwrap();
    let log1_file = mem_fs.open(FPath::new("log1")).unwrap();

    let hive = HiveFiles::new_with_logs(FPathBuf::new(), primary_file, Some(log1_file), None).unwrap();
    assert_eq!(Some(new_prim_sequence), hive.log_recovery_applied());
    assert_eq!(new_timestamp, hive.get_root_cell().unwrap().last_written_timestamp);
}

#[test]
fn log_replay_is_a_noop_for_a_clean_hive() {
    let fs = init_virtual_fs();
    let sam_file = read_sam_hive(&fs);
    let hive = HiveFiles::new_with_logs(FPathBuf::new(), sam_file, None, None).unwrap();
    assert_eq!(None, hive.log_recovery_applied());
}

#[test]
fn log_replay_leaves_hive_unpatched_when_dirty_but_no_log_covers_the_gap() {
    let fs = init_virtual_fs();
    let mut original = read_sam_hive(&fs);
    let mut raw = Vec::new();
    original.read_to_end(&mut raw).unwrap();
    // Mark dirty (prim_sequence != sec_sequence) but supply no logs at all.
    raw[4..8].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());

    let mem_fs = forensic_rs::prelude::testing::InMemoryVirtualFileSystem::new().with_file("primary", raw);
    let primary_file = mem_fs.open(FPath::new("primary")).unwrap();
    let hive = HiveFiles::new_with_logs(FPathBuf::new(), primary_file, None, None).unwrap();
    assert_eq!(None, hive.log_recovery_applied());
    // Still opens successfully with the (uncorrected) original root cell reachable.
    assert!(hive.get_root_cell().is_ok());
}

// --- parse_offsets_list ------------------------------------------------------------------------

#[test]
fn parse_offsets_list_empty() {
    assert_eq!(Vec::<u32>::new(), parse_offsets_list(&[]).unwrap());
}

#[test]
fn parse_offsets_list_well_formed() {
    let content = vec![1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0];
    assert_eq!(vec![1u32, 2, 3], parse_offsets_list(&content).unwrap());
}

#[test]
fn parse_offsets_list_rejects_trailing_partial_entry() {
    // One full u32 (little-endian 1) followed by a stray, incomplete byte: the offsets-list
    // cell's declared size doesn't align to 4-byte entries — a corruption signal in its own
    // right — so this must error rather than silently dropping the trailing byte.
    let content = vec![0x01, 0x00, 0x00, 0x00, 0xAA];
    assert!(parse_offsets_list(&content).is_err());
}

// --- Findings channel: analyst-relevant integrity signals, not just warn! log lines ------------

#[test]
fn checksum_mismatch_is_recorded_as_an_invalid_checksum_finding() {
    let fs = init_virtual_fs();
    let mut original = read_sam_hive(&fs);
    let mut raw = Vec::new();
    original.read_to_end(&mut raw).unwrap();
    // Flip a byte inside the checksummed region (bytes 0..508) without updating the stored
    // checksum at 508..512, so `checksum_is_correct` fails.
    raw[16] ^= 0xFF;

    let mem_fs = forensic_rs::prelude::testing::InMemoryVirtualFileSystem::new().with_file("primary", raw);
    let primary_file = mem_fs.open(FPath::new("primary")).unwrap();
    let mut findings = Vec::new();
    // The base block is still structurally valid (only the checksum is wrong), so parsing succeeds.
    HiveFiles::new_with_findings(FPathBuf::new(), primary_file, &mut findings).unwrap();

    assert!(
        findings.iter().any(|f| f.category == FindingCategory::InvalidChecksum),
        "expected an InvalidChecksum finding, got {findings:?}"
    );
}

#[test]
fn dirty_hive_with_no_covering_log_is_recorded_as_an_integrity_issue_finding() {
    let fs = init_virtual_fs();
    let mut original = read_sam_hive(&fs);
    let mut raw = Vec::new();
    original.read_to_end(&mut raw).unwrap();
    // Mark dirty (prim_sequence != sec_sequence) but supply no logs at all.
    raw[4..8].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());

    let mem_fs = forensic_rs::prelude::testing::InMemoryVirtualFileSystem::new().with_file("primary", raw);
    let primary_file = mem_fs.open(FPath::new("primary")).unwrap();
    let mut findings = Vec::new();
    let hive = HiveFiles::new_with_logs_and_findings(FPathBuf::new(), primary_file, None, None, &mut findings).unwrap();

    assert_eq!(None, hive.log_recovery_applied());
    assert!(
        hive.get_root_cell().is_ok(),
        "hive should still open with unpatched bytes"
    );
    assert!(
        findings.iter().any(|f| f.category == FindingCategory::IntegrityIssue
            && f.title.contains("Dirty hive opened without log replay")),
        "expected an IntegrityIssue finding about the unreplayed dirty hive, got {findings:?}"
    );
}

#[test]
fn a_declared_hive_bins_data_size_larger_than_the_file_is_rejected_not_allocated() {
    let fs = init_virtual_fs();
    let mut original = read_sam_hive(&fs);
    let mut raw = Vec::new();
    original.read_to_end(&mut raw).unwrap();
    // Mark dirty so replay is attempted, and claim an implausibly large hive_bins_data_size
    // (signature(4) + prim_sequence(4) + sec_sequence(4) + last_written_timestamp(8) +
    // major_version(4) + minor_version(4) + file_type(4) + file_format(4) + root_cell_offset(4)
    // lands hive_bins_data_size at file offset 40..44 — see
    // hive::read_base_block_wxp/w10's field order) — this must be rejected against the actual
    // file size rather than driving a multi-gigabyte `vec![0u8; ..]` allocation.
    raw[4..8].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    raw[40..44].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());

    let mem_fs = forensic_rs::prelude::testing::InMemoryVirtualFileSystem::new().with_file("primary", raw);
    let primary_file = mem_fs.open(FPath::new("primary")).unwrap();
    let mut findings = Vec::new();
    let hive = HiveFiles::new_with_logs_and_findings(FPathBuf::new(), primary_file, None, None, &mut findings).unwrap();

    assert_eq!(None, hive.log_recovery_applied());
    assert!(
        findings
            .iter()
            .any(|f| f.category == FindingCategory::IntegrityIssue
                && f.title.contains("Implausible hive_bins_data_size")),
        "expected an IntegrityIssue finding about the implausible size, got {findings:?}"
    );
}

#[test]
fn a_hive_that_exists_but_fails_to_parse_is_reported_not_silently_dropped() {
    // A file that exists at the expected path but isn't a valid hive at all (wrong magic) used
    // to vanish via `HiveFiles::new_with_logs(..).ok()` with no record it was ever seen.
    let mem_fs =
        forensic_rs::prelude::testing::InMemoryVirtualFileSystem::new().with_file("Config/GARBAGE", vec![0u8; 4096]);
    let mut findings = Vec::new();
    let result = open_hive_with_logs(
        &(Arc::new(mem_fs) as Arc<dyn FileSystem>),
        FPath::new("Config"),
        "GARBAGE",
        &mut findings,
    );

    assert!(result.is_none());
    assert!(
        findings.iter().any(|f| f.category == FindingCategory::ProcessingError),
        "expected a ProcessingError finding recording the failed parse, got {findings:?}"
    );
}

#[test]
fn open_hive_with_logs_reports_no_finding_when_the_file_is_simply_absent() {
    // A hive kind that genuinely isn't present (e.g. no SECURITY hive in this filesystem) is a
    // routine outcome, not a processing failure — it must not be reported as one.
    let mem_fs = forensic_rs::prelude::testing::InMemoryVirtualFileSystem::new();
    let mut findings = Vec::new();
    let result = open_hive_with_logs(
        &(Arc::new(mem_fs) as Arc<dyn FileSystem>),
        FPath::new("Config"),
        "SAM",
        &mut findings,
    );

    assert!(result.is_none());
    assert!(
        findings.is_empty(),
        "expected no findings for a simply-absent hive, got {findings:?}"
    );
}

#[test]
fn reader_findings_start_empty_and_accumulate_in_insertion_order() {
    let reader = HiveRegistryReader::new();
    assert!(reader.findings().is_empty());

    reader.record_findings(vec![Finding::new(
        FindingSeverity::Low,
        FindingCategory::ProcessingError,
        "first",
    )]);
    reader.record_findings(vec![Finding::new(
        FindingSeverity::High,
        FindingCategory::IntegrityIssue,
        "second",
    )]);

    let findings = reader.findings();
    assert_eq!(2, findings.len());
    assert_eq!("first", findings[0].title);
    assert_eq!("second", findings[1].title);
}

// --- RecoverDeleted: end-to-end through HiveRegistryReader --------------------------------------

/// Builds a full REGF cell buffer (4-byte length prefix, negative/allocated, padded to a
/// multiple of 8 bytes) wrapping `content`, matching what [crate::cell::read_cell] parses.
fn wrap_cell_padded(content: &[u8]) -> Vec<u8> {
    let unpadded = 4 + content.len();
    let padded = unpadded.div_ceil(8) * 8;
    let mut buf = Vec::with_capacity(padded);
    buf.extend_from_slice(&(-(padded as i32)).to_le_bytes());
    buf.extend_from_slice(content);
    buf.resize(padded, 0);
    buf
}

/// Builds a minimal `nk` cell's content (ASCII name, matching [crate::cell::KEY_COMP_NAME_FLAG]).
fn key_node_content(name: &str, last_written_timestamp: u64, parent: u32) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(b"nk");
    buf.extend_from_slice(&crate::cell::KEY_COMP_NAME_FLAG.to_le_bytes());
    buf.extend_from_slice(&last_written_timestamp.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes()); // access_bits
    buf.extend_from_slice(&parent.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes()); // number_subkeys
    buf.extend_from_slice(&0u32.to_le_bytes()); // number_volatile_subkeys
    buf.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // subkeys_list_offset
    buf.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // volatile_subkeys_list_offset
    buf.extend_from_slice(&0u32.to_le_bytes()); // number_key_values
    buf.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // key_values_list_offset
    buf.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // key_security_offset
    buf.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // class_name_offset
    buf.extend_from_slice(&0u32.to_le_bytes()); // largest_subkey_class_name_length
    buf.extend_from_slice(&0u16.to_le_bytes()); // largest_subkey_name_length
    buf.push(0); // virt_and_user_flags
    buf.push(0); // debug
    buf.extend_from_slice(&0u32.to_le_bytes()); // largest_value_name_length
    buf.extend_from_slice(&0u32.to_le_bytes()); // largest_value_data_size
    buf.extend_from_slice(&0u32.to_le_bytes()); // work_var
    let name_bytes = name.as_bytes();
    buf.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes()); // key_name_length
    buf.extend_from_slice(&0u16.to_le_bytes()); // class_name_length
    buf.extend_from_slice(name_bytes);
    buf
}

/// Builds a minimal, synthetic, single-hbin hive: an allocated root `nk` cell (satisfying
/// `HiveFiles::new`'s "root_cell_offset must resolve to a KeyNode" requirement) followed by
/// trailing unallocated space holding one deleted `nk` cell's still-present leftover bytes.
fn build_synthetic_hive_with_a_deleted_key() -> Vec<u8> {
    const BIN_SIZE: usize = 4096;
    let root_cell = wrap_cell_padded(&key_node_content("ROOT", 0, 0xFFFF_FFFF));
    let deleted_cell = wrap_cell_padded(&key_node_content(
        "RecoveredKeyName",
        130_000_000_000_000_000, // a plausible FILETIME, well within recovery's accepted range
        0xFFFF_FFFF,             // no live parent to resolve
    ));

    let mut hbin = Vec::with_capacity(BIN_SIZE);
    hbin.extend_from_slice(b"hbin");
    hbin.extend_from_slice(&0u32.to_le_bytes());
    hbin.extend_from_slice(&(BIN_SIZE as u32).to_le_bytes());
    hbin.extend_from_slice(&[0u8; 16]);
    hbin.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(32, hbin.len());
    hbin.extend_from_slice(&root_cell);

    let free_span_start = hbin.len(); // already 8-aligned: root_cell.len() is a multiple of 8
    let free_len = BIN_SIZE - free_span_start;
    hbin.extend_from_slice(&(free_len as i32).to_le_bytes()); // positive => unallocated
    hbin.resize(free_span_start + 8, 0); // slack landing deleted_cell on an 8-aligned offset
    hbin.extend_from_slice(&deleted_cell);
    hbin.resize(BIN_SIZE, 0);

    let mut raw = vec![0u8; 4096];
    raw[0..4].copy_from_slice(b"regf"); // prim_sequence == sec_sequence (both 0) => clean hive
    raw[36..40].copy_from_slice(&(ROOT_CELL_OFFSET as u32).to_le_bytes());
    raw[40..44].copy_from_slice(&(BIN_SIZE as u32).to_le_bytes());
    raw.extend_from_slice(&hbin);
    raw
}

#[test]
fn recover_deleted_key_end_to_end_through_hive_registry_reader() {
    use forensic_rs::prelude::testing::InMemoryVirtualFileSystem;

    let mem_fs = InMemoryVirtualFileSystem::new().with_file("primary", build_synthetic_hive_with_a_deleted_key());
    let primary_file = mem_fs.open(FPath::new("primary")).unwrap();
    let hive = HiveFiles::new(FPathBuf::new(), primary_file).unwrap();

    let mut reader = HiveRegistryReader::new();
    reader.set_sam(hive);
    let reader: Box<dyn Registry> = Box::new(reader);

    let recovery = reader
        .as_recovery()
        .expect("HiveRegistryReader implements RecoverDeleted");
    let deleted = recovery.deleted_keys().unwrap();
    let found = deleted.iter().find(|k| k.value().name == "RecoveredKeyName");
    assert!(found.is_some(), "expected to recover RecoveredKeyName, got {deleted:?}");
    let found = found.unwrap();
    // No live parent resolves for this synthetic key, so the hive-provenance placeholder applies.
    assert_eq!(Some("<SAM>".to_string()), found.value().parent_hint);
    // A carved key is not a live read, and it must say so: an unlabelled recovery grades as
    // trustworthy as an allocated read, which is exactly the false claim `Recovered` exists to
    // prevent.
    assert_eq!(found.recovery(), Recovery::DeletedMetadata);
    assert!(matches!(found.locus(), Locus::Hive { .. }));
}

#[test]
fn from_fs_reports_no_findings_for_well_formed_fixture_hives() {
    // The checked-in fixture hives are well-formed, so `from_fs` shouldn't manufacture any
    // findings — pins down that the findings collected while loading are actually wired into the
    // reader (not just into a local `Vec` that gets dropped).
    let fs = init_virtual_fs();
    let config_folder = FPath::new("C:\\Windows\\System32\\Config");
    let mut reader = HiveRegistryReader::new();
    let mut findings = Vec::new();
    if let Some(hive) = open_hive_with_logs(&fs, config_folder, "SAM", &mut findings) {
        reader.set_sam(hive);
    }
    reader.record_findings(findings);
    assert!(reader.findings().is_empty());
}

#[test]
fn load_from_fs_finds_a_triage_collection_by_name() {
    use forensic_rs::prelude::testing::InMemoryVirtualFileSystem;
    let bytes = |p: &str| std::fs::read(format!("./artifacts/C/{p}")).unwrap();
    let sam = bytes("Windows/System32/Config/SAM");
    let fs: Arc<dyn FileSystem> = Arc::new(
        InMemoryVirtualFileSystem::new()
            .with_file("host/CopiedFiles/registry/SAM", sam.clone())
            .with_file(
                "host/CopiedFiles/registry/SECURITY",
                bytes("Windows/System32/Config/SECURITY"),
            )
            .with_file(
                "host/CopiedFiles/registry/SuperSecretAdmin_NTUSER.DAT",
                bytes("Users/SuperSecretAdmin/NTUSER.DAT"),
            )
            // A backup copy deeper down: set aside, with a finding.
            .with_file("C/Windows/System32/config/RegBack/SAM", sam),
    );
    let (reader, findings) = HiveRegistryReader::load_from_fs(&fs);
    let reader = reader.expect("machine hives found by name");
    assert!(reader.sam.is_some() && reader.security.is_some());
    assert!(reader.software.is_none() && reader.system.is_none());
    // No SOFTWARE, so no ProfileList: the user hive is loaded under its label, and says so.
    assert!(reader.key(r"HKU\SuperSecretAdmin").is_ok());
    let titles: Vec<&str> = findings.iter().map(|f| f.title.as_str()).collect();
    assert!(
        titles
            .iter()
            .any(|t| t.contains(r"without a SID: HKU\SuperSecretAdmin")),
        "{titles:?}"
    );
    assert!(titles.iter().any(|t| t.contains("RegBack/SAM")), "{titles:?}");
}

#[test]
fn load_from_fs_loads_a_user_only_collection_with_its_class_hive() {
    use forensic_rs::prelude::testing::InMemoryVirtualFileSystem;
    let ntuser = std::fs::read("./artifacts/C/Users/SuperSecretAdmin/NTUSER.DAT").unwrap();
    // Any valid hive stands in for the class hive: only where it's mounted is under test.
    let fs: Arc<dyn FileSystem> = Arc::new(
        InMemoryVirtualFileSystem::new()
            .with_file("C/Users/alice/NTUSER.DAT", ntuser.clone())
            .with_file("C/Users/alice/AppData/Local/Microsoft/Windows/UsrClass.dat", ntuser),
    );
    let (reader, findings) = HiveRegistryReader::load_from_fs(&fs);
    let reader = reader.expect("user hives alone are still a registry");
    assert!(reader.sam.is_none() && reader.software.is_none());
    assert!(reader.key(r"HKU\alice").is_ok());
    assert!(reader.key(r"HKU\alice_Classes").is_ok());
    let names: Vec<String> = reader
        .key("HKU")
        .unwrap()
        .keys()
        .unwrap()
        .into_iter()
        .map(|k| k.name.into_string())
        .collect();
    assert_eq!(names, ["alice", "alice_Classes"]);
    let titles: Vec<&str> = findings.iter().map(|f| f.title.as_str()).collect();
    assert!(
        titles.iter().any(|t| t.contains(r"without a SID: HKU\alice_Classes")),
        "{titles:?}"
    );
}

#[test]
fn load_from_fs_returns_none_without_machine_hives() {
    use forensic_rs::prelude::testing::InMemoryVirtualFileSystem;
    let fs: Arc<dyn FileSystem> = Arc::new(InMemoryVirtualFileSystem::new().with_text_file("notes.txt", "no hives"));
    let (reader, findings) = HiveRegistryReader::load_from_fs(&fs);
    assert!(reader.is_none());
    assert!(findings.is_empty(), "{findings:?}");
}

#[test]
fn load_from_fs_keeps_the_fixed_layout_path() {
    let fs: Arc<dyn FileSystem> = Arc::new(ChRootFileSystem::new("./artifacts/C/", Arc::new(StdVirtualFS::new())));
    let (reader, _findings) = HiveRegistryReader::load_from_fs(&fs);
    let reader = reader.expect("the checked-in Config hives");
    assert!(reader.sam.is_some() && reader.security.is_some());
}

#[test]
fn multi_sz_drops_the_terminators_and_keeps_inner_empty_strings() {
    let encode = |s: &str| s.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
    assert_eq!(
        crate::value::decode_multi_sz(&encode("SamSS\0Srv\0\0")),
        ["SamSS", "Srv"]
    );
    assert_eq!(crate::value::decode_multi_sz(&encode("a\0\0b\0\0")), ["a", "", "b"]);
    assert!(crate::value::decode_multi_sz(&encode("\0\0")).is_empty());
    assert!(crate::value::decode_multi_sz(&[]).is_empty());
    assert_eq!(
        crate::value::decode_utf16_string(&encode("\\Registry\\Machine\0junk")),
        "\\Registry\\Machine"
    );
}

// --- Hostile structure: lookups and subkey walks must end, and find what is there ----------------
//
// Each synthetic hive below lays its cells out in fixed 128-byte slots, so a cell can name another
// by slot before both exist. Slot 0 is the root key.

const SLOT: usize = 128;

fn slot(i: usize) -> u32 {
    (ROOT_CELL_OFFSET as usize + SLOT * i) as u32
}

fn slot_cell(content: &[u8]) -> Vec<u8> {
    assert!(content.len() + 4 <= SLOT, "cell content too large for a slot");
    let mut buf = (-(SLOT as i32)).to_le_bytes().to_vec();
    buf.extend_from_slice(content);
    buf.resize(SLOT, 0);
    buf
}

/// An `nk` with `subkeys` subkeys in the list at `list`.
fn key_with_subkeys(name: &str, subkeys: u32, list: u32) -> Vec<u8> {
    let mut content = key_node_content(name, 0, ROOT_CELL_OFFSET as u32);
    content[20..24].copy_from_slice(&subkeys.to_le_bytes());
    content[28..32].copy_from_slice(&list.to_le_bytes());
    content
}

fn plain_key(name: &str) -> Vec<u8> {
    key_node_content(name, 0, ROOT_CELL_OFFSET as u32)
}

/// An `lf` or `lh` list: each entry is a key-node offset and its hint (lf) or hash (lh).
fn leaf_list(signature: &[u8; 2], entries: &[(u32, u32)]) -> Vec<u8> {
    let mut content = signature.to_vec();
    content.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    for (offset, hint) in entries {
        content.extend_from_slice(&offset.to_le_bytes());
        content.extend_from_slice(&hint.to_le_bytes());
    }
    content
}

/// An `li` (key-node offsets) or `ri` (list offsets) list.
fn offset_list(signature: &[u8; 2], offsets: &[u32]) -> Vec<u8> {
    let mut content = signature.to_vec();
    content.extend_from_slice(&(offsets.len() as u16).to_le_bytes());
    for offset in offsets {
        content.extend_from_slice(&offset.to_le_bytes());
    }
    content
}

fn fast_hint(name: &str) -> u32 {
    let mut hint = [0u8; 4];
    for (dst, src) in hint.iter_mut().zip(name.bytes()) {
        *dst = src;
    }
    u32::from_le_bytes(hint)
}

fn hash(name: &str) -> u32 {
    crate::cell::HashLeafCell::hash_name(name)
}

/// One hbin holding `cells` in slots, the rest of it free.
fn hive_bytes_from_slots(cells: &[Vec<u8>]) -> Vec<u8> {
    const BIN_SIZE: usize = 4096;
    let mut hbin = Vec::with_capacity(BIN_SIZE);
    hbin.extend_from_slice(b"hbin");
    hbin.extend_from_slice(&0u32.to_le_bytes());
    hbin.extend_from_slice(&(BIN_SIZE as u32).to_le_bytes());
    hbin.extend_from_slice(&[0u8; 20]);
    for cell in cells {
        hbin.extend_from_slice(&slot_cell(cell));
    }
    let free = BIN_SIZE - hbin.len();
    hbin.extend_from_slice(&(free as i32).to_le_bytes());
    hbin.resize(BIN_SIZE, 0);

    let mut raw = vec![0u8; 4096];
    raw[0..4].copy_from_slice(b"regf");
    raw[36..40].copy_from_slice(&(ROOT_CELL_OFFSET as u32).to_le_bytes());
    raw[40..44].copy_from_slice(&(BIN_SIZE as u32).to_le_bytes());
    raw.extend_from_slice(&hbin);
    raw
}

fn hive_from_slots(cells: &[Vec<u8>]) -> HiveFiles {
    use forensic_rs::prelude::testing::InMemoryVirtualFileSystem;
    let mem_fs = InMemoryVirtualFileSystem::new().with_file("primary", hive_bytes_from_slots(cells));
    let primary = mem_fs.open(FPath::new("primary")).unwrap();
    HiveFiles::new(FPathBuf::new(), primary).unwrap()
}

/// The SAM-mounted reader over `cells`, for the `Registry` view of the same hive.
fn reader_from_slots(cells: &[Vec<u8>]) -> HiveRegistryReader {
    let mut reader = HiveRegistryReader::new();
    reader.set_sam(hive_from_slots(cells));
    reader
}

fn names(keys: &[KeyEntry]) -> Vec<String> {
    keys.iter().map(|k| k.name.to_string()).collect()
}

fn lazy_names(reader: &dyn Registry, path: &str) -> Vec<String> {
    let key = reader.key(path).unwrap();
    // The entries only: what a short listing adds after them is asserted in tests/incomplete_listings.rs.
    key.keys_iter()
        .unwrap()
        .filter_map(Result::ok)
        .map(|k| k.name.to_string())
        .collect()
}

fn found_at(hive: &mut HiveFiles, path: &str) -> Option<u64> {
    match hive.open_key(path) {
        Ok(HiveOffset::Real(offset)) => Some(offset),
        _ => None,
    }
}

#[test]
fn lookup_ends_on_an_lh_hash_collision() {
    // The lh entry carries the hash of "Missing" but points to the key "Present". The lookup of
    // "Missing" used to re-pick that entry forever after the name check failed.
    let mut hive = hive_from_slots(&[
        key_with_subkeys("ROOT", 1, slot(1)),
        leaf_list(b"lh", &[(slot(2), hash("Missing"))]),
        plain_key("Present"),
    ]);
    assert_eq!(None, found_at(&mut hive, "Missing"));
    // The stored hash does not rule a key out: "Present" is found by its name.
    assert_eq!(Some(slot(2) as u64), found_at(&mut hive, "Present"));
}

#[test]
fn lookup_never_returns_a_sibling_for_a_missing_child() {
    // ROOT\A has only C. Looking up A\B used to backtrack into ROOT's list and return ROOT\B.
    let mut hive = hive_from_slots(&[
        key_with_subkeys("ROOT", 2, slot(1)),
        leaf_list(b"lf", &[(slot(2), fast_hint("A")), (slot(3), fast_hint("B"))]),
        key_with_subkeys("A", 1, slot(4)),
        plain_key("B"),
        leaf_list(b"lf", &[(slot(5), fast_hint("C"))]),
        key_node_content("C", 0, slot(2)),
    ]);
    assert_eq!(None, found_at(&mut hive, r"A\B"));
    assert_eq!(Some(slot(5) as u64), found_at(&mut hive, r"A\C"));
    assert_eq!(Some(slot(3) as u64), found_at(&mut hive, "B"));
}

#[test]
fn index_root_over_hash_leaves_lists_and_finds_every_subkey() {
    // Windows splits a large subkey list into lh lists under an ri. The eager listing used to
    // drop every subkey behind an ri that pointed to lf/lh lists.
    let cells = [
        key_with_subkeys("ROOT", 2, slot(1)),
        offset_list(b"ri", &[slot(2), slot(3)]),
        leaf_list(b"lh", &[(slot(4), hash("A"))]),
        leaf_list(b"lh", &[(slot(5), hash("B"))]),
        plain_key("A"),
        plain_key("B"),
    ];
    let mut hive = hive_from_slots(&cells);
    assert_eq!(
        vec!["A", "B"],
        names(&keys_from_hive(&mut hive, ROOT_CELL_OFFSET).unwrap())
    );
    assert_eq!(Some(slot(5) as u64), found_at(&mut hive, "B"));

    let reader = reader_from_slots(&cells);
    assert_eq!(vec!["A", "B"], names(&reader.key(r"HKLM\SAM").unwrap().keys().unwrap()));
    assert_eq!(vec!["A", "B"], lazy_names(&reader, r"HKLM\SAM"));
}

#[test]
fn a_list_that_names_itself_ends() {
    // An li whose first entry is the li itself used to grow the eager listing without end.
    let li_cells = [
        key_with_subkeys("ROOT", 1, slot(1)),
        offset_list(b"li", &[slot(1), slot(2)]),
        plain_key("A"),
    ];
    let mut hive = hive_from_slots(&li_cells);
    assert_eq!(vec!["A"], names(&keys_from_hive(&mut hive, ROOT_CELL_OFFSET).unwrap()));
    assert_eq!(Some(slot(2) as u64), found_at(&mut hive, "A"));
    assert_eq!(None, found_at(&mut hive, "Missing"));

    // An ri that names itself used to loop the lazy iterator forever.
    let ri_cells = [
        key_with_subkeys("ROOT", 1, slot(1)),
        offset_list(b"ri", &[slot(1), slot(2)]),
        leaf_list(b"lh", &[(slot(3), hash("A"))]),
        plain_key("A"),
    ];
    let mut hive = hive_from_slots(&ri_cells);
    assert_eq!(vec!["A"], names(&keys_from_hive(&mut hive, ROOT_CELL_OFFSET).unwrap()));
    assert_eq!(None, found_at(&mut hive, "Missing"));
    let reader = reader_from_slots(&ri_cells);
    assert_eq!(vec!["A"], lazy_names(&reader, r"HKLM\SAM"));
}

#[test]
fn huge_declared_counts_reserve_nothing_up_front() {
    // A key node declaring u32::MAX subkeys and values used to reserve tens of gigabytes before
    // reading a single list entry, and the process aborted.
    let mut root = key_with_subkeys("ROOT", u32::MAX, slot(1));
    root[36..40].copy_from_slice(&u32::MAX.to_le_bytes()); // number_key_values
    root[40..44].copy_from_slice(&slot(3).to_le_bytes()); // key_values_list_offset
    // The values list: one entry, which is not a value cell.
    let mut values_list = vec![0xAA, 0xBB];
    values_list.extend_from_slice(&slot(2).to_le_bytes());
    let cells = [
        root,
        leaf_list(b"lh", &[(slot(2), hash("A"))]),
        plain_key("A"),
        values_list,
    ];
    let mut hive = hive_from_slots(&cells);
    assert_eq!(vec!["A"], names(&keys_from_hive(&mut hive, ROOT_CELL_OFFSET).unwrap()));
    assert!(values_from_hive(&mut hive, ROOT_CELL_OFFSET).unwrap().is_empty());

    let reader = reader_from_slots(&cells);
    let key = reader.key(r"HKLM\SAM").unwrap();
    assert!(key.values().unwrap().is_empty());
    assert_eq!(0, key.values_iter().unwrap().filter_map(Result::ok).count());
}

// --- Hostile structure: repeated, shared and overlapping cells must not multiply memory ----------

/// A `vk` cell's content: an ASCII-named value whose data is `data_size` bytes at `data_offset`.
fn value_cell(name: &str, data_type: u32, data_size: u32, data_offset: u32) -> Vec<u8> {
    let mut content = b"vk".to_vec();
    content.extend_from_slice(&(name.len() as u16).to_le_bytes());
    content.extend_from_slice(&data_size.to_le_bytes());
    content.extend_from_slice(&data_offset.to_le_bytes());
    content.extend_from_slice(&data_type.to_le_bytes());
    content.extend_from_slice(&crate::cell::VALUE_COMP_NAME_FLAG.to_le_bytes());
    content.extend_from_slice(&0u16.to_le_bytes());
    content.extend_from_slice(name.as_bytes());
    content
}

/// A values list: the bare offsets of its value cells.
fn values_list(offsets: &[u32]) -> Vec<u8> {
    offsets.iter().flat_map(|o| o.to_le_bytes()).collect()
}

/// An `nk` with `values` values in the list at `list`.
fn key_with_values(name: &str, values: u32, list: u32) -> Vec<u8> {
    let mut content = key_node_content(name, 0, ROOT_CELL_OFFSET as u32);
    content[36..40].copy_from_slice(&values.to_le_bytes());
    content[40..44].copy_from_slice(&list.to_le_bytes());
    content
}

/// Like [hive_bytes_from_slots], with `tail` (raw bytes, cells already framed) placed right after
/// the slots, at [slot]`(cells.len())`, and the bin grown to hold it. `minor_version` 5 allows
/// big-data records.
fn hive_bytes_with_tail(cells: &[Vec<u8>], tail: &[u8]) -> Vec<u8> {
    let used = 32 + SLOT * cells.len() + tail.len();
    let bin_size = (used + 8).div_ceil(4096) * 4096;
    let mut hbin = Vec::with_capacity(bin_size);
    hbin.extend_from_slice(b"hbin");
    hbin.extend_from_slice(&0u32.to_le_bytes());
    hbin.extend_from_slice(&(bin_size as u32).to_le_bytes());
    hbin.extend_from_slice(&[0u8; 20]);
    for cell in cells {
        hbin.extend_from_slice(&slot_cell(cell));
    }
    hbin.extend_from_slice(tail);
    let free = bin_size - hbin.len();
    hbin.extend_from_slice(&(free as i32).to_le_bytes());
    hbin.resize(bin_size, 0);

    let mut raw = vec![0u8; 4096];
    raw[0..4].copy_from_slice(b"regf");
    raw[24..28].copy_from_slice(&5u32.to_le_bytes()); // minor_version
    raw[36..40].copy_from_slice(&(ROOT_CELL_OFFSET as u32).to_le_bytes());
    raw[40..44].copy_from_slice(&(bin_size as u32).to_le_bytes());
    raw.extend_from_slice(&hbin);
    raw
}

fn reader_from_bytes(raw: Vec<u8>) -> HiveRegistryReader {
    use forensic_rs::prelude::testing::InMemoryVirtualFileSystem;
    let mem_fs = InMemoryVirtualFileSystem::new().with_file("primary", raw);
    let primary = mem_fs.open(FPath::new("primary")).unwrap();
    let mut reader = HiveRegistryReader::new();
    reader.set_sam(HiveFiles::new(FPathBuf::new(), primary).unwrap());
    reader
}

/// A framed, allocated cell of exactly `size` bytes (a multiple of 8) holding `content`.
fn framed_cell(size: usize, content: &[u8]) -> Vec<u8> {
    let mut cell = (-(size as i32)).to_le_bytes().to_vec();
    cell.extend_from_slice(content);
    cell.resize(size, 0);
    cell
}

const REG_BINARY: u32 = 3;

#[test]
fn an_index_root_cycle_through_nested_roots_ends() {
    // ri -> ri -> (the first ri, an lh): the inner root names its ancestor.
    let cells = [
        key_with_subkeys("ROOT", 1, slot(1)),
        offset_list(b"ri", &[slot(2)]),
        offset_list(b"ri", &[slot(1), slot(3)]),
        leaf_list(b"lh", &[(slot(4), hash("A"))]),
        plain_key("A"),
    ];
    let mut hive = hive_from_slots(&cells);
    assert_eq!(vec!["A"], names(&keys_from_hive(&mut hive, ROOT_CELL_OFFSET).unwrap()));
    assert_eq!(None, found_at(&mut hive, "Missing"));
    let reader = reader_from_slots(&cells);
    assert_eq!(vec!["A"], lazy_names(&reader, r"HKLM\SAM"));
}

#[test]
fn the_root_listed_as_its_own_subkey_is_not_one() {
    // A key-tree cycle: ROOT's subkeys list names ROOT. Neither a listing nor a lookup follows it.
    let cells = [
        key_with_subkeys("ROOT", 2, slot(1)),
        leaf_list(b"lh", &[(slot(0), hash("ROOT")), (slot(2), hash("A"))]),
        plain_key("A"),
    ];
    let mut hive = hive_from_slots(&cells);
    assert_eq!(vec!["A"], names(&keys_from_hive(&mut hive, ROOT_CELL_OFFSET).unwrap()));
    assert_eq!(None, found_at(&mut hive, r"ROOT\ROOT\ROOT"));
    let reader = reader_from_slots(&cells);
    assert_eq!(vec!["A"], lazy_names(&reader, r"HKLM\SAM"));
}

#[test]
fn a_subkey_named_twice_is_listed_once() {
    // An lh naming one key node three times used to list it three times; with a 64 KiB name
    // repeated across a whole list cell, that is gigabytes from a few hundred kilobytes.
    let cells = [
        key_with_subkeys("ROOT", 3, slot(1)),
        leaf_list(
            b"lh",
            &[(slot(2), hash("A")), (slot(2), hash("A")), (slot(2), hash("A"))],
        ),
        plain_key("A"),
    ];
    let mut hive = hive_from_slots(&cells);
    assert_eq!(vec!["A"], names(&keys_from_hive(&mut hive, ROOT_CELL_OFFSET).unwrap()));
    let reader = reader_from_slots(&cells);
    assert_eq!(vec!["A"], lazy_names(&reader, r"HKLM\SAM"));
}

#[test]
fn a_value_named_twice_is_listed_once() {
    let cells = [
        key_with_values("ROOT", 3, slot(1)),
        values_list(&[slot(2), slot(2), slot(2)]),
        value_cell("v", REG_BINARY, 8, slot(3)),
        vec![1, 2, 3, 4, 5, 6, 7, 8],
    ];
    let mut hive = hive_from_slots(&cells);
    assert_eq!(1, values_from_hive(&mut hive, ROOT_CELL_OFFSET).unwrap().len());
    let reader = reader_from_slots(&cells);
    let key = reader.key(r"HKLM\SAM").unwrap();
    assert_eq!(1, key.values().unwrap().len());
    assert_eq!(1, key.values_iter().unwrap().filter_map(Result::ok).count());
    assert!(key.value("v").is_ok());
}

#[test]
fn big_data_naming_a_segment_twice_is_an_error() {
    // The segment list names one 16,344-byte segment twice. It used to be joined twice into the
    // value; 65,535 copies of one segment made a 1 GiB value from a 256 KiB list.
    let size = crate::value::BIG_DATA_SEGMENT_SIZE;
    let tail_offset = slot(5);
    let mut db = b"db".to_vec();
    db.extend_from_slice(&2u16.to_le_bytes());
    db.extend_from_slice(&slot(3).to_le_bytes());
    let cells = [
        key_with_values("ROOT", 1, slot(1)),
        values_list(&[slot(2)]),
        value_cell("big", REG_BINARY, (size + 1) as u32, slot(4)),
        values_list(&[tail_offset, tail_offset]),
        db,
    ];
    let segment = framed_cell((4 + size).div_ceil(8) * 8, &vec![0x41; size]);
    let reader = reader_from_bytes(hive_bytes_with_tail(&cells, &segment));
    let key = reader.key(r"HKLM\SAM").unwrap();
    let err = key.value("big").unwrap_err();
    assert!(format!("{err:?}").contains("twice"), "{err:?}");
    assert!(key.values().unwrap().is_empty());
}

#[test]
fn values_sharing_one_data_cell_past_the_hive_size_are_refused() {
    // Twenty value cells all point at one 3,000-byte data cell: 60,000 bytes of values from an
    // 8 KiB hive. Cells do not overlap in a real hive, so a listing larger than the hive is
    // refused with LimitExceeded instead of being built.
    const N: usize = 20;
    let data_offset = slot(N + 2);
    let mut cells = vec![
        key_with_values("ROOT", N as u32, slot(1)),
        values_list(&(0..N).map(|i| slot(i + 2)).collect::<Vec<_>>()),
    ];
    for i in 0..N {
        cells.push(value_cell(&format!("v{i}"), REG_BINARY, 3000, data_offset));
    }
    let reader = reader_from_bytes(hive_bytes_with_tail(&cells, &framed_cell(3008, &[0x42; 3004])));
    let key = reader.key(r"HKLM\SAM").unwrap();
    let err = key.values().unwrap_err();
    assert_eq!(forensic_rs::err::ErrorKind::LimitExceeded, err.kind(), "{err:?}");
    let items: Vec<_> = key.values_iter().unwrap().collect();
    assert!(items.len() <= N && items.last().unwrap().is_err(), "{items:?}");
    // One value alone is fine.
    assert_eq!(
        3000,
        match key.value("v0").unwrap() {
            RegValue::Binary(b) => b.len(),
            other => panic!("{other:?}"),
        }
    );
}

#[test]
fn overlapping_key_nodes_past_the_hive_size_are_refused() {
    // Key nodes nested inside each other's names: each name runs to the end of the region, so
    // the names add up to far more than the hive holds. Real cells never overlap.
    const REGION: usize = 8000;
    const STEP: usize = 96;
    let count = (REGION - 200) / STEP;
    let base = slot(2) as usize;
    let mut region = vec![0x61u8; REGION];
    let mut offsets = Vec::new();
    for i in 0..count {
        let at = i * STEP;
        let mut content = key_node_content("", 0, ROOT_CELL_OFFSET as u32);
        let name_len = REGION - at - 4 - content.len();
        let name_len_at = content.len() - 4;
        content[name_len_at..name_len_at + 2].copy_from_slice(&(name_len as u16).to_le_bytes());
        region[at..at + 4].copy_from_slice(&(-((REGION - at) as i32)).to_le_bytes());
        region[at + 4..at + 4 + content.len()].copy_from_slice(&content);
        offsets.push((base + at) as u32);
    }
    // The li listing every nested key node is too large for a slot: it follows the region.
    let li_offset = (base + REGION) as u32;
    let cells = [key_with_subkeys("ROOT", count as u32, li_offset), plain_key("unused")];
    let mut tail = region;
    let li = offset_list(b"li", &offsets);
    tail.extend_from_slice(&framed_cell((4 + li.len()).div_ceil(8) * 8, &li));
    let reader = reader_from_bytes(hive_bytes_with_tail(&cells, &tail));
    let err = reader.key(r"HKLM\SAM").unwrap().keys().unwrap_err();
    assert_eq!(forensic_rs::err::ErrorKind::LimitExceeded, err.kind(), "{err:?}");
}

#[test]
fn a_values_list_whose_slack_repeats_the_live_offset_lists_that_value_once() {
    // The layout real hives carry after a value is removed: the key declares one value, and the
    // values list cell still holds the live offset, a stale copy of that same offset and the
    // offset of a value cell from before. The repeated offset is the same cell, so it is one
    // value; reading it twice was the old behaviour, not a value now lost.
    let cells = [
        key_with_values("ROOT", 1, slot(1)),
        values_list(&[slot(2), slot(2), slot(3)]),
        value_cell("Live", REG_BINARY, 8, slot(4)),
        value_cell("Stale", REG_BINARY, 8, slot(4)),
        vec![1, 2, 3, 4, 5, 6, 7, 8],
    ];
    let reader = reader_from_slots(&cells);
    let key = reader.key(r"HKLM\SAM").unwrap();
    // Only the repeat is under test here. The stale entry past the declared count is still read
    // as a value, as before; whether it should be is a separate question.
    let live = |names: Vec<String>| names.iter().filter(|n| *n == "Live").count();
    let eager = key.values().unwrap().into_iter().map(|(n, _)| n.to_string()).collect();
    assert_eq!(1, live(eager));
    let lazy = key.values_iter().unwrap().map(|v| v.unwrap().0.to_string()).collect();
    assert_eq!(1, live(lazy));
    assert!(key.value("Live").is_ok());
}

// --- A registry shared by several threads (the parallel pipeline shares one per source) ---

#[test]
fn reentrant_lock_on_the_same_thread_fails_at_once() {
    let reader = prepare_sam_reader();
    let key = reader.key(r"HKLM\SAM\SAM\Domains\Builtin\Aliases").unwrap();
    // A lazy iterator keeps the hive locked while it lives.
    let mut keys = key.keys_iter().unwrap();
    let started = std::time::Instant::now();
    let err = reader.key(r"HKLM\SAM\SAM\Domains\Account").map(|_| ()).unwrap_err();
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "re-entry must not wait"
    );
    assert!(format!("{err:?}").contains("re-entrant"), "{err:?}");
    assert!(keys.next().is_some());
    drop(keys);
    reader
        .key(r"HKLM\SAM\SAM\Domains\Account")
        .expect("the hive is free again");
}

#[test]
fn threads_sharing_one_reader_all_succeed() {
    let reader = std::sync::Arc::new(prepare_sam_reader());
    let expected = {
        let key = reader.key(r"HKLM\SAM\SAM\Domains\Builtin\Aliases").unwrap();
        (
            key.keys().unwrap().len(),
            reader.key(r"HKLM\SAM\SAM\Domains\Builtin").unwrap().values().unwrap(),
        )
    };
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let reader = std::sync::Arc::clone(&reader);
            let expected = expected.clone();
            std::thread::spawn(move || {
                for _ in 0..200 {
                    let aliases = reader.key(r"HKLM\SAM\SAM\Domains\Builtin\Aliases").unwrap();
                    assert_eq!(expected.0, aliases.keys_iter().unwrap().count());
                    let builtin = reader.key(r"HKLM\SAM\SAM\Domains\Builtin").unwrap();
                    assert_eq!(expected.1, builtin.values().unwrap());
                }
            })
        })
        .collect();
    for handle in handles {
        handle.join().expect("no thread may fail on a shared hive");
    }
}

#[test]
fn a_thread_waits_for_the_hive_another_thread_holds() {
    let reader = std::sync::Arc::new(prepare_sam_reader());
    let (held_tx, held_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let holder = {
        let reader = std::sync::Arc::clone(&reader);
        std::thread::spawn(move || {
            let key = reader.key(r"HKLM\SAM\SAM\Domains\Builtin\Aliases").unwrap();
            let keys = key.keys_iter().unwrap();
            held_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            drop(keys);
        })
    };
    held_rx.recv().unwrap();
    let waiter = {
        let reader = std::sync::Arc::clone(&reader);
        std::thread::spawn(move || reader.key(r"HKLM\SAM\SAM\Domains\Account").map(|_| ()))
    };
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert!(
        !waiter.is_finished(),
        "the second thread waits while the first holds the hive"
    );
    release_tx.send(()).unwrap();
    holder.join().unwrap();
    waiter.join().unwrap().expect("it proceeds once the hive is released");
}

#[test]
fn waiting_for_a_hive_has_a_deadline() {
    let fs = init_virtual_fs();
    let slot = std::sync::Arc::new(HiveSlot::new(
        HiveFiles::new(FPathBuf::new(), read_sam_hive(&fs)).unwrap(),
    ));
    let (held_tx, held_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let holder = {
        let slot = std::sync::Arc::clone(&slot);
        std::thread::spawn(move || {
            let _guard = slot.lock().unwrap();
            held_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        })
    };
    held_rx.recv().unwrap();
    let err = slot
        .lock_within(std::time::Duration::from_millis(50))
        .map(|_| ())
        .unwrap_err();
    assert!(format!("{err:?}").contains("timed out"), "{err:?}");
    release_tx.send(()).unwrap();
    holder.join().unwrap();
    slot.lock().expect("free after the holder is gone");
}

// --- Read losses: what a damaged cell hid is countable, not only logged ----------------------

fn loss_titles(reader: &HiveRegistryReader) -> Vec<String> {
    reader.read_losses().iter().map(|f| f.title.to_string()).collect()
}

#[test]
fn a_damaged_subkey_is_a_read_loss() {
    // Slot 3 is a value, not a key; 0x7000_0000 is past the end of the hive.
    let cells = [
        key_with_subkeys("ROOT", 3, slot(1)),
        leaf_list(
            b"lh",
            &[(slot(2), hash("A")), (slot(3), hash("B")), (0x7000_0000, hash("C"))],
        ),
        plain_key("A"),
        value_cell("v", 4, 0x8000_0004, 7),
    ];
    for lazy in [false, true] {
        let reader = reader_from_slots(&cells);
        assert!(loss_titles(&reader).is_empty());
        let listed = if lazy {
            lazy_names(&reader, r"HKLM\SAM")
        } else {
            names(&reader.key(r"HKLM\SAM").unwrap().keys().unwrap())
        };
        assert_eq!(listed, vec!["A"]);
        let titles = loss_titles(&reader);
        assert_eq!(titles.len(), 1, "lazy={lazy}: {titles:?}");
        assert!(titles[0].contains("2 cell(s)"), "{titles:?}");
    }
}

#[test]
fn a_damaged_value_is_a_read_loss_and_list_slack_is_not() {
    // Two values declared: one reads, one is a key node. A third, past the count, is slack.
    let cells = [
        key_with_values("ROOT", 2, slot(1)),
        values_list(&[slot(2), slot(3), 0x7000_0000]),
        value_cell("good", 4, 0x8000_0004, 7),
        plain_key("not a value"),
    ];
    for lazy in [false, true] {
        let reader = reader_from_slots(&cells);
        let key = reader.key(r"HKLM\SAM").unwrap();
        let read = if lazy {
            key.values_iter().unwrap().filter_map(Result::ok).count()
        } else {
            key.values().unwrap().len()
        };
        assert_eq!(read, 1);
        let titles = loss_titles(&reader);
        assert_eq!(titles.len(), 1, "lazy={lazy}: {titles:?}");
        assert!(titles[0].contains("1 cell(s)"), "{titles:?}");
    }
}

/// Looking the same damaged key up again counts nothing new.
#[test]
fn a_read_loss_is_counted_once() {
    let cells = [
        key_with_subkeys("ROOT", 2, slot(1)),
        leaf_list(b"lh", &[(slot(2), hash("A")), (0x7000_0000, hash("B"))]),
        plain_key("A"),
    ];
    let reader = reader_from_slots(&cells);
    for _ in 0..3 {
        reader.key(r"HKLM\SAM").unwrap().keys().unwrap();
        assert!(reader.key(r"HKLM\SAM\B").is_err());
    }
    assert!(loss_titles(&reader)[0].contains("1 cell(s)"));
}

/// Real hives hold numbers of the wrong size (a REG_DWORD of 8 bytes): the bytes are evidence,
/// kept under their declared type, not an error that drops the value from a listing.
#[test]
fn a_number_of_the_wrong_size_keeps_its_bytes() {
    let data_at = slot(3);
    let cells = [
        key_with_values("ROOT", 1, slot(1)),
        values_list(&[slot(2)]),
        value_cell("odd", 4, 8, data_at),
        vec![1, 0, 0, 0, 2, 0, 0, 0],
    ];
    let reader = reader_from_slots(&cells);
    let key = reader.key(r"HKLM\SAM").unwrap();
    let expected = RegValue::Unknown {
        ty: 4,
        data: vec![1, 0, 0, 0, 2, 0, 0, 0],
    };
    assert_eq!(key.values().unwrap()[0].1, expected);
    assert_eq!(key.values_iter().unwrap().next().unwrap().unwrap().1, expected);
    assert_eq!(key.value("odd").unwrap(), expected);
    assert!(loss_titles(&reader).is_empty());
}

/// Every entry reads, but the key declares more than its list holds: the list is the damage.
#[test]
fn a_short_subkey_list_is_a_read_loss() {
    let cells = [
        key_with_subkeys("ROOT", 3, slot(1)),
        leaf_list(b"lh", &[(slot(2), hash("A"))]),
        plain_key("A"),
    ];
    for lazy in [false, true] {
        let reader = reader_from_slots(&cells);
        if lazy {
            let key = reader.key(r"HKLM\SAM").unwrap();
            assert_eq!(key.keys_iter().unwrap().filter_map(Result::ok).count(), 1);
        } else {
            reader.key(r"HKLM\SAM").unwrap().keys().unwrap();
        }
        let titles = loss_titles(&reader);
        assert_eq!(titles.len(), 1, "lazy={lazy}: {titles:?}");
        assert!(titles[0].contains("1 cell(s)"), "{titles:?}");
    }
}

/// A dirty hive read without its logs may be missing what only they hold: the finding says so in
/// a field a consumer can count, not only in its title.
#[test]
fn a_dirty_hive_read_without_its_logs_is_marked() {
    use forensic_rs::prelude::testing::InMemoryVirtualFileSystem;
    let open = |sequences: [u32; 2], size: Option<u32>| {
        let mut raw = hive_bytes_from_slots(&[plain_key("ROOT")]);
        raw[4..8].copy_from_slice(&sequences[0].to_le_bytes());
        raw[8..12].copy_from_slice(&sequences[1].to_le_bytes());
        if let Some(size) = size {
            raw[40..44].copy_from_slice(&size.to_le_bytes());
        }
        let fs = InMemoryVirtualFileSystem::new().with_file("primary", raw);
        let primary = fs.open(FPath::new("primary")).unwrap();
        let mut findings = Vec::new();
        HiveFiles::new_with_logs_and_findings(FPathBuf::new(), primary, None, None, &mut findings).unwrap();
        findings
            .iter()
            .filter(|f| f.metadata.keys().any(|k| k == UNREPLAYED_LOGS_METADATA))
            .count()
    };
    assert_eq!(open([2, 1], None), 1);
    // A dirty hive whose header is too implausible to replay is unreplayed too.
    assert_eq!(open([2, 1], Some(0x4000_0000)), 1);
    assert_eq!(open([1, 1], None), 0);
}
