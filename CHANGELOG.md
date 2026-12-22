# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `HiveRegistryReader::for_each_deleted` carves one hive at a time and names it, which the flat
  lists of `RecoverDeleted` cannot do for a key whose parent is known.
- The findings of a dirty hive read without its transaction logs carry
  `reader::UNREPLAYED_LOGS_METADATA`, so a consumer can count them without matching titles.

### Fixed

- `REG_SZ` and `REG_EXPAND_SZ` data of an unnamed (default) value, or of one with a non-ASCII name,
  came out with a NUL after every character unless it was short enough to be stored in the value
  cell: the flag that says how the value's *name* is stored was read as the encoding of its data.
- Transaction logs of real hives were not replayed. Replay looked for an entry carrying the
  primary's own sequence number, but Windows writes the primary late and the logs are usually far
  past it, so a dirty hive was read with its old content. Replay now follows the log's base block:
  the logs not older than the primary's secondary sequence number, the earlier one first, the
  other only if it continues the run. A log without a valid base block is reported and not used,
  and entries left beyond a gap are reported. Registry results read from dirty hives before this
  may differ.
- A log stored in another case than its hive (`ntuser.dat.LOG1` beside `NTUSER.DAT`) is found.
- **Breaking:** `log::select_entries_to_apply` takes the secondary sequence number and the logs
  read by the new `log::read_log`, and returns a `log::Selection`.
- Walking a deep hive key by key took memory with the square of its depth, as the full path of every
  key opened was kept: a 4 MB hive with keys nested 40,000 deep took 1.7 GB. A parent and a name
  are kept now, and a path is built only when a `.reg` overlay is mounted.
- A listing that cannot give what a key declares now says so. Entries that could not be read,
  repeated offsets, an unreadable subkey list and a wrong count were skipped with only a log line,
  so a damaged or hostile hive could lose keys and values with nothing to show for it. The
  iterators now end with one `Err` item describing the shortfall, and so
  `keys_partial_raw`/`values_partial_raw` report it as unreadable.
- One value claiming more data than the whole hive holds no longer hides the rest of its key's
  values: it is reported on its own and the others are listed.
- A values list is read up to the key's declared count, as Windows reads it. Offsets past it (list
  slack, or a value hidden there) were listed as live values.
- A key lists a subkey only if that node names it as its parent, and never the root, so subkey
  lists that point at each other can no longer make a cycle to walk.
- Deleted-key and value recovery missed every cell that was freed on its own: freeing turns the
  cell's size positive, and only cells still carrying a negative size (absorbed into a larger free
  block) were parsed. Recovery now takes the size field's magnitude, so it finds more, and reports
  on the same hive can differ from earlier versions.
- Hive discovery reports a file in `system32/config` that has a machine hive's name but no `regf`
  base block. A wiped or overwritten hive was skipped without a word.
- A `REG_DWORD`, `REG_DWORD_BIG_ENDIAN` or `REG_QWORD` whose data has the wrong width is now
  returned as `RegValue::Unknown` with its type and bytes. It was an error, and a value listing
  left the value out (real `SOFTWARE` hives hold 8-byte `REG_DWORD`s).
- A `HiveRegistryReader` shared by several threads no longer fails with
  `Error locking hive: WouldBlock`. A hive's lock was taken with `try_lock`, so a thread that found
  the hive in use by another thread got an error instead of waiting (frnsc-pipeline `--parallel`
  lost about 1,200 records of a triage this way, from `windows.registry.run_keys`, `bam`,
  `shimcache` and others). Another thread's hold is now waited for, up to 60 s, then an error. A
  thread asking for a hive it already holds (a key or value iterator still open) still gets an
  immediate error naming the re-entry, as it would hang otherwise. The mounted-key table and
  `other_hive_root` wait the same way.

### Added

- `HiveRegistryReader::read_losses`: one finding per hive in which a read met cells it could not
  use (a damaged subkey, value or list), so a key that looks absent can be told from one that was
  not readable. Ask after reading. These were only log lines before.
- A cargo-fuzz target, `hive_reader` (`fuzz/`), over the public reader: open, a bounded walk,
  fixed-path lookups and deleted-cell carving. See `AGENTS.md` for how to run it.
- Users' class hives: `UsrClass.dat` is loaded next to each `NTUSER.DAT` as `HKU\<sid>_Classes`
  (from `<ProfileImagePath>\AppData\Local\Microsoft\Windows` through `ProfileList`, or found by
  name as `discovery::HiveCandidates::classes`, then `HKU\<label>_Classes` when no SID maps it),
  with its `.LOG1`/`.LOG2` replayed like the other hives.
- `load_from_fs` loads a collection of user hives alone (no machine hive, e.g. a per-user
  registry collection) instead of returning `None`; the users are loaded under their labels.
- `value` module: the registry value type codes and the decoding of a value's bytes
  (`value::decode`, `decode_resident_value`, `parse_offsets_list`, `BIG_DATA_SEGMENT_SIZE`),
  moved out of `reader` and made public so other sources of hive cells (a hive read from
  memory) decode values exactly as the file reader does. The file reader's behaviour is
  unchanged.
- `HiveRegistryReader::load_from_fs`, returning the reader together with its integrity findings
  (`from_fs` returns a `Box<dyn Registry>`, which hides them). When `C:\Windows\System32\Config`
  holds no machine hive, it searches the whole filesystem by name
  (`discovery::find_hives`: `SYSTEM`, `SOFTWARE`, `SAM`, `SECURITY`, `*NTUSER.DAT`,
  `Amcache.hve`), so triage collections such as `CopiedFiles/registry/<user>_NTUSER.DAT` load.
  Candidates must carry the `regf` magic, one whose header names another hive is rejected, and
  duplicates (e.g. `RegBack`) are set aside with a finding. A user hive found by name is mapped to
  its SID through `ProfileList` by profile folder; when nothing maps it, it is loaded under
  `HKU\<label>` with a finding. A failure loading user hives is now a finding, not a `warn!`.
- `HiveRegistryReader::findings`: accumulated `forensic_rs::pipeline::finding::Finding`s for
  analyst-relevant integrity signals (checksum mismatches, unreplayed dirty hives, skipped/malformed
  log entries, unparseable hives) that were previously only visible via `warn!` log lines.
- `HiveFormatFactory`, implementing `forensic_rs::traits::format::FormatFactory` — probes a file for
  the `regf` magic and base-block checksum, and mounts it (plus any discoverable `.LOG1`/`.LOG2`
  companions) as `Mounted::Registry`. Supersedes the never-implemented `RegistryReaderFactory` this
  crate's README referred to before forensic-rs 0.14 removed that trait.
- `RecoverDeleted` implementation on `HiveRegistryReader`, carving deleted keys/values out of
  unallocated hive cells, exposed generically via `Registry::as_recovery`. Strict plausibility
  filtering (structural parse, in-range `FILETIME`, sane counts/flags) guards against false
  positives — see `src/recovery.rs`'s module doc for the validation applied and its known
  limitations (`RecoveredValue::key_hint` is always `None`; `RecoveredKey::parent_hint` falls back
  to a `<HIVE>` provenance placeholder when no live parent can be resolved). Follows
  `forensic-rs`'s `RecoverDeleted::deleted_keys()`/`deleted_values()` returning
  `Recovered<RecoveredKey>`/`Recovered<RecoveredValue>`: every carved key/value now carries its own
  `Recovery::DeletedMetadata` and a `Locus::Hive { cell, value_index }` naming the exact absolute
  hive-bins-data offset `carve_span` found it at — a carved cell was previously indistinguishable
  from a live read to any generic caller, which is exactly the false-confidence claim `Recovered`
  exists to prevent. `value_index` is always `0` for a value carved independently of any key's
  enumeration; there is no list position to report honestly.
- `cell::UnallocatedCell::size`: the free cell's declared length, needed by the deleted-cell
  recovery scan (`UnallocatedCell::offset` alone wasn't enough to know how far to scan).
- `Registry::values_raw_into`/`keys_raw_into` overrides, avoiding the intermediate `Vec` the default
  implementations allocate.
- `examples/`: five runnable examples (`load_hives_from_fs`, `mounted_registry_keys`,
  `format_factory_mount`, `integrity_findings`, `carve_deleted_keys`) covering loading hives from a
  filesystem, building a purely in-memory mounted registry, `HiveFormatFactory`/`MountResolver`,
  `findings()`, and `RecoverDeleted`-based deleted-key carving, all runnable via `cargo run
  --example <name>` from the crate root without requiring the gitignored SOFTWARE/SYSTEM fixtures.

### Changed

- Transaction-log replay failures (dirty hive with no covering log, malformed log entries,
  out-of-bounds dirty pages) and base-block checksum mismatches now also record a `Finding` in
  addition to the existing `warn!` line.
- `HiveFiles::new_with_logs`/`open_hive_with_logs` no longer silently discard an unparseable hive —
  the failure is recorded as a `ProcessingError` finding instead of vanishing via `.ok()`.
- Truncated resident registry values (fewer bytes than their declared type requires) now return an
  error instead of decoding as a fabricated `0`.
- `hive_bins_data_size` (and other evidence-controlled length fields) are validated against the
  actual file size before being used to size an allocation.
- Bumped `edition` to `2024` and `rust-version` to `1.85`, matching forensic-rs 0.14.
- `Cargo.toml` description no longer refers to the removed `RegistryReader` type.
- Builds against the current forensic-rs 0.14 API:
  - key and value names (`KeyEntry::name`, `values_raw` names, `cell::KeyNodeCell::key_name`,
    `cell::KeyValueCell::value_name`, recovered keys and values) are `RegString`s holding the
    bytes as stored: Latin-1 for compressed names, UTF-16LE otherwise. A compressed name with a
    byte above `0x7F` now decodes as its Latin-1 character (`á`) instead of `U+FFFD`, and a
    malformed UTF-16LE name keeps its bytes and is marked lossy;
  - `REG_SZ`/`REG_EXPAND_SZ`/`REG_LINK` data are `RegString`s and `REG_MULTI_SZ` a
    `RegMultiString`, keeping every declared byte. Only the trailing NUL terminators are left out
    of the text: anything after an embedded NUL (previously cut at the last NUL run, or at the
    first NUL for `REG_LINK`) now stays in it, and an odd trailing byte marks the string lossy
    instead of being dropped. Resident (≤ 4-byte) strings decode as UTF-16LE too (previously a
    UTF-8 guess, which read `"12"` as `"1\02"`). The ASCII branch of `value::decode` (value flags
    bit 0 clear) keeps its old text;
  - `values_iter_raw`/`keys_iter_raw` yield `ForensicResult` items: a value whose data cannot be
    decoded is an `Err` item instead of silently disappearing (`values_raw` still skips it with a
    `warn!`);
  - a carved deleted value whose data can no longer be traced back has `value: None`, instead of
    a placeholder `RegValue::None` indistinguishable from a real `REG_NONE`;
  - `values_raw_into`/`keys_raw_into` overrides removed (gone from the trait);
  - `HiveFormatFactory` reports its `version()`.

### Fixed

- Hostile hives no longer hang or abort the reader (found by the 0.14 review and the new
  `hive_reader` fuzz target):
  - a cell size of 0 made the bin walk spin forever (`hive::read_cells`); a cell size under 8 or
    not a multiple of 8 now stops that bin's walk with an `IntegrityIssue` finding, keeping the
    cells read so far;
  - a path lookup looped forever when an `lh` entry's hash matched a different key's name, which
    happens on unmodified hives (`Services\TcpJ+` against `Tcpip`), so any key with registry
    write could blind fixed-path lookups. The lookup also backtracked across levels and could
    return a sibling: `A\B` resolved to the top-level `B` when `A` had no child `B`. The lookup now
    searches one level at a time and compares every entry's full name, so neither a hash collision
    nor a corrupted hash or hint hides a key;
  - a subkeys list that names itself or an enclosing list (`li`/`ri`) grew `keys()` without end
    and looped `keys_iter()`; each list cell is now expanded once;
  - declared subkey, value and big-data counts, a hive bin's size and a cell's size reserved
    memory before anything was read (up to hundreds of GB); reads are now bounded by what the file
    holds.
  - repeated, shared or overlapping cells multiplied memory without bound: a subkeys list or a
    values list naming one cell many times listed it that many times (a 64 KiB key name or a
    large value repeated across a whole list cell is gigabytes from a few hundred KB), and a
    big-data record naming one segment many times joined it that many times (1 GiB from a 256 KiB
    list). A key or value named twice is now listed once (with a `warn!`), a big-data record that
    names a segment twice is an error, and one listing of a key's subkey names or value data
    larger than the hive itself, which only overlapping or shared cells can build, is refused
    with a `LimitExceeded` error (`keys()`, `values()`, `values_iter()`).
    A values list cell commonly keeps stale copies of a live offset in its slack, past the key's
    value count: such a value used to be listed (and counted) twice, and is now listed once.
- `keys()` dropped every subkey of a key whose `ri` index pointed to `lf`/`lh` lists, the layout
  Windows writes for keys with many subkeys. `keys_iter()` was not affected.
- The cell cache never evicted once its read counter grew past its entries' average age (it
  compared an absolute count with a distance), so it grew without bound and every insert rescanned
  it all: walking a 12 MB SYSTEM hive's keys and values took about 300 s, and memory grew with the
  hive. It is now a least-recently-used cache of at most 2,048 cells (pinned first-bin cells
  aside); the same walk takes under half a second at 46 MB peak.
  The cache is also bounded by bytes (64 MiB of evictable cells, the one just read aside):
  overlapping hostile cells, each read at its own offset, can each be as large as the hive, so
  2,048 of them could hold gigabytes.

- `log::read_log_entries` rejected every `HvLE` entry longer than one 512-byte sector — i.e. any
  entry carrying a dirty page — as malformed, because it only asked for more bytes while fewer than
  512 had been read. Real `.LOG1`/`.LOG2` files therefore never replayed. An entry is now read
  until its declared size is buffered. A sector without the `HvLE` signature where the next entry
  would start ends the log quietly (zero fill or sectors left from earlier use), instead of being
  reported as a malformed entry; hash and size failures are still findings.
- `hive::checksum_is_correct` now bounds-checks its input instead of indexing directly, avoiding a
  panic on a shorter-than-expected buffer (relevant now that `HiveFormatFactory::probe` feeds it
  arbitrary files).
- `HashLeafCell::uppercase` checked membership in the exclusive range `b'a'..b'z'`, which never
  matches `b'z'` — a subkey name's case-insensitive `HashLeaf` lookup hash differed depending on
  whether it ended in a lowercase or uppercase `Z`, breaking lookups for such names.
- `cell::InvalidCell::into_dword`/`into_dword_le`/`into_dword_be`/`into_qword_le` now return
  `ForensicResult<_>` instead of silently decoding a truncated/oversized value as `0`.

## [0.13.4] - 2025-02-18

### Added

- Support for MacOS in Github CI

### Fixed

- Mounted and user hives HKEY offset
