//! Strict kernel observation DATA. These parsers never produce runtime, Pod,
//! continuous-clock, role, image or bootstrap authority.

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Fixed procfs observation DATA for the actual held exclusion descriptor.
/// This never acquires, converts or repairs a lock, and proves neither source
/// ownership nor past continuity. The native caller supplies facts freshly
/// collected from the same retained File and the same checked proc PID view.
pub(super) fn require_backup_exclusion_fdinfo_data(
    bytes: &[u8],
    creator: u32,
    expected: (u32, u32, u64, u64, u64),
) -> Result<()> {
    let (major, minor, inode, mount, flags) = expected;
    ensure!(
        bytes.len() <= 4096 && creator > 0 && creator <= i32::MAX as u32,
        "backup_exclusion_fdinfo_bound"
    );
    let text = std::str::from_utf8(bytes)
        .map_err(|_| anyhow::anyhow!("backup_exclusion_fdinfo_encoding"))?;
    ensure!(
        text.ends_with('\n')
            && text.is_ascii()
            && text.bytes().all(|b| b >= 32 || b == b'\t' || b == b'\n'),
        "backup_exclusion_fdinfo_encoding"
    );
    let mut fields = BTreeMap::new();
    for line in text.lines() {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| anyhow::anyhow!("backup_exclusion_fdinfo_field"))?;
        ensure!(
            matches!(name, "pos" | "flags" | "mnt_id" | "ino" | "lock")
                && fields.insert(name, value.trim()).is_none(),
            "backup_exclusion_fdinfo_field"
        );
    }
    ensure!(fields.len() == 5, "backup_exclusion_fdinfo_field");
    let value = |name| {
        fields
            .get(name)
            .copied()
            .ok_or_else(|| anyhow::anyhow!("backup_exclusion_fdinfo_field"))
    };
    decimal::<u64>(value("pos")?)?;
    ensure!(
        value("flags")? == format!("0{flags:o}")
            && decimal::<u64>(value("mnt_id")?)? == mount
            && decimal::<u64>(value("ino")?)? == inode,
        "backup_exclusion_fdinfo_identity"
    );
    let lock = value("lock")?.split_ascii_whitespace().collect::<Vec<_>>();
    ensure!(
        lock.len() == 8
            && lock[0] == "1:"
            && lock[1] == "FLOCK"
            && lock[2] == "ADVISORY"
            && lock[3] == "WRITE"
            && decimal::<u32>(lock[4])? == creator
            && lock[5] == format!("{major:02x}:{minor:02x}:{inode}")
            && lock[6] == "0"
            && lock[7] == "EOF",
        "backup_exclusion_fdinfo_lock"
    );
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TaskFacts {
    pub process: u32,
    pub thread: u32,
    pub start_ticks: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Offset {
    pub seconds: i64,
    pub nanoseconds: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TimeOffsets {
    pub monotonic: Offset,
    pub boottime: Offset,
}

fn decimal<T: std::str::FromStr>(word: &str) -> Result<T> {
    let value = word
        .parse::<T>()
        .map_err(|_| anyhow::anyhow!("epoch_native_proc_number"))?;
    // All callers select integer types. Keep their range check above, then
    // enforce the same canonical spelling without formatting each freshly
    // observed /proc field into an allocated String. No observation is cached.
    let digits = word.strip_prefix('-').unwrap_or(word).as_bytes();
    ensure!(
        word == "0"
            || (digits
                .first()
                .is_some_and(|first| matches!(first, b'1'..=b'9'))
                && digits.iter().all(u8::is_ascii_digit)),
        "epoch_native_proc_number"
    );
    Ok(value)
}

pub(super) fn task(stat: &[u8], status: &[u8]) -> Result<TaskFacts> {
    ensure!(
        stat.len() <= 16_384 && status.len() <= 65_536,
        "epoch_native_proc_bound"
    );
    let stat = std::str::from_utf8(stat)?;
    ensure!(
        stat.ends_with('\n') && !stat.contains('\0'),
        "epoch_native_proc_stat_shape"
    );
    let (tid, tail) = stat
        .split_once(" (")
        .context("epoch_native_proc_stat_shape")?;
    let close = tail.rfind(") ").context("epoch_native_proc_stat_shape")?;
    let values = tail[close + 2..]
        .split_ascii_whitespace()
        .collect::<Vec<_>>();
    // comm may contain spaces or ')' and cannot be split as a normal column.
    // Supported Linux stat fields 3..52 are complete. Field22 starttime is
    // index19 after the closing comm; a prefix or unknown shape is refused.
    ensure!(
        values.len() == 50
            && values[0].len() == 1
            && matches!(values[0], "R" | "S" | "D" | "T" | "t" | "I"),
        "epoch_native_proc_stat_shape"
    );
    for value in &values[1..] {
        decimal::<i128>(value)?;
    }
    let thread: u32 = decimal(tid)?;
    let start_ticks: u64 = decimal(values[19])?;
    ensure!(thread > 0 && start_ticks > 0, "epoch_native_proc_identity");
    let status = std::str::from_utf8(status)?;
    ensure!(
        status.ends_with('\n') && !status.contains('\0'),
        "epoch_native_proc_status_shape"
    );
    let mut fields = BTreeMap::new();
    for line in status.lines() {
        let (key, value) = line
            .split_once(':')
            .context("epoch_native_proc_status_shape")?;
        ensure!(
            !key.is_empty() && !fields.contains_key(key),
            "epoch_native_proc_duplicate_field"
        );
        fields.insert(key, value.trim());
    }
    let process: u32 = decimal(
        fields
            .get("Tgid")
            .context("epoch_native_proc_tgid_missing")?,
    )?;
    let status_thread: u32 = decimal(fields.get("Pid").context("epoch_native_proc_pid_missing")?)?;
    ensure!(
        process > 0 && status_thread == thread,
        "epoch_native_proc_identity"
    );
    Ok(TaskFacts {
        process,
        thread,
        start_ticks,
    })
}

/// Comparison DATA only. For the actual fixed /proc/self leader, one entry
/// in both namespace lists means the proc mount and receiver use the same PID
/// namespace. See proc_pid_status(5): lists start in the proc mount namespace
/// and continue through nested inner namespaces. Never translate/fallback.
/// Real procfs/retained-file ownership remains the native caller's obligation.
#[cfg(any(target_os = "linux", test))]
pub(super) fn require_same_proc_pid_view_data(
    stat: &[u8],
    status: &[u8],
    expected: u32,
) -> Result<()> {
    let current = task(stat, status)?;
    ensure!(
        expected > 0
            && expected <= i32::MAX as u32
            && current.process == expected
            && current.thread == expected,
        "backup_forwarded_proc_pid_view"
    );
    let text = std::str::from_utf8(status)?;
    for field in ["NStgid:", "NSpid:"] {
        let value = text
            .lines()
            .find_map(|line| line.strip_prefix(field))
            .context("backup_forwarded_proc_namespace_list_missing")?;
        let mut values = value.split_ascii_whitespace();
        let first = values
            .next()
            .context("backup_forwarded_proc_namespace_list_empty")?;
        ensure!(
            values.next().is_none() && decimal::<u32>(first)? == expected,
            "backup_forwarded_proc_pid_view"
        );
    }
    Ok(())
}

pub(super) fn offsets(bytes: &[u8]) -> Result<TimeOffsets> {
    ensure!(bytes.len() <= 1024, "epoch_native_timens_bound");
    let text = std::str::from_utf8(bytes)?;
    ensure!(
        text.ends_with('\n') && !text.contains('\0'),
        "epoch_native_timens_shape"
    );
    let mut fields = BTreeMap::new();
    for line in text.lines() {
        let values = line.split_ascii_whitespace().collect::<Vec<_>>();
        ensure!(
            values.len() == 3 && matches!(values[0], "monotonic" | "boottime"),
            "epoch_native_timens_shape"
        );
        let seconds: i64 = decimal(values[1])?;
        let nanoseconds: u32 = decimal(values[2])?;
        ensure!(
            nanoseconds < 1_000_000_000 && !fields.contains_key(values[0]),
            "epoch_native_timens_shape"
        );
        fields.insert(
            values[0],
            Offset {
                seconds,
                nanoseconds,
            },
        );
    }
    ensure!(fields.len() == 2, "epoch_native_timens_shape");
    Ok(TimeOffsets {
        monotonic: fields.remove("monotonic").unwrap(),
        boottime: fields.remove("boottime").unwrap(),
    })
}

pub(super) fn require_zero(offsets: &TimeOffsets) -> Result<()> {
    ensure!(
        offsets.monotonic.seconds == 0
            && offsets.monotonic.nanoseconds == 0
            && offsets.boottime.seconds == 0
            && offsets.boottime.nanoseconds == 0,
        "epoch_native_timens_offset_refused"
    );
    // Zero offsets are a supported observation, NOT evidence that this is the
    // node initial namespace. That still needs the actual trusted runtime join.
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Mapping {
    pub start: u64,
    pub end: u64,
    pub permissions: String,
    pub offset: u64,
    pub device_major: u64,
    pub device_minor: u64,
    pub inode: u64,
    pub path: Option<String>,
}

fn hexadecimal(word: &str) -> Result<u64> {
    ensure!(
        !word.is_empty()
            && word.len() <= 16
            && word
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "epoch_native_maps_number"
    );
    u64::from_str_radix(word, 16).map_err(|_| anyhow::anyhow!("epoch_native_maps_number"))
}

pub(super) fn mappings(bytes: &[u8]) -> Result<Vec<Mapping>> {
    ensure!(
        !bytes.is_empty() && bytes.len() <= 1_048_576,
        "epoch_native_maps_bound"
    );
    let text = std::str::from_utf8(bytes)?;
    ensure!(
        text.ends_with('\n') && !text.contains('\0'),
        "epoch_native_maps_shape"
    );
    let mut result = Vec::new();
    let mut previous_end = 0;
    for line in text.lines() {
        ensure!(result.len() < 4096, "epoch_native_maps_count");
        let mut rest = line;
        let mut columns = Vec::new();
        for _ in 0..5 {
            rest = rest.trim_start_matches(|c: char| c.is_ascii_whitespace());
            let end = rest
                .find(|c: char| c.is_ascii_whitespace())
                .unwrap_or(rest.len());
            ensure!(end > 0, "epoch_native_maps_shape");
            columns.push(&rest[..end]);
            rest = &rest[end..];
        }
        let (start, end) = columns[0]
            .split_once('-')
            .context("epoch_native_maps_shape")?;
        let start = hexadecimal(start)?;
        let end = hexadecimal(end)?;
        ensure!(
            start < end && start >= previous_end,
            "epoch_native_maps_order"
        );
        previous_end = end;
        let permissions = columns[1].as_bytes();
        ensure!(
            permissions.len() == 4
                && matches!(permissions[0], b'r' | b'-')
                && matches!(permissions[1], b'w' | b'-')
                && matches!(permissions[2], b'x' | b'-')
                && matches!(permissions[3], b'p' | b's'),
            "epoch_native_maps_permissions"
        );
        let offset = hexadecimal(columns[2])?;
        let (major, minor) = columns[3]
            .split_once(':')
            .context("epoch_native_maps_shape")?;
        let device_major = hexadecimal(major)?;
        let device_minor = hexadecimal(minor)?;
        let inode = decimal(columns[4])?;
        let path = rest.trim_start_matches(|c: char| c.is_ascii_whitespace());
        ensure!(path.len() <= 4096, "epoch_native_maps_path_bound");
        result.push(Mapping {
            start,
            end,
            permissions: columns[1].to_owned(),
            offset,
            device_major,
            device_minor,
            inode,
            path: if path.is_empty() {
                None
            } else {
                Some(path.to_owned())
            },
        });
    }
    ensure!(!result.is_empty(), "epoch_native_maps_shape");
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::decimal;
    use std::{fmt::Display, str::FromStr};

    #[test]
    fn same_proc_pid_view_requires_complete_unique_single_namespace_leader_data()
    -> anyhow::Result<()> {
        let mut fields = vec!["0"; 50];
        fields[0] = "S";
        fields[19] = "123";
        let stat = format!("17 (proc view DATA fixture) {}\n", fields.join(" "));
        let status = "Tgid:\t17\nPid:\t17\nNStgid:\t17\nNSpid:\t17\n";
        super::require_same_proc_pid_view_data(stat.as_bytes(), status.as_bytes(), 17)?;
        for field in ["NStgid", "NSpid"] {
            for value in [
                "",
                "0",
                "-1",
                "+17",
                "017",
                "18",
                "2147483648",
                "17 17",
                "18 17",
                "17 18",
                "17\t17",
                "١٧",
            ] {
                let changed =
                    status.replace(&format!("{field}:\t17"), &format!("{field}:\t{value}"));
                assert!(
                    super::require_same_proc_pid_view_data(stat.as_bytes(), changed.as_bytes(), 17)
                        .is_err()
                );
            }
            let missing = status.replace(&format!("{field}:\t17\n"), "");
            assert!(
                super::require_same_proc_pid_view_data(stat.as_bytes(), missing.as_bytes(), 17)
                    .is_err()
            );
            let duplicate = format!("{status}{field}:\t17\n");
            assert!(
                super::require_same_proc_pid_view_data(stat.as_bytes(), duplicate.as_bytes(), 17)
                    .is_err()
            );
        }
        for changed in [
            status.trim_end().to_owned(),
            status.replace("Tgid:\t17", "Tgid:\t18"),
            status.replace("Pid:\t17", "Pid:\t18"),
            format!("{status}x:{}\n", "x".repeat(65536)),
        ] {
            assert!(
                super::require_same_proc_pid_view_data(stat.as_bytes(), changed.as_bytes(), 17)
                    .is_err()
            );
        }
        assert!(
            super::require_same_proc_pid_view_data(stat.as_bytes(), status.as_bytes(), 0).is_err()
        );
        Ok(())
    }

    fn compare<T: FromStr + Display + PartialEq>(word: &str) {
        // Independent previous parse-plus-Display oracle, including each
        // selected integer type's actual overflow and signedness behavior.
        let expected = word
            .parse::<T>()
            .ok()
            .filter(|value| value.to_string() == word);
        assert!(
            decimal::<T>(word).ok() == expected,
            "decimal spelling: {word:?}"
        );
    }

    fn compare_all(word: &str) {
        compare::<u32>(word);
        compare::<u64>(word);
        compare::<i64>(word);
        compare::<i128>(word);
    }

    #[test]
    fn decimal_matches_parse_display_for_all_native_integer_types() {
        for word in [
            "",
            "0",
            "-0",
            "+0",
            "00",
            "01",
            "-01",
            "+1",
            "1",
            "-1",
            "4294967295",
            "4294967296",
            "18446744073709551615",
            "18446744073709551616",
            "9223372036854775807",
            "9223372036854775808",
            "-9223372036854775808",
            "-9223372036854775809",
            "170141183460469231731687303715884105727",
            "170141183460469231731687303715884105728",
            "-170141183460469231731687303715884105728",
            "-170141183460469231731687303715884105729",
            " 1",
            "1 ",
            "1\n",
            "1\0",
            "١",
            "１",
            "−1",
        ] {
            compare_all(word);
        }
        // Exhaustive short malformed/canonical words, then longer bounded
        // seeded spellings. Neither generator shares the production grammar.
        let alphabet = b"+-01239a ";
        for length in 1..=4 {
            for mut index in 0..alphabet.len().pow(length) {
                let mut word = vec![0; length as usize];
                for byte in &mut word {
                    *byte = alphabet[index % alphabet.len()];
                    index /= alphabet.len();
                }
                compare_all(std::str::from_utf8(&word).unwrap());
            }
        }
        let mut seed = 0x5d9b_20c4_a7e1_063f_u64;
        for _ in 0..10_000 {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            let mut word = String::new();
            for _ in 0..seed % 43 {
                seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                word.push(char::from(b"+-0123456789a \t"[(seed >> 32) as usize % 15]));
            }
            compare_all(&word);
            compare_all(&seed.to_string());
            compare_all(&format!("-{}", seed));
        }
    }
}

#[cfg(test)]
mod backup_exclusion_fdinfo_tests {
    use super::require_backup_exclusion_fdinfo_data as check;

    const GOOD: &str = "pos:\t0\nflags:\t02100002\nmnt_id:\t27\nino:\t901\nlock:\t1: FLOCK  ADVISORY  WRITE 123 08:01:901 0 EOF\n";
    const EXPECTED: (u32, u32, u64, u64, u64) = (8, 1, 901, 27, 0o2100002);

    #[test]
    fn one_exact_exclusive_whole_file_flock_is_only_observation_data() {
        assert!(check(GOOD.as_bytes(), 123, EXPECTED).is_ok());
        for field in [
            "pos:\t0\n",
            "flags:\t02100002\n",
            "mnt_id:\t27\n",
            "ino:\t901\n",
            "lock:\t1: FLOCK  ADVISORY  WRITE 123 08:01:901 0 EOF\n",
        ] {
            assert!(check(GOOD.replace(field, "").as_bytes(), 123, EXPECTED).is_err());
            assert!(check(format!("{GOOD}{field}").as_bytes(), 123, EXPECTED).is_err());
        }
        for (from, to) in [
            ("1: FLOCK", "2: FLOCK"),
            ("FLOCK", "POSIX"),
            ("FLOCK", "OFDLCK"),
            ("ADVISORY", "MANDATORY"),
            ("WRITE", "READ"),
            ("123 ", "124 "),
            ("123 ", "-1 "),
            ("123 ", "0123 "),
            ("08:01:901", "08:02:901"),
            ("08:01:901", "08:01:902"),
            ("0 EOF", "1 EOF"),
            ("0 EOF", "0 99"),
            ("mnt_id:\t27", "mnt_id:\t28"),
            ("ino:\t901", "ino:\t902"),
            ("02100002", "0100002"),
            ("pos:\t0", "pos:\t-1"),
        ] {
            let changed = GOOD.replacen(from, to, 1);
            assert_ne!(changed, GOOD);
            assert!(check(changed.as_bytes(), 123, EXPECTED).is_err(), "{from}");
        }
        assert!(check(GOOD.as_bytes(), 124, EXPECTED).is_err());
        assert!(check(GOOD.as_bytes(), 0, EXPECTED).is_err());
    }

    #[test]
    fn truncated_extra_unknown_control_and_oversized_fdinfo_refuse() {
        for length in 0..GOOD.len() {
            assert!(check(&GOOD.as_bytes()[..length], 123, EXPECTED).is_err());
        }
        for suffix in [
            "unknown:\t0\n",
            "\n",
            "lock:\t1: FLOCK ADVISORY WRITE 123 08:01:901 0 EOF\n",
        ] {
            assert!(check(format!("{GOOD}{suffix}").as_bytes(), 123, EXPECTED).is_err());
        }
        for bad in [
            GOOD.replace("WRITE", "WR\0ITE"),
            GOOD.replace('\n', "\r\n"),
            GOOD.replace("123 ", "١٢٣ "),
            format!("{GOOD}{}", " ".repeat(4097)),
        ] {
            assert!(check(bad.as_bytes(), 123, EXPECTED).is_err());
        }
    }

    #[cfg(target_os = "linux")]
    fn observe_mechanical_fd(actual: &std::fs::File, locker: u32) -> anyhow::Result<()> {
        use std::os::fd::AsRawFd;
        // Test-only mechanical proc read. Production retains its rooted proc
        // view, SAME original, fixed bound and independent native posts.
        let stat = rustix::fs::statx(
            actual,
            "",
            rustix::fs::AtFlags::EMPTY_PATH,
            rustix::fs::StatxFlags::BASIC_STATS | rustix::fs::StatxFlags::MNT_ID,
        )?;
        let flags =
            u64::from((rustix::fs::fcntl_getfl(actual)? | rustix::fs::OFlags::CLOEXEC).bits());
        let bytes = std::fs::read(format!("/proc/self/fdinfo/{}", actual.as_raw_fd()))?;
        check(
            &bytes,
            locker,
            (
                stat.stx_dev_major,
                stat.stx_dev_minor,
                stat.stx_ino,
                stat.stx_mnt_id,
                flags,
            ),
        )
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn real_received_ofd_observation_distinguishes_dup_from_new_open_and_never_repairs_unlock()
    -> anyhow::Result<()> {
        use std::os::unix::fs::OpenOptionsExt;
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("exclusion");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        let duplicate = file.try_clone()?;
        let independent = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)?;
        // These are explicit mechanical fixture effects, never a native
        // Source/request/creator owner or production lock acquisition.
        file.lock()?;
        let observe = |actual: &std::fs::File| observe_mechanical_fd(actual, std::process::id());
        observe(&file)?;
        observe(&duplicate)?;
        assert!(
            observe(&independent).is_err(),
            "same inode is not the same locked OFD"
        );
        file.unlock()?;
        assert!(observe(&file).is_err());
        assert!(observe(&duplicate).is_err());
        // A real independent lock still succeeds: the read-only observer did
        // not silently reacquire/convert the old file's missing lock.
        independent.try_lock()?;
        assert!(observe(&file).is_err());
        observe(&independent)?;
        independent.unlock()?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn real_locked_duplicate_outlives_original_but_last_drop_releases_without_repair()
    -> anyhow::Result<()> {
        use std::os::unix::fs::OpenOptionsExt;
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("exclusion");
        let original = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        let duplicate = original.try_clone()?;
        let contender = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)?;
        original.try_lock()?;
        drop(original);
        observe_mechanical_fd(&duplicate, std::process::id())?;
        assert!(
            matches!(contender.try_lock(), Err(std::fs::TryLockError::WouldBlock)),
            "held duplicate still excludes a new OFD"
        );
        assert!(observe_mechanical_fd(&contender, std::process::id()).is_err());
        drop(duplicate);
        contender.try_lock()?;
        observe_mechanical_fd(&contender, std::process::id())?;
        contender.unlock()?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn real_replaced_name_and_wrong_expected_locker_cannot_describe_the_held_exclusion()
    -> anyhow::Result<()> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("exclusion");
        let held = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        held.try_lock()?;
        observe_mechanical_fd(&held, std::process::id())?;
        let wrong_expected_locker = std::process::id().checked_add(1).unwrap();
        assert!(observe_mechanical_fd(&held, wrong_expected_locker).is_err());
        std::fs::rename(&path, directory.path().join("old-exclusion"))?;
        let replacement = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        let old = held.metadata()?;
        let named = std::fs::metadata(&path)?;
        assert_ne!((old.dev(), old.ino()), (named.dev(), named.ino()));
        // fdinfo alone still describes the old locked OFD. It does not prove
        // a canonical pathname or a continuing native source/creator loan.
        observe_mechanical_fd(&held, std::process::id())?;
        assert!(observe_mechanical_fd(&replacement, std::process::id()).is_err());
        replacement.try_lock()?;
        observe_mechanical_fd(&replacement, std::process::id())?;
        held.unlock()?;
        replacement.unlock()?;
        Ok(())
    }
}
