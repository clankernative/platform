//! Local error outcome DATA only, never remote absence, disposition or retry
//! permission. Retain only a closed category, not the original error or text.
use std::{fmt, io::ErrorKind};

const PREFIX: &str = "day2-backup: ";
const MAX_RECORD_BYTES: usize = 128;

const fn bounded(record: &'static str) -> &'static str {
    assert!(PREFIX.len() + record.len() < MAX_RECORD_BYTES);
    record
}

enum Category {
    NotFound,
    PermissionDenied,
    AlreadyExists,
    InvalidData,
    Interrupted,
    TimedOut,
    WouldBlock,
    Other,
}

impl Category {
    fn record(&self) -> &'static str {
        match self {
            Self::NotFound => {
                const {
                    bounded(
                        r#"{"format":1,"kind":"scheduled_backup_error","category":"io_not_found"}"#,
                    )
                }
            }
            Self::PermissionDenied => {
                const {
                    bounded(
                        r#"{"format":1,"kind":"scheduled_backup_error","category":"io_permission_denied"}"#,
                    )
                }
            }
            Self::AlreadyExists => {
                const {
                    bounded(
                        r#"{"format":1,"kind":"scheduled_backup_error","category":"io_already_exists"}"#,
                    )
                }
            }
            Self::InvalidData => {
                const {
                    bounded(
                        r#"{"format":1,"kind":"scheduled_backup_error","category":"io_invalid_data"}"#,
                    )
                }
            }
            Self::Interrupted => {
                const {
                    bounded(
                        r#"{"format":1,"kind":"scheduled_backup_error","category":"io_interrupted"}"#,
                    )
                }
            }
            Self::TimedOut => {
                const {
                    bounded(
                        r#"{"format":1,"kind":"scheduled_backup_error","category":"io_timed_out"}"#,
                    )
                }
            }
            Self::WouldBlock => {
                const {
                    bounded(
                        r#"{"format":1,"kind":"scheduled_backup_error","category":"io_would_block"}"#,
                    )
                }
            }
            Self::Other => {
                const { bounded(r#"{"format":1,"kind":"scheduled_backup_error","category":"other"}"#) }
            }
        }
    }
}

/// Fixed historical error DATA. No message, error object, path, code, source
/// chain or caller-selected string is retained or exposed.
pub struct ScheduledRefusalEvidence {
    category: Category,
}

impl fmt::Display for ScheduledRefusalEvidence {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.write_str(self.category.record())
    }
}

/// Observe the actual typed IO kind through anyhow's typed downcast only.
/// Never call chain/root_cause/source, Display or Debug, or classify text.
/// Unknown and unsupported kinds remain Other. The borrowed error is unchanged.
pub fn scheduled_refusal_evidence(error: &anyhow::Error) -> ScheduledRefusalEvidence {
    let category = match error
        .downcast_ref::<std::io::Error>()
        .map(std::io::Error::kind)
    {
        Some(ErrorKind::NotFound) => Category::NotFound,
        Some(ErrorKind::PermissionDenied) => Category::PermissionDenied,
        Some(ErrorKind::AlreadyExists) => Category::AlreadyExists,
        Some(ErrorKind::InvalidData) => Category::InvalidData,
        Some(ErrorKind::Interrupted) => Category::Interrupted,
        Some(ErrorKind::TimedOut) => Category::TimedOut,
        Some(ErrorKind::WouldBlock) => Category::WouldBlock,
        _ => Category::Other,
    };
    ScheduledRefusalEvidence { category }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;
    use serde::Deserialize;

    const PRIVATE: &str = "SYNTHETIC_REFUSAL_CANARY";

    struct Foreign(String);

    impl fmt::Display for Foreign {
        fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
            assert_eq!(self.0, PRIVATE);
            panic!("foreign Display must not run")
        }
    }

    impl fmt::Debug for Foreign {
        fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
            panic!("foreign Debug must not run")
        }
    }

    impl std::error::Error for Foreign {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            panic!("foreign source traversal must not run")
        }
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Record {
        format: u8,
        kind: String,
        category: String,
    }

    fn checked(error: &anyhow::Error, expected: &str) -> Result<()> {
        let record = scheduled_refusal_evidence(error).to_string();
        let line = format!("{PREFIX}{record}\n");
        assert!(line.len() <= MAX_RECORD_BYTES);
        assert_eq!(line.lines().count(), 1);
        assert!(!record.contains(PRIVATE));
        let parsed: Record = serde_json::from_str(&record)?;
        assert_eq!(parsed.format, 1);
        assert_eq!(parsed.kind, "scheduled_backup_error");
        assert_eq!(parsed.category, expected);
        let value: serde_json::Value = serde_json::from_str(&record)?;
        assert_eq!(value.as_object().unwrap().len(), 3);
        Ok(())
    }

    #[test]
    fn every_typed_category_has_the_exact_bounded_closed_record() -> Result<()> {
        for (kind, expected) in [
            (ErrorKind::NotFound, "io_not_found"),
            (ErrorKind::PermissionDenied, "io_permission_denied"),
            (ErrorKind::AlreadyExists, "io_already_exists"),
            (ErrorKind::InvalidData, "io_invalid_data"),
            (ErrorKind::Interrupted, "io_interrupted"),
            (ErrorKind::TimedOut, "io_timed_out"),
            (ErrorKind::WouldBlock, "io_would_block"),
            (ErrorKind::Other, "other"),
            (ErrorKind::Unsupported, "other"),
        ] {
            let error = anyhow::Error::new(std::io::Error::new(kind, Foreign(PRIVATE.into())))
                .context(PRIVATE);
            let address = std::ptr::from_ref(error.downcast_ref::<std::io::Error>().unwrap());
            checked(&error, expected)?;
            assert_eq!(
                std::ptr::from_ref(error.downcast_ref::<std::io::Error>().unwrap()),
                address
            );
        }
        Ok(())
    }

    #[test]
    fn arbitrary_errors_and_private_anyhow_context_never_format_or_walk_foreign_sources()
    -> Result<()> {
        for contextual in [false, true] {
            let error = anyhow::Error::new(Foreign(PRIVATE.into()));
            let error = if contextual {
                error.context(PRIVATE)
            } else {
                error
            };
            let original = std::ptr::from_ref(error.downcast_ref::<Foreign>().unwrap());
            checked(&error, "other")?;
            assert_eq!(
                std::ptr::from_ref(error.downcast_ref::<Foreign>().unwrap()),
                original
            );
        }
        checked(&anyhow::anyhow!(PRIVATE), "other")?;
        Ok(())
    }

    fn closed_binary_failure(binary: &str) -> bool {
        let Some((_, main)) = binary.split_once("fn main() -> ExitCode {") else {
            return false;
        };
        let main = main.split("#[cfg(test)]").next().unwrap();
        if main.matches("Err(error) => {").count() != 1 {
            return false;
        }
        let failure = main.split_once("Err(error) => {").unwrap().1;
        if failure.matches("\"day2-backup: {}\"").count() != 1 {
            return false;
        }
        let compact: String = failure.chars().filter(|c| !c.is_whitespace()).collect();
        compact
            == "eprintln!(\"day2-backup:{}\",backup::scheduled_refusal_evidence(&error));ExitCode::FAILURE}}}"
    }

    #[test]
    fn actual_binary_uses_the_closed_projection_once_and_keeps_failure_exit() {
        let binary = include_str!("../bin/day2-backup.rs");
        assert!(closed_binary_failure(binary));
        for (old, new) in [
            ("backup::scheduled_refusal_evidence(&error)", "&error"),
            (
                "Err(error) => {",
                "Err(error) => { eprintln!(\"{error:#}\");",
            ),
            ("ExitCode::FAILURE", "ExitCode::SUCCESS"),
            ("\"day2-backup: {}\"", "\"day2-backup:  {}\""),
        ] {
            let main = binary
                .split_once("fn main() -> ExitCode {")
                .unwrap()
                .1
                .split("#[cfg(test)]")
                .next()
                .unwrap();
            assert_eq!(main.matches(old).count(), 1);
            assert!(!closed_binary_failure(&binary.replacen(old, new, 1)));
        }
    }
}
