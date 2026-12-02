//! Fixed two-endpoint scheduling DATA, never a role or request original.

use anyhow::{Result, ensure};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Purpose {
    Enrollment,
    Courier,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum LoopControl {
    Continue,
    Stop,
}

/// Loop control and first-primary error are independent DATA. A request error
/// alone does not close the issuer; setup/parent/health/export failure does.
/// No native owner, clock, callback or accepting result is supplied here.
pub(super) fn finish_request(
    control: LoopControl,
    primary: Result<()>,
    exported: Result<()>,
) -> Result<()> {
    if control == LoopControl::Stop || exported.is_err() {
        super::issuer_costs::preserve_error(primary, exported)?;
        anyhow::bail!("native_issuer_fatal_without_error");
    }
    Ok(())
}

pub(super) fn select_ready(
    enrollment: bool,
    courier: bool,
    preferred: Purpose,
) -> Result<(Purpose, Purpose)> {
    ensure!(enrollment || courier, "native_issuer_no_ready_listener");
    let selected = match (enrollment, courier) {
        (true, true) => preferred,
        (true, false) => Purpose::Enrollment,
        (false, true) => Purpose::Courier,
        (false, false) => unreachable!(),
    };
    let next = match selected {
        Purpose::Enrollment => Purpose::Courier,
        Purpose::Courier => Purpose::Enrollment,
    };
    Ok((selected, next))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct Cause(std::sync::Arc<()>);
    impl std::fmt::Display for Cause {
        fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            panic!("foreign error text must not be formatted");
        }
    }
    impl std::error::Error for Cause {}

    #[test]
    fn fatality_never_disappears_behind_an_earlier_request_error_and_primary_is_preserved() {
        for stop in [false, true] {
            for request_error in [false, true] {
                for export_error in [false, true] {
                    let first = std::sync::Arc::new(());
                    let second = std::sync::Arc::new(());
                    let request = if request_error {
                        Err(anyhow::Error::new(Cause(first.clone())))
                    } else {
                        Ok(())
                    };
                    let export = if export_error {
                        Err(anyhow::Error::new(Cause(second.clone())))
                    } else {
                        Ok(())
                    };
                    let result = finish_request(
                        if stop {
                            LoopControl::Stop
                        } else {
                            LoopControl::Continue
                        },
                        request,
                        export,
                    );
                    let must_stop = stop || export_error;
                    assert_eq!(result.is_err(), must_stop);
                    if must_stop && (request_error || export_error) {
                        let error = match result {
                            Err(error) => error,
                            Ok(()) => unreachable!(),
                        };
                        let actual = &error
                            .downcast_ref::<Cause>()
                            .expect("original typed cause")
                            .0;
                        assert!(std::sync::Arc::ptr_eq(
                            actual,
                            if request_error { &first } else { &second }
                        ));
                    }
                }
            }
        }
    }

    #[test]
    fn continuous_two_way_readiness_has_a_one_selection_starvation_bound() -> Result<()> {
        for initial in [Purpose::Enrollment, Purpose::Courier] {
            let mut preferred = initial;
            let mut observed = Vec::new();
            for _ in 0..32 {
                let (selected, next) = select_ready(true, true, preferred)?;
                observed.push(selected);
                preferred = next;
            }
            for (index, selected) in observed.iter().enumerate() {
                let expected = match (initial, index % 2) {
                    (Purpose::Enrollment, 0) | (Purpose::Courier, 1) => Purpose::Enrollment,
                    _ => Purpose::Courier,
                };
                assert_eq!(*selected, expected);
            }
        }
        Ok(())
    }

    #[test]
    fn generated_readiness_histories_replay_twice_against_independent_index_oracle() -> Result<()> {
        for seed in 0..64u64 {
            let mut state = seed.wrapping_add(1);
            let mut history = Vec::new();
            for _ in 0..128 {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                history.push((state >> 32) as usize & 3);
            }
            let mut replays = Vec::new();
            for _ in 0..2 {
                let mut preferred = Purpose::Enrollment;
                let mut oracle_next = 0usize;
                let mut trace = Vec::new();
                for ready in &history {
                    let observed = select_ready(ready & 1 != 0, ready & 2 != 0, preferred);
                    if *ready == 0 {
                        assert!(observed.is_err());
                        trace.push(None);
                        continue;
                    }
                    let index = if *ready == 3 {
                        oracle_next
                    } else {
                        ready.trailing_zeros() as usize
                    };
                    let (selected, next) = observed?;
                    assert_eq!(selected, [Purpose::Enrollment, Purpose::Courier][index]);
                    oracle_next = 1 - index;
                    preferred = next;
                    trace.push(Some(selected));
                }
                replays.push(trace);
            }
            assert_eq!(replays[0], replays[1]);
        }
        Ok(())
    }

    #[test]
    fn partial_setup_and_before_failure_histories_keep_every_post_before_disposal_and_never_rearm()
    {
        use std::{cell::RefCell, rc::Rc};
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        enum Mark {
            Ok,
            Error(u8),
            Panic(u8),
        }
        struct Held(Rc<RefCell<Vec<usize>>>, usize);
        impl Drop for Held {
            fn drop(&mut self) {
                self.0.borrow_mut().push(self.1);
            }
        }
        // Cuts: wait; original; raw File; shared File; ParentBefore; serve.
        // These are DATA-only custody models, never substitute kernel owners.
        for replay in 0..2 {
            for cut in 0..6 {
                for kind in 1..=2 {
                    for failed_post in 0..=13 {
                        for health in 0..=2 {
                            let trace = Rc::new(RefCell::new(Vec::new()));
                            let held = (0..[0, 1, 2, 2, 3, 3][cut])
                                .map(|i| Held(Rc::clone(&trace), 200 + i))
                                .collect::<Vec<_>>();
                            let event = |id: usize, failure: u8| {
                                trace.borrow_mut().push(id);
                                std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                                    || -> Result<()> {
                                        match failure {
                                            1 => Err(std::io::Error::from_raw_os_error(
                                                id as i32 + 1,
                                            )
                                            .into()),
                                            2 => std::panic::panic_any(id as u8),
                                            _ => Ok(()),
                                        }
                                    },
                                ))
                            };
                            let requested = event(cut, kind);
                            let posted = (0..13)
                                .map(|post| {
                                    event(20 + post, if post == failed_post { kind } else { 0 })
                                })
                                .collect::<Vec<_>>();
                            let posted: [std::thread::Result<Result<()>>; 13] =
                                posted.try_into().unwrap_or_else(|_| unreachable!());
                            let posts =
                                crate::security_epoch::bootstrap::settle_scheduled_backup_posts(
                                    posted,
                                );
                            let checked = if cut == 5 {
                                event(40, health)
                            } else {
                                Ok(Ok(()))
                            };
                            let fatal = cut < 5 || !matches!(&checked, Ok(Ok(())));
                            let settled =
                                crate::security_epoch::bootstrap::settle_scheduled_backup_posts([
                                    requested, posts, checked,
                                ]);
                            drop(held);
                            trace.borrow_mut().push(300); // DATA exporter after whole disposal.
                            let result =
                                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                    let primary = match settled {
                                        Err(panic) => std::panic::resume_unwind(panic),
                                        Ok(value) => value,
                                    };
                                    finish_request(
                                        if fatal {
                                            LoopControl::Stop
                                        } else {
                                            LoopControl::Continue
                                        },
                                        primary,
                                        Ok(()),
                                    )
                                }));
                            let observed = match result {
                                Ok(Ok(())) => Mark::Ok,
                                Ok(Err(error)) => Mark::Error(
                                    (error
                                        .downcast_ref::<std::io::Error>()
                                        .expect("same original primary")
                                        .raw_os_error()
                                        .unwrap()
                                        - 1) as u8,
                                ),
                                Err(panic) => Mark::Panic(*panic.downcast::<u8>().unwrap()),
                            };
                            let expected = if kind == 2 {
                                Mark::Panic(cut as u8)
                            } else if fatal {
                                Mark::Error(cut as u8)
                            } else {
                                Mark::Ok
                            };
                            assert_eq!(observed, expected, "replay {replay}, cut {cut}");
                            let trace = trace.borrow();
                            assert_eq!(&trace[1..14], &(20..33).collect::<Vec<_>>());
                            assert_eq!(
                                trace.iter().filter(|id| **id == 40).count(),
                                usize::from(cut == 5)
                            );
                            let last_post = if cut == 5 { 40 } else { 32 };
                            let boundary = trace.iter().position(|id| *id == last_post).unwrap();
                            assert!(
                                trace
                                    .iter()
                                    .enumerate()
                                    .all(|(at, id)| !(200..300).contains(id) || at > boundary)
                            );
                            assert_eq!(trace.last(), Some(&300));
                            let expected_held = [0, 1, 2, 2, 3, 3][cut];
                            let admitted = |events: &[usize]| {
                                let Some(boundary) = events.iter().position(|id| *id == last_post)
                                else {
                                    return false;
                                };
                                let Some(export) = events.iter().position(|id| *id == 300) else {
                                    return false;
                                };
                                let mut disposed = events
                                    .iter()
                                    .enumerate()
                                    .filter(|(_, id)| (200..300).contains(*id))
                                    .map(|(at, id)| (at, *id))
                                    .collect::<Vec<_>>();
                                if disposed
                                    .iter()
                                    .any(|(at, _)| *at <= boundary || *at >= export)
                                {
                                    return false;
                                }
                                disposed.sort_by_key(|(_, id)| *id);
                                disposed.iter().map(|(_, id)| *id).collect::<Vec<_>>()
                                    == (200..200 + expected_held).collect::<Vec<_>>()
                            };
                            assert!(admitted(&trace));
                            if expected_held > 0 {
                                let mut early = trace
                                    .iter()
                                    .copied()
                                    .filter(|id| *id != 200)
                                    .collect::<Vec<_>>();
                                let last = early.iter().position(|id| *id == last_post).unwrap();
                                early.insert(last, 200);
                                assert!(
                                    !admitted(&early),
                                    "disposal before the actual final post must fail"
                                );
                                let omitted = trace
                                    .iter()
                                    .copied()
                                    .filter(|id| !(200..300).contains(id))
                                    .collect::<Vec<_>>();
                                assert!(
                                    !admitted(&omitted),
                                    "missing explicit disposal must fail before automatic Drop"
                                );
                                let mut delayed = omitted;
                                delayed.extend(200..200 + expected_held);
                                assert!(!admitted(&delayed), "disposal after exporter must fail");
                            }
                        }
                    }
                }
            }
        }
    }
}
