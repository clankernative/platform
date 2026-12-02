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
}
