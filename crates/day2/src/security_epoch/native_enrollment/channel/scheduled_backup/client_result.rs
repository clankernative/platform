//! Settle already evaluated resource results only. No callback, native owner,
//! clock, transport, completion or authority can be produced by this helper.
use anyhow::Result;

pub(super) fn settle(
    requested: std::thread::Result<Result<()>>,
    socket: std::thread::Result<Result<()>>,
    self_root: std::thread::Result<Result<()>>,
    connection_root: std::thread::Result<Result<()>>,
    native_self: std::thread::Result<Result<()>>,
    clock: std::thread::Result<Result<()>>,
) -> Result<()> {
    settle_all([
        requested,
        socket,
        self_root,
        connection_root,
        native_self,
        clock,
    ])
}

pub(super) fn settle_offer(
    requested: std::thread::Result<Result<()>>,
    socket: std::thread::Result<Result<()>>,
    packet: std::thread::Result<Result<()>>,
    self_root: std::thread::Result<Result<()>>,
    connection_root: std::thread::Result<Result<()>>,
    native_self: std::thread::Result<Result<()>>,
    clock: std::thread::Result<Result<()>>,
) -> Result<()> {
    settle_all([
        requested,
        socket,
        packet,
        self_root,
        connection_root,
        native_self,
        clock,
    ])
}

// Only already-evaluated fixed callsite arrays enter this DATA helper. It
// cannot execute a callback, inspect a resource, or produce native authority.
fn settle_all<const N: usize>(results: [std::thread::Result<Result<()>>; N]) -> Result<()> {
    for result in results {
        match result {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(result) => result?,
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct Primary;
    impl std::fmt::Display for Primary {
        fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            panic!("foreign error must not be formatted")
        }
    }
    impl std::error::Error for Primary {}

    #[test]
    fn actual_offer_join_preserves_each_first_error_after_all_seven_results_exist() {
        for failed in 0..7 {
            let primary = anyhow::Error::new(Primary);
            let pointer = std::ptr::from_ref(primary.downcast_ref::<Primary>().unwrap());
            let mut results = [
                Ok(Ok(())),
                Ok(Ok(())),
                Ok(Ok(())),
                Ok(Ok(())),
                Ok(Ok(())),
                Ok(Ok(())),
                Ok(Ok(())),
            ];
            results[failed] = Ok(Err(primary));
            if failed < 6 {
                results[6] = Err(Box::new(7_usize) as Box<dyn std::any::Any + Send>);
            }
            let [
                requested,
                socket,
                packet,
                self_root,
                connection_root,
                native_self,
                clock,
            ] = results;
            let error = settle_offer(
                requested,
                socket,
                packet,
                self_root,
                connection_root,
                native_self,
                clock,
            )
            .unwrap_err();
            assert_eq!(
                std::ptr::from_ref(error.downcast_ref::<Primary>().unwrap()),
                pointer
            );
        }
        settle_offer(
            Ok(Ok(())),
            Ok(Ok(())),
            Ok(Ok(())),
            Ok(Ok(())),
            Ok(Ok(())),
            Ok(Ok(())),
            Ok(Ok(())),
        )
        .unwrap();
    }

    #[test]
    fn actual_offer_join_keeps_the_actual_first_unwind_without_post_promotion() {
        for failed in 0..7 {
            let marker = Box::new(failed);
            let pointer = std::ptr::from_ref(&*marker);
            let mut results = [
                Ok(Ok(())),
                Ok(Ok(())),
                Ok(Ok(())),
                Ok(Ok(())),
                Ok(Ok(())),
                Ok(Ok(())),
                Ok(Ok(())),
            ];
            results[failed] = Err(marker as Box<dyn std::any::Any + Send>);
            if failed < 6 {
                results[6] = Ok(Err(anyhow::Error::new(Primary)));
            }
            let [
                requested,
                socket,
                packet,
                self_root,
                connection_root,
                native_self,
                clock,
            ] = results;
            let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                settle_offer(
                    requested,
                    socket,
                    packet,
                    self_root,
                    connection_root,
                    native_self,
                    clock,
                )
            }))
            .unwrap_err();
            assert_eq!(
                std::ptr::from_ref(panic.downcast_ref::<usize>().unwrap()),
                pointer
            );
        }
    }

    #[test]
    fn actual_result_join_preserves_the_first_typed_error_without_formatting() {
        for failed in 0..6 {
            let primary = anyhow::Error::new(Primary);
            let pointer = std::ptr::from_ref(primary.downcast_ref::<Primary>().unwrap());
            let mut results = [
                Ok(Ok(())),
                Ok(Ok(())),
                Ok(Ok(())),
                Ok(Ok(())),
                Ok(Ok(())),
                Ok(Ok(())),
            ];
            results[failed] = Ok(Err(primary));
            if failed < 5 {
                results[5] = Ok(Err(anyhow::anyhow!("later_clock_post")));
            }
            let [
                requested,
                socket,
                self_root,
                connection_root,
                native_self,
                clock,
            ] = results;
            let error = settle(
                requested,
                socket,
                self_root,
                connection_root,
                native_self,
                clock,
            )
            .unwrap_err();
            assert_eq!(
                std::ptr::from_ref(error.downcast_ref::<Primary>().unwrap()),
                pointer
            );
        }
        settle(
            Ok(Ok(())),
            Ok(Ok(())),
            Ok(Ok(())),
            Ok(Ok(())),
            Ok(Ok(())),
            Ok(Ok(())),
        )
        .unwrap();
    }

    #[test]
    fn actual_result_join_preserves_the_first_unwind_and_does_not_promote_a_post() {
        for failed in 0..6 {
            let marker = Box::new(failed);
            let pointer = std::ptr::from_ref(&*marker);
            let mut results = [
                Ok(Ok(())),
                Ok(Ok(())),
                Ok(Ok(())),
                Ok(Ok(())),
                Ok(Ok(())),
                Ok(Ok(())),
            ];
            results[failed] = Err(marker as Box<dyn std::any::Any + Send>);
            if failed < 5 {
                results[5] = Ok(Err(anyhow::anyhow!("later_clock_post")));
            }
            let [
                requested,
                socket,
                self_root,
                connection_root,
                native_self,
                clock,
            ] = results;
            let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                settle(
                    requested,
                    socket,
                    self_root,
                    connection_root,
                    native_self,
                    clock,
                )
            }))
            .unwrap_err();
            assert_eq!(
                std::ptr::from_ref(panic.downcast_ref::<usize>().unwrap()),
                pointer
            );
        }
        let first = anyhow::Error::new(Primary);
        let error = settle(
            Ok(Err(first)),
            Err(Box::new(7_usize)),
            Ok(Ok(())),
            Ok(Ok(())),
            Ok(Ok(())),
            Ok(Ok(())),
        )
        .unwrap_err();
        assert!(error.downcast_ref::<Primary>().is_some());
    }

    #[test]
    fn partial_root_schedule_keeps_every_acquired_slot_until_independent_posts_and_preserves_primary()
     {
        use std::{cell::RefCell, rc::Rc};
        #[derive(Debug)]
        struct BoundaryPrimary(usize);
        impl std::fmt::Display for BoundaryPrimary {
            fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                panic!("do not format native errors")
            }
        }
        impl std::error::Error for BoundaryPrimary {}
        struct Held(usize, Rc<RefCell<Vec<usize>>>);
        impl Drop for Held {
            fn drop(&mut self) {
                self.1.borrow_mut().push(self.0);
            }
        }
        // Native ownership is NEVER constructed here. These marker resources
        // model policy, partial process+namespace (inert snapshot move at4),
        // selfPIDFD, socket and actual connectionPIDFD in production order.
        let acquisitions = [(1, 200), (2, 201), (3, 202), (5, 203), (6, 204), (7, 205)];
        for replay in 0..2 {
            for cut in 0..=8 {
                for unwind in [false, true] {
                    for failed_post in 0..=8 {
                        for post_panic in [false, true] {
                            let trace = Rc::new(RefCell::new(Vec::new()));
                            let expected = acquisitions
                                .iter()
                                .filter(|(step, _)| *step <= cut)
                                .map(|(_, id)| *id)
                                .collect::<Vec<_>>();
                            // Drive acquisition independently of the oracle's
                            // cut table; do not allocate from expected output.
                            let mut held = Vec::new();
                            for step in 1..=cut.min(7) {
                                let id = match step {
                                    1 => Some(200), // policy
                                    2 => Some(201), // process
                                    3 => Some(202), // namespace
                                    4 => None,      // inert same-owner snapshot move
                                    5 => Some(203), // self PIDFD
                                    6 => Some(204), // socket
                                    7 => Some(205), // connection PIDFD
                                    _ => unreachable!("closed model step"),
                                };
                                if let Some(id) = id {
                                    held.push(Held(id, Rc::clone(&trace)));
                                }
                            }
                            assert_eq!(
                                held.iter().map(|held| held.0).collect::<Vec<_>>(),
                                expected
                            );
                            let value = BoundaryPrimary(replay * 100 + cut);
                            let error = anyhow::Error::new(value);
                            let error_pointer = std::ptr::from_ref(
                                error.downcast_ref::<BoundaryPrimary>().unwrap(),
                            );
                            let panic = Box::new(BoundaryPrimary(replay * 100 + cut));
                            let panic_pointer = std::ptr::from_ref(&*panic);
                            let requested: std::thread::Result<Result<()>> = if unwind {
                                Err(panic as Box<dyn std::any::Any + Send>)
                            } else {
                                Ok(Err(error))
                            };
                            let post = |index: usize| {
                                trace.borrow_mut().push(20 + index);
                                std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                                    || -> Result<()> {
                                        if index == failed_post {
                                            if post_panic {
                                                std::panic::panic_any(index);
                                            }
                                            anyhow::bail!("secondary_post");
                                        }
                                        Ok(())
                                    },
                                ))
                            };
                            let socket = post(0);
                            let self_root = post(1);
                            let connection = post(2);
                            let policy = post(3);
                            let process = post(4);
                            let namespace = post(5);
                            let original = post(6);
                            let native =
                                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                    settle_all([policy, process, namespace, original])
                                }));
                            let clock = post(7);
                            let actual =
                                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                    settle(requested, socket, self_root, connection, native, clock)
                                }));
                            if unwind {
                                let primary = actual.unwrap_err();
                                let actual = primary.downcast_ref::<BoundaryPrimary>().unwrap();
                                assert_eq!(std::ptr::from_ref(actual), panic_pointer);
                                assert_eq!(actual.0, replay * 100 + cut);
                            } else {
                                let primary = actual.unwrap().unwrap_err();
                                let actual = primary.downcast_ref::<BoundaryPrimary>().unwrap();
                                assert_eq!(std::ptr::from_ref(actual), error_pointer);
                                assert_eq!(actual.0, replay * 100 + cut);
                            }
                            assert_eq!(*trace.borrow(), (20..28).collect::<Vec<_>>());
                            drop(held);
                            trace.borrow_mut().push(300);
                            let admitted = |events: &[usize]| {
                                let Some(boundary) = events.iter().position(|id| *id == 27) else {
                                    return false;
                                };
                                let Some(export) = events.iter().position(|id| *id == 300) else {
                                    return false;
                                };
                                let mut dropped = events
                                    .iter()
                                    .enumerate()
                                    .filter(|(_, id)| (200..300).contains(*id))
                                    .map(|(at, id)| (at, *id))
                                    .collect::<Vec<_>>();
                                if dropped
                                    .iter()
                                    .any(|(at, _)| *at <= boundary || *at >= export)
                                {
                                    return false;
                                }
                                dropped.sort_by_key(|(_, id)| *id);
                                dropped.iter().map(|(_, id)| *id).collect::<Vec<_>>() == expected
                            };
                            let trace = trace.borrow();
                            assert!(admitted(&trace));
                            if let Some(first) = expected.first() {
                                let omitted = trace
                                    .iter()
                                    .copied()
                                    .filter(|id| id != first)
                                    .collect::<Vec<_>>();
                                assert!(
                                    !admitted(&omitted),
                                    "omission before automatic field Drop"
                                );
                                let mut early = omitted.clone();
                                let last = early.iter().position(|id| *id == 27).unwrap();
                                early.insert(last, *first);
                                assert!(!admitted(&early), "disposal before actual final post");
                                let mut late = omitted;
                                late.push(*first);
                                assert!(!admitted(&late), "disposal after exporter");
                                let mut duplicate = trace.to_vec();
                                let export = duplicate.iter().position(|id| *id == 300).unwrap();
                                duplicate.insert(export, *first);
                                assert!(!admitted(&duplicate), "duplicate or lost owner");
                            }
                        }
                    }
                }
            }
        }
    }
}
