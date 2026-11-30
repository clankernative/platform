//! Settle already evaluated resource results only. No callback, native owner,
//! clock, transport, completion or authority can be produced by this helper.
use anyhow::Result;

pub(super) fn settle(
    requested: std::thread::Result<Result<()>>,
    socket: std::thread::Result<Result<()>>,
    self_root: std::thread::Result<Result<()>>,
    connection_root: std::thread::Result<Result<()>>,
    clock: std::thread::Result<Result<()>>,
) -> Result<()> {
    settle_all([requested, socket, self_root, connection_root, clock])
}

pub(super) fn settle_offer(
    requested: std::thread::Result<Result<()>>,
    socket: std::thread::Result<Result<()>>,
    packet: std::thread::Result<Result<()>>,
    self_root: std::thread::Result<Result<()>>,
    connection_root: std::thread::Result<Result<()>>,
    clock: std::thread::Result<Result<()>>,
) -> Result<()> {
    settle_all([requested, socket, packet, self_root, connection_root, clock])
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
    fn actual_offer_join_preserves_each_first_error_after_all_six_results_exist() {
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
                results[5] = Err(Box::new(7_usize) as Box<dyn std::any::Any + Send>);
            }
            let [requested, socket, packet, self_root, connection_root, clock] = results;
            let error = settle_offer(requested, socket, packet, self_root, connection_root, clock)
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
        )
        .unwrap();
    }

    #[test]
    fn actual_offer_join_keeps_the_actual_first_unwind_without_post_promotion() {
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
                results[5] = Ok(Err(anyhow::Error::new(Primary)));
            }
            let [requested, socket, packet, self_root, connection_root, clock] = results;
            let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                settle_offer(requested, socket, packet, self_root, connection_root, clock)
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
        for failed in 0..5 {
            let primary = anyhow::Error::new(Primary);
            let pointer = std::ptr::from_ref(primary.downcast_ref::<Primary>().unwrap());
            let mut results = [Ok(Ok(())), Ok(Ok(())), Ok(Ok(())), Ok(Ok(())), Ok(Ok(()))];
            results[failed] = Ok(Err(primary));
            if failed < 4 {
                results[4] = Ok(Err(anyhow::anyhow!("later_clock_post")));
            }
            let [requested, socket, self_root, connection_root, clock] = results;
            let error = settle(requested, socket, self_root, connection_root, clock).unwrap_err();
            assert_eq!(
                std::ptr::from_ref(error.downcast_ref::<Primary>().unwrap()),
                pointer
            );
        }
        settle(Ok(Ok(())), Ok(Ok(())), Ok(Ok(())), Ok(Ok(())), Ok(Ok(()))).unwrap();
    }

    #[test]
    fn actual_result_join_preserves_the_first_unwind_and_does_not_promote_a_post() {
        for failed in 0..5 {
            let marker = Box::new(failed);
            let pointer = std::ptr::from_ref(&*marker);
            let mut results = [Ok(Ok(())), Ok(Ok(())), Ok(Ok(())), Ok(Ok(())), Ok(Ok(()))];
            results[failed] = Err(marker as Box<dyn std::any::Any + Send>);
            if failed < 4 {
                results[4] = Ok(Err(anyhow::anyhow!("later_clock_post")));
            }
            let [requested, socket, self_root, connection_root, clock] = results;
            let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                settle(requested, socket, self_root, connection_root, clock)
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
        )
        .unwrap_err();
        assert!(error.downcast_ref::<Primary>().is_some());
    }

    #[test]
    fn partial_root_schedule_keeps_every_acquired_slot_until_independent_posts_and_preserves_primary()
     {
        use std::{cell::RefCell, rc::Rc};
        struct Held(&'static str, Rc<RefCell<Vec<String>>>);
        impl Drop for Held {
            fn drop(&mut self) {
                self.1.borrow_mut().push(format!("drop:{}", self.0));
            }
        }
        // This independent table describes DATA-only cuts, never a real Job,
        // descriptor, native owner or clock. The real source controls bind the
        // actual slot-install/post order; the production settlement runs here.
        let expected_slots: [&[&str]; 6] = [
            &[],
            &["socket"],
            &["socket", "self"],
            &["socket", "self"],
            &["socket", "self", "connection"],
            &["socket", "self", "connection"],
        ];
        for (cut, expected) in expected_slots.into_iter().enumerate() {
            for panic_primary in [false, true] {
                for failed_post in 0..5 {
                    let trace = Rc::new(RefCell::new(Vec::new()));
                    let mut held = Vec::new();
                    let requested =
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<()> {
                            for (step, slot) in [(1, "socket"), (2, "self"), (4, "connection")] {
                                if step > cut {
                                    break;
                                }
                                held.push(Held(slot, Rc::clone(&trace)));
                                trace.borrow_mut().push(format!("install:{slot}"));
                            }
                            if panic_primary {
                                std::panic::panic_any(Primary);
                            }
                            Err(anyhow::Error::new(Primary))
                        }));
                    assert_eq!(held.iter().map(|r| r.0).collect::<Vec<_>>(), expected);
                    let post = |index, name| -> std::thread::Result<Result<()>> {
                        trace.borrow_mut().push(format!("post:{name}"));
                        assert!(!trace.borrow().iter().any(|e| e.starts_with("drop:")));
                        if index == failed_post {
                            Ok(Err(anyhow::anyhow!("secondary_post")))
                        } else {
                            Ok(Ok(()))
                        }
                    };
                    let socket = post(0, "socket");
                    let self_root = post(1, "self");
                    let connection_root = post(2, "connection");
                    let clock = post(3, "clock");
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        settle(requested, socket, self_root, connection_root, clock)
                    }));
                    if panic_primary {
                        assert!(result.unwrap_err().is::<Primary>());
                    } else {
                        assert!(result.unwrap().unwrap_err().is::<Primary>());
                    }
                    drop(held);
                    let actual = trace.borrow();
                    let mut oracle = expected
                        .iter()
                        .map(|name| format!("install:{name}"))
                        .collect::<Vec<_>>();
                    oracle.extend(
                        ["post:socket", "post:self", "post:connection", "post:clock"]
                            .map(str::to_owned),
                    );
                    oracle.extend(expected.iter().map(|name| format!("drop:{name}")));
                    assert_eq!(*actual, oracle);
                }
            }
        }
    }
}
