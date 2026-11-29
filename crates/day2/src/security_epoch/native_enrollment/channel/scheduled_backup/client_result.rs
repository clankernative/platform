//! Settle already evaluated resource results only. No callback, native owner,
//! clock, transport, completion or authority can be produced by this helper.
use anyhow::Result;

pub(super) fn settle(
    requested: std::thread::Result<Result<()>>,
    socket: std::thread::Result<Result<()>>,
    clock: std::thread::Result<Result<()>>,
) -> Result<()> {
    for result in [requested, socket, clock] {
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
    fn actual_result_join_preserves_the_first_typed_error_without_formatting() {
        for failed in 0..3 {
            let primary = anyhow::Error::new(Primary);
            let pointer = std::ptr::from_ref(primary.downcast_ref::<Primary>().unwrap());
            let mut results = [Ok(Ok(())), Ok(Ok(())), Ok(Ok(()))];
            results[failed] = Ok(Err(primary));
            if failed < 2 {
                results[2] = Ok(Err(anyhow::anyhow!("later_clock_post")));
            }
            let [requested, socket, clock] = results;
            let error = settle(requested, socket, clock).unwrap_err();
            assert_eq!(
                std::ptr::from_ref(error.downcast_ref::<Primary>().unwrap()),
                pointer
            );
        }
        settle(Ok(Ok(())), Ok(Ok(())), Ok(Ok(()))).unwrap();
    }

    #[test]
    fn actual_result_join_preserves_the_first_unwind_and_does_not_promote_a_post() {
        for failed in 0..3 {
            let marker = Box::new(failed);
            let pointer = std::ptr::from_ref(&*marker);
            let mut results = [Ok(Ok(())), Ok(Ok(())), Ok(Ok(()))];
            results[failed] = Err(marker as Box<dyn std::any::Any + Send>);
            if failed < 2 {
                results[2] = Ok(Err(anyhow::anyhow!("later_clock_post")));
            }
            let [requested, socket, clock] = results;
            let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                settle(requested, socket, clock)
            }))
            .unwrap_err();
            assert_eq!(
                std::ptr::from_ref(panic.downcast_ref::<usize>().unwrap()),
                pointer
            );
        }
        let first = anyhow::Error::new(Primary);
        let error = settle(Ok(Err(first)), Err(Box::new(7_usize)), Ok(Ok(()))).unwrap_err();
        assert!(error.downcast_ref::<Primary>().is_some());
    }
}
