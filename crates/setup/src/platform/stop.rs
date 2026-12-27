// SPDX-License-Identifier: MIT
use super::{fail, Result};
use std::{io, time::Duration};
use windows_sys::Win32::{
    Foundation::{
        ERROR_INVALID_SERVICE_CONTROL, ERROR_SERVICE_CANNOT_ACCEPT_CTRL, ERROR_SERVICE_NOT_ACTIVE,
    },
    System::Services::{SERVICE_RUNNING, SERVICE_STOPPED, SERVICE_STOP_PENDING},
};

// Only an observed STOPPED state permits deleting the service and its file.
pub(super) fn ensure_stopped(
    mut query: impl FnMut() -> Result<u32>,
    stop: impl FnOnce() -> io::Result<()>,
    mut sleep: impl FnMut(Duration),
) -> Result<()> {
    let refusal = match query()? {
        SERVICE_STOPPED => return Ok(()),
        SERVICE_STOP_PENDING => None,
        SERVICE_RUNNING => stop().err(),
        _ => {
            return Err(fail(
                "Driver is changing state. Retry removal when it settles.",
            ))
        }
    };

    if let Some(error) = refusal {
        // Unloading can race the stop request after the last mouse detaches.
        let code = error.raw_os_error().map(|code| code as u32);
        let may_have_stopped = matches!(
            code,
            Some(
                ERROR_INVALID_SERVICE_CONTROL
                    | ERROR_SERVICE_CANNOT_ACCEPT_CTRL
                    | ERROR_SERVICE_NOT_ACTIVE
            )
        );
        let current = if may_have_stopped {
            Some(query()?)
        } else {
            None
        };
        if current == Some(SERVICE_STOPPED) {
            return Ok(());
        }
        if current != Some(SERVICE_STOP_PENDING) {
            if code == Some(ERROR_INVALID_SERVICE_CONTROL) {
                return Err(fail("Windows refused to unload the driver (1052). Setup kept the service and driver file. Keep the journal, restart Windows and retry Remove all from the same folder."));
            }
            return Err(fail(format!(
                "Could not unload driver: {error}. Restart and retry rollback."
            )));
        }
    }

    // A successful request can briefly leave the old RUNNING status visible.
    for attempt in 0..=20 {
        if attempt > 0 {
            sleep(Duration::from_millis(250));
        }
        if query()? == SERVICE_STOPPED {
            return Ok(());
        }
    }
    Err(fail(
        "Driver has not stopped. Keep the journal and retry Remove all after restarting Windows.",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stopped_or_stopping_driver_needs_no_more_controls() {
        for states in [
            vec![SERVICE_STOPPED],
            vec![SERVICE_STOP_PENDING, SERVICE_STOP_PENDING, SERVICE_STOPPED],
        ] {
            let mut states = states.into_iter();
            ensure_stopped(|| Ok(states.next().unwrap()), || panic!(), |_| {}).unwrap();
            assert!(states.next().is_none());
        }
    }

    #[test]
    fn waits_for_a_confirmed_stop_after_a_request() {
        let mut states = [
            SERVICE_RUNNING,
            SERVICE_RUNNING,
            SERVICE_STOP_PENDING,
            SERVICE_STOPPED,
        ]
        .into_iter();
        let mut waited = Duration::ZERO;
        ensure_stopped(|| Ok(states.next().unwrap()), || Ok(()), |d| waited += d).unwrap();
        assert_eq!(waited, Duration::from_millis(500));
        assert!(states.next().is_none());
    }

    #[test]
    fn refused_control_only_succeeds_if_the_driver_really_stops() {
        for code in [1052, 1061, 1062] {
            let stop = || Err(io::Error::from_raw_os_error(code));
            for next in [SERVICE_STOPPED, SERVICE_STOP_PENDING] {
                let mut states = [SERVICE_RUNNING, next, SERVICE_STOPPED].into_iter();
                ensure_stopped(|| Ok(states.next().unwrap()), stop, |_| panic!()).unwrap();
            }
            let error = ensure_stopped(|| Ok(SERVICE_RUNNING), stop, |_| panic!()).unwrap_err();
            if code == 1052 {
                for hint in ["1052", "journal", "restart Windows", "Remove all"] {
                    assert!(error.to_string().contains(hint));
                }
            }
        }
    }

    #[test]
    fn timeout_and_status_errors_preserve_the_installation() {
        let mut waited = Duration::ZERO;
        assert!(ensure_stopped(|| Ok(SERVICE_STOP_PENDING), || panic!(), |d| waited += d).is_err());
        assert_eq!(waited, Duration::from_secs(5));
        let mut states = [Ok(SERVICE_RUNNING), Err(fail("query failed"))].into_iter();
        assert!(ensure_stopped(|| states.next().unwrap(), || Ok(()), |_| panic!()).is_err());
        assert!(ensure_stopped(
            || Ok(SERVICE_RUNNING),
            || Err(io::Error::from_raw_os_error(5)),
            |_| panic!()
        )
        .is_err());
    }
}
