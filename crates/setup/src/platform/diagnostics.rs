// SPDX-License-Identifier: MIT
//! Read-only device checks for comparing two sides of a reconnect.
use super::{device_set, enumerate, read_filters, Result, SERVICE};
use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    CM_Get_DevNode_Status, CR_SUCCESS, DN_HAS_PROBLEM, DN_STARTED,
};

pub fn show_mouse_status() -> Result<()> {
    let all = device_set(false)?;
    let mut mice = enumerate(&all)?;
    if mice.is_empty() {
        println!("Windows has no matching USB-C Magic Mouse device nodes.");
        return Ok(());
    }
    // Match the install menu's order without printing Bluetooth identifiers.
    mice.sort_by_cached_key(|(_, id)| id.to_ascii_lowercase());
    let live = device_set(true)?;
    let present = enumerate(&live)?;
    for (index, (info, id)) in mice.iter().enumerate() {
        let configured = read_filters(&all, info).map(|entries| {
            entries
                .iter()
                .any(|name| name.eq_ignore_ascii_case(SERVICE))
        });
        let filter = match configured {
            Ok(true) => "configured",
            Ok(false) => "not configured",
            Err(_) => "could not read",
        };
        let node = present
            .iter()
            .find(|(_, instance)| instance.eq_ignore_ascii_case(id))
            .map(|(current, _)| current.DevInst);
        let state = device_status(node, query);
        println!("Mouse {}: {state}. Apple filter: {filter}.", index + 1);
    }
    println!("A started device still needs a physical input test to verify scrolling.");
    Ok(())
}

fn query(node: u32) -> (u32, u32, u32) {
    let (mut flags, mut problem) = (0, 0);
    // The handle comes from the current local device set, which stays alive here.
    let result = unsafe { CM_Get_DevNode_Status(&mut flags, &mut problem, node, 0) };
    (result, flags, problem)
}

fn device_status(node: Option<u32>, read: impl FnOnce(u32) -> (u32, u32, u32)) -> String {
    let Some(node) = node else {
        return "not currently present in Windows".into();
    };
    let (result, flags, problem) = read(node);
    if result != CR_SUCCESS {
        // A mouse can disappear between enumeration and this query.
        format!("status unavailable (CONFIGRET {result:#x})")
    } else if flags & DN_HAS_PROBLEM != 0 {
        format!("Device Manager problem code {problem}")
    } else if flags & DN_STARTED != 0 {
        "started in Windows".into()
    } else {
        "present in Windows but not started".into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_offline_mouse_does_not_query_an_old_device_handle() {
        let status = device_status(None, |_| panic!("no current device"));
        assert_eq!(status, "not currently present in Windows");
    }

    #[test]
    fn only_a_successful_query_can_report_a_started_device() {
        for (result, flags, expected) in [
            (CR_SUCCESS, DN_STARTED, "started in Windows"),
            (CR_SUCCESS, 0, "present in Windows but not started"),
            (
                CR_SUCCESS,
                DN_HAS_PROBLEM | DN_STARTED,
                "Device Manager problem code 10",
            ),
            (13, DN_STARTED, "status unavailable (CONFIGRET 0xd)"),
        ] {
            let status = device_status(Some(7), |node| {
                assert_eq!(node, 7);
                (result, flags, 10)
            });
            assert_eq!(status, expected);
        }
    }
}
