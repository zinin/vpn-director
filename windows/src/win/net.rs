use std::ffi::c_void;
use std::mem;
use std::net::Ipv4Addr;
use std::ptr;

use windows_sys::Win32::Foundation::{HANDLE, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, FreeMibTable, GetIfEntry2, GetIpForwardTable2, GetIpInterfaceEntry,
    InitializeIpInterfaceEntry, NotifyRouteChange2, MIB_IF_ROW2, MIB_IPFORWARD_ROW2,
    MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::Networking::WinSock::AF_INET;

use crate::platform::{select_best_gateway, RouteCandidate};

struct MibTableGuard(*mut MIB_IPFORWARD_TABLE2);

impl Drop for MibTableGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                FreeMibTable(self.0 as *const c_void);
            }
        }
    }
}

pub fn default_ipv4_gateway() -> Option<Ipv4Addr> {
    let mut raw_table: *mut MIB_IPFORWARD_TABLE2 = ptr::null_mut();
    let err = unsafe { GetIpForwardTable2(AF_INET, &mut raw_table) };
    if err != NO_ERROR || raw_table.is_null() {
        return None;
    }
    let _guard = MibTableGuard(raw_table);

    let rows = unsafe {
        let count = (*raw_table).NumEntries as usize;
        let first = ptr::addr_of!((*raw_table).Table).cast::<MIB_IPFORWARD_ROW2>();
        std::slice::from_raw_parts(first, count)
    };

    let mut candidates = Vec::new();
    for row in rows {
        let (dest_family, next_family) = unsafe {
            (
                row.DestinationPrefix.Prefix.si_family,
                row.NextHop.si_family,
            )
        };
        if dest_family != AF_INET || next_family != AF_INET {
            continue;
        }
        let dest_addr = unsafe { row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr };
        let next_addr = unsafe { row.NextHop.Ipv4.sin_addr.S_un.S_addr };
        let dest = Ipv4Addr::from(dest_addr.to_ne_bytes());
        let next_hop = Ipv4Addr::from(next_addr.to_ne_bytes());
        let prefix_len = row.DestinationPrefix.PrefixLength;
        let is_loopback = row.Loopback != 0;

        // Avoid extra per-interface syscalls for non-default or loopback routes.
        if dest != Ipv4Addr::UNSPECIFIED
            || prefix_len != 0
            || next_hop == Ipv4Addr::UNSPECIFIED
            || is_loopback
        {
            continue;
        }

        let mut iface: MIB_IPINTERFACE_ROW = unsafe { mem::zeroed() };
        unsafe { InitializeIpInterfaceEntry(&mut iface) };
        iface.Family = AF_INET;
        iface.InterfaceLuid = row.InterfaceLuid;
        let (iface_metric, iface_connected) =
            if unsafe { GetIpInterfaceEntry(&mut iface) } == NO_ERROR {
                (u64::from(iface.Metric), iface.Connected != 0)
            } else {
                (0u64, true)
            };

        let mut if_row: MIB_IF_ROW2 = unsafe { mem::zeroed() };
        if_row.InterfaceLuid = row.InterfaceLuid;
        let is_up = if unsafe { GetIfEntry2(&mut if_row) } == NO_ERROR {
            if_row.OperStatus == IfOperStatusUp
        } else {
            iface_connected
        };

        candidates.push(RouteCandidate {
            dest,
            prefix_len,
            next_hop,
            effective_metric: u64::from(row.Metric).saturating_add(iface_metric),
            is_loopback,
            is_up,
        });
    }

    select_best_gateway(&candidates)
}

type RouteCallback = Box<dyn Fn() + Send + Sync>;

pub struct RouteWatcher {
    handle: HANDLE,
    ctx: *mut RouteCallback,
}

unsafe impl Send for RouteWatcher {}

unsafe extern "system" fn route_change_cb(
    caller_context: *const c_void,
    _row: *const MIB_IPFORWARD_ROW2,
    _notification_type: MIB_NOTIFICATION_TYPE,
) {
    if !caller_context.is_null() {
        let cb = &*(caller_context as *const RouteCallback);
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cb()));
    }
}

impl RouteWatcher {
    pub fn start(on_change: RouteCallback) -> Option<Self> {
        let ctx = Box::into_raw(Box::new(on_change));
        let mut handle: HANDLE = ptr::null_mut();
        let err = unsafe {
            NotifyRouteChange2(
                AF_INET,
                Some(route_change_cb),
                ctx as *const c_void,
                0,
                &mut handle,
            )
        };
        if err != NO_ERROR || handle.is_null() {
            unsafe {
                drop(Box::from_raw(ctx));
            }
            return None;
        }
        Some(Self { handle, ctx })
    }
}

impl Drop for RouteWatcher {
    fn drop(&mut self) {
        unsafe {
            if !self.handle.is_null() {
                CancelMibChangeNotify2(self.handle);
            }
            if !self.ctx.is_null() {
                drop(Box::from_raw(self.ctx));
            }
        }
    }
}
