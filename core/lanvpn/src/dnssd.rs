//! Interface-scoped DNS resolution on Apple platforms via `<dns_sd.h>` (`libsystem_dnssd`).
//!
//! When an iPhone/iPad gateway is connected to a Wi-Fi LAN or peer hotspot without internet while
//! delegating traffic over cellular (`pdp_ip*`), unscoped `getaddrinfo` queries the Wi-Fi DHCP DNS
//! server instead of cellular DNS. `DNSServiceGetAddrInfo` accepts an explicit `interfaceIndex` so
//! queries go strictly through the uplink interface's DNS servers (including carrier DNS64).

use std::net::IpAddr;
use std::time::Duration;

use crate::dns::{LookupError, RawRecord};

#[cfg(any(target_os = "ios", target_os = "macos", target_os = "tvos"))]
mod imp {
    use std::ffi::{CString, c_char, c_int, c_void};
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::time::{Duration, Instant};

    use crate::dns::{LookupError, RawRecord};

    enum DNSServiceRefOpaque {}
    type DNSServiceRef = *mut DNSServiceRefOpaque;
    type DNSServiceFlags = u32;
    type DNSServiceProtocol = u32;
    type DNSServiceErrorType = i32;

    const K_DNS_SERVICE_ERR_NO_ERROR: DNSServiceErrorType = 0;
    const K_DNS_SERVICE_ERR_NO_SUCH_NAME: DNSServiceErrorType = -65538;
    const K_DNS_SERVICE_ERR_NO_SUCH_RECORD: DNSServiceErrorType = -65554;

    const K_DNS_SERVICE_FLAGS_MORE_COMING: DNSServiceFlags = 0x1;
    const K_DNS_SERVICE_FLAGS_ADD: DNSServiceFlags = 0x2;

    const K_DNS_SERVICE_PROTOCOL_IPV4: DNSServiceProtocol = 0x01;
    const K_DNS_SERVICE_PROTOCOL_IPV6: DNSServiceProtocol = 0x02;

    type DNSServiceGetAddrInfoReply = Option<
        unsafe extern "C" fn(
            sd_ref: DNSServiceRef,
            flags: DNSServiceFlags,
            interface_index: u32,
            error_code: DNSServiceErrorType,
            hostname: *const c_char,
            address: *const libc::sockaddr,
            ttl: u32,
            context: *mut c_void,
        ),
    >;

    unsafe extern "C" {
        fn DNSServiceGetAddrInfo(
            sd_ref: *mut DNSServiceRef,
            flags: DNSServiceFlags,
            interface_index: u32,
            protocol: DNSServiceProtocol,
            hostname: *const c_char,
            call_back: DNSServiceGetAddrInfoReply,
            context: *mut c_void,
        ) -> DNSServiceErrorType;

        fn DNSServiceRefSockFD(sd_ref: DNSServiceRef) -> c_int;
        fn DNSServiceProcessResult(sd_ref: DNSServiceRef) -> DNSServiceErrorType;
        fn DNSServiceRefDeallocate(sd_ref: DNSServiceRef);
    }

    #[derive(Default)]
    struct LookupState {
        addrs: Vec<IpAddr>,
        nxdomain: bool,
        nodata: bool,
        failed: bool,
        done: bool,
    }

    struct SdGuard(DNSServiceRef);

    impl Drop for SdGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was initialized by a successful `DNSServiceGetAddrInfo` call.
                unsafe {
                    DNSServiceRefDeallocate(self.0);
                }
            }
        }
    }

    unsafe extern "C" fn on_addr_info(
        _sd_ref: DNSServiceRef,
        flags: DNSServiceFlags,
        _interface_index: u32,
        error_code: DNSServiceErrorType,
        _hostname: *const c_char,
        address: *const libc::sockaddr,
        _ttl: u32,
        context: *mut c_void,
    ) {
        let _ = std::panic::catch_unwind(|| {
            if context.is_null() {
                return;
            }
            // SAFETY: `context` points to `LookupState` on the stack of `lookup_on_interface`,
            // which outlives `SdGuard` (`DNSServiceProcessResult` only runs inside that stack frame).
            let state = unsafe { &mut *(context as *mut LookupState) };
            match error_code {
                K_DNS_SERVICE_ERR_NO_ERROR => {
                    if (flags & K_DNS_SERVICE_FLAGS_ADD) != 0 && !address.is_null() {
                        // SAFETY: `mDNSResponder` passes a valid `sockaddr_in` or `sockaddr_in6`.
                        unsafe {
                            match (*address).sa_family as i32 {
                                libc::AF_INET => {
                                    let sin = &*(address as *const libc::sockaddr_in);
                                    state.addrs.push(IpAddr::V4(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr))));
                                }
                                libc::AF_INET6 => {
                                    let sin6 = &*(address as *const libc::sockaddr_in6);
                                    state.addrs.push(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)));
                                }
                                _ => {}
                            }
                        }
                    }
                    if (flags & K_DNS_SERVICE_FLAGS_MORE_COMING) == 0 {
                        state.done = true;
                    }
                }
                K_DNS_SERVICE_ERR_NO_SUCH_NAME => {
                    state.nxdomain = true;
                    state.done = true;
                }
                K_DNS_SERVICE_ERR_NO_SUCH_RECORD => {
                    state.nodata = true;
                    if (flags & K_DNS_SERVICE_FLAGS_MORE_COMING) == 0 {
                        state.done = true;
                    }
                }
                _ => {
                    state.failed = true;
                    state.done = true;
                }
            }
        });
    }

    pub fn lookup_on_interface(
        name: &str,
        iface_name: &str,
        want_v6: bool,
        timeout: Duration,
    ) -> Result<Vec<IpAddr>, LookupError> {
        let c_name = CString::new(name).map_err(|_| LookupError::NxDomain)?;
        let c_iface = CString::new(iface_name).map_err(|_| LookupError::Failed)?;
        // SAFETY: valid NUL-terminated interface name.
        let iface_index = unsafe { libc::if_nametoindex(c_iface.as_ptr()) };
        if iface_index == 0 {
            return Err(LookupError::Failed);
        }

        let protocol = if want_v6 { K_DNS_SERVICE_PROTOCOL_IPV6 } else { K_DNS_SERVICE_PROTOCOL_IPV4 };
        // `state` MUST be declared before `_guard` so `_guard` drops (deallocating `sd_ref`) first.
        let mut state = LookupState::default();
        let mut sd_ref: DNSServiceRef = std::ptr::null_mut();

        // SAFETY: valid C strings, callback, and stack pointer outliving `sd_ref`.
        let err = unsafe {
            DNSServiceGetAddrInfo(
                &mut sd_ref,
                0,
                iface_index,
                protocol,
                c_name.as_ptr(),
                Some(on_addr_info),
                (&mut state as *mut LookupState).cast::<c_void>(),
            )
        };
        if err != K_DNS_SERVICE_ERR_NO_ERROR || sd_ref.is_null() {
            return Err(LookupError::Failed);
        }
        let _guard = SdGuard(sd_ref);

        // SAFETY: `sd_ref` is valid for the lifetime of `_guard`.
        let fd = unsafe { DNSServiceRefSockFD(sd_ref) };
        if fd < 0 {
            return Err(LookupError::Failed);
        }

        let deadline = Instant::now() + timeout;
        while !state.done {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let rem_ms = deadline.duration_since(now).as_millis().clamp(1, i32::MAX as u128) as c_int;
            let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
            // SAFETY: single valid `pollfd` on stack.
            let rc = unsafe { libc::poll(&mut pfd, 1, rem_ms) };
            if rc < 0 {
                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                state.failed = true;
                break;
            }
            if rc == 0 {
                break;
            }
            if (pfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
                // SAFETY: `sd_ref` is valid and readable; invokes `on_addr_info` synchronously.
                let proc_err = unsafe { DNSServiceProcessResult(sd_ref) };
                if proc_err != K_DNS_SERVICE_ERR_NO_ERROR {
                    state.failed = true;
                    break;
                }
            }
        }

        if !state.addrs.is_empty() {
            state.addrs.dedup();
            return Ok(state.addrs);
        }
        if state.nxdomain {
            return Err(LookupError::NxDomain);
        }
        if state.nodata {
            return Ok(Vec::new());
        }
        Err(LookupError::Failed)
    }

    type DNSServiceQueryRecordReply = Option<
        unsafe extern "C" fn(
            sd_ref: DNSServiceRef,
            flags: DNSServiceFlags,
            interface_index: u32,
            error_code: DNSServiceErrorType,
            fullname: *const c_char,
            rrtype: u16,
            rrclass: u16,
            rdlen: u16,
            rdata: *const c_void,
            ttl: u32,
            context: *mut c_void,
        ),
    >;

    unsafe extern "C" {
        fn DNSServiceQueryRecord(
            sd_ref: *mut DNSServiceRef,
            flags: DNSServiceFlags,
            interface_index: u32,
            fullname: *const c_char,
            rrtype: u16,
            rrclass: u16,
            call_back: DNSServiceQueryRecordReply,
            context: *mut c_void,
        ) -> DNSServiceErrorType;
    }

    #[derive(Default)]
    struct RecordState {
        records: Vec<RawRecord>,
        nxdomain: bool,
        nodata: bool,
        failed: bool,
        done: bool,
    }

    unsafe extern "C" fn on_record(
        _sd_ref: DNSServiceRef,
        flags: DNSServiceFlags,
        _interface_index: u32,
        error_code: DNSServiceErrorType,
        _fullname: *const c_char,
        rrtype: u16,
        rrclass: u16,
        rdlen: u16,
        rdata: *const c_void,
        ttl: u32,
        context: *mut c_void,
    ) {
        let _ = std::panic::catch_unwind(|| {
            if context.is_null() {
                return;
            }
            // SAFETY: `context` points to `RecordState` on the stack of `query_record`, which
            // outlives `SdGuard` (`DNSServiceProcessResult` only runs inside that stack frame).
            let state = unsafe { &mut *(context as *mut RecordState) };
            match error_code {
                K_DNS_SERVICE_ERR_NO_ERROR => {
                    if (flags & K_DNS_SERVICE_FLAGS_ADD) != 0 && (!rdata.is_null() || rdlen == 0) {
                        let bytes = if rdlen == 0 {
                            Vec::new()
                        } else {
                            // SAFETY: mDNSResponder passes `rdlen` valid bytes at `rdata`.
                            unsafe { std::slice::from_raw_parts(rdata as *const u8, rdlen as usize) }.to_vec()
                        };
                        state.records.push(RawRecord { rrtype, rrclass, ttl, rdata: bytes });
                    }
                    if (flags & K_DNS_SERVICE_FLAGS_MORE_COMING) == 0 {
                        state.done = true;
                    }
                }
                K_DNS_SERVICE_ERR_NO_SUCH_NAME => {
                    state.nxdomain = true;
                    state.done = true;
                }
                K_DNS_SERVICE_ERR_NO_SUCH_RECORD => {
                    state.nodata = true;
                    if (flags & K_DNS_SERVICE_FLAGS_MORE_COMING) == 0 {
                        state.done = true;
                    }
                }
                _ => {
                    state.failed = true;
                    state.done = true;
                }
            }
        });
    }

    pub fn query_record(
        name: &str,
        rrtype: u16,
        rrclass: u16,
        iface_name: Option<&str>,
        timeout: Duration,
    ) -> Result<Vec<RawRecord>, LookupError> {
        let c_name = CString::new(name).map_err(|_| LookupError::NxDomain)?;
        let iface_index = match iface_name {
            Some(iface) => {
                let c_iface = CString::new(iface).map_err(|_| LookupError::Failed)?;
                // SAFETY: valid NUL-terminated interface name.
                let index = unsafe { libc::if_nametoindex(c_iface.as_ptr()) };
                if index == 0 {
                    return Err(LookupError::Failed);
                }
                index
            }
            None => 0,
        };
        // `state` MUST be declared before `_guard` so `_guard` drops (deallocating `sd_ref`) first.
        let mut state = RecordState::default();
        let mut sd_ref: DNSServiceRef = std::ptr::null_mut();
        // SAFETY: valid C string, callback, and stack pointer outliving `sd_ref`.
        let err = unsafe {
            DNSServiceQueryRecord(
                &mut sd_ref,
                0,
                iface_index,
                c_name.as_ptr(),
                rrtype,
                rrclass,
                Some(on_record),
                (&mut state as *mut RecordState).cast::<c_void>(),
            )
        };
        if err != K_DNS_SERVICE_ERR_NO_ERROR || sd_ref.is_null() {
            return Err(LookupError::Failed);
        }
        let _guard = SdGuard(sd_ref);
        // SAFETY: `sd_ref` is valid for the lifetime of `_guard`.
        let fd = unsafe { DNSServiceRefSockFD(sd_ref) };
        if fd < 0 {
            return Err(LookupError::Failed);
        }
        let deadline = Instant::now() + timeout;
        while !state.done {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let rem_ms = deadline.duration_since(now).as_millis().clamp(1, i32::MAX as u128) as c_int;
            let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
            // SAFETY: single valid `pollfd` on stack.
            let rc = unsafe { libc::poll(&mut pfd, 1, rem_ms) };
            if rc < 0 {
                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                state.failed = true;
                break;
            }
            if rc == 0 {
                break;
            }
            if (pfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
                // SAFETY: `sd_ref` is valid and readable; invokes `on_record` synchronously.
                if unsafe { DNSServiceProcessResult(sd_ref) } != K_DNS_SERVICE_ERR_NO_ERROR {
                    state.failed = true;
                    break;
                }
            }
        }
        if !state.records.is_empty() {
            return Ok(state.records);
        }
        if state.nxdomain {
            return Err(LookupError::NxDomain);
        }
        if state.nodata {
            return Ok(Vec::new());
        }
        Err(LookupError::Failed)
    }
}

/// Resolves any record type with the system resolver on Apple platforms, scoped to `iface_name`
/// if given (`Err(Unsupported)` elsewhere). RDATA is returned uncompressed.
pub fn query_record(
    name: &str,
    rrtype: u16,
    rrclass: u16,
    iface_name: Option<&str>,
    timeout: Duration,
) -> Result<Vec<RawRecord>, LookupError> {
    #[cfg(any(target_os = "ios", target_os = "macos", target_os = "tvos"))]
    {
        imp::query_record(name, rrtype, rrclass, iface_name, timeout)
    }
    #[cfg(not(any(target_os = "ios", target_os = "macos", target_os = "tvos")))]
    {
        let _ = (name, rrtype, rrclass, iface_name, timeout);
        Err(LookupError::Unsupported)
    }
}

/// Resolves `name` strictly over `iface_name` on Apple platforms (`Err(Failed)` elsewhere).
pub fn lookup_on_interface(
    name: &str,
    iface_name: &str,
    want_v6: bool,
    timeout: Duration,
) -> Result<Vec<IpAddr>, LookupError> {
    #[cfg(any(target_os = "ios", target_os = "macos", target_os = "tvos"))]
    {
        imp::lookup_on_interface(name, iface_name, want_v6, timeout)
    }
    #[cfg(not(any(target_os = "ios", target_os = "macos", target_os = "tvos")))]
    {
        let _ = (name, iface_name, want_v6, timeout);
        Err(LookupError::Failed)
    }
}
