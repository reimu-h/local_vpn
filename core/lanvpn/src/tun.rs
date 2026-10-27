//! Packet I/O on the platform tunnel interface.
//!
//! * Android `VpnService` hands us a TUN fd carrying raw IP packets.
//! * iOS `NEPacketTunnelProvider` is backed by a `utun` control socket whose packets carry a
//!   4-byte protocol-family header; [`find_utun_fd`] locates it the same way WireGuardKit does.

use std::future::Future;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use tokio::io::unix::AsyncFd;

/// Abstract packet device used by the client engine (the real TUN or an in-memory test device).
pub trait TunIo: Send + Sync + 'static {
    /// Reads one IP packet into `buf`, returning its length.
    fn read_packet<'a>(&'a self, buf: &'a mut [u8]) -> impl Future<Output = io::Result<usize>> + Send + 'a;
    /// Writes one IP packet.
    fn write_packet<'a>(&'a self, packet: &'a [u8]) -> impl Future<Output = io::Result<()>> + Send + 'a;
}

/// A TUN file descriptor owned by the core.
pub struct FdTun {
    fd: AsyncFd<OwnedFd>,
    /// Packets carry the 4-byte `utun` address-family header (Apple platforms).
    packet_info: bool,
}

impl FdTun {
    /// Takes ownership of `fd`. Must be called inside a tokio runtime.
    pub fn new(fd: RawFd, packet_info: bool) -> io::Result<Self> {
        if fd < 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid tunnel file descriptor"));
        }
        // SAFETY: the platform transfers ownership of this descriptor to us.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        set_nonblocking(owned.as_raw_fd())?;
        // SAFETY: `owned` is a valid descriptor that is only closed when the AsyncFd is dropped.
        let fd = unsafe { AsyncFd::register(owned) }.map_err(io::Error::from)?;
        Ok(Self { fd, packet_info })
    }
}

fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    // SAFETY: fcntl on a valid descriptor.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

const AF_HEADER_LEN: usize = 4;

impl TunIo for FdTun {
    async fn read_packet<'a>(&'a self, buf: &'a mut [u8]) -> io::Result<usize> {
        loop {
            let mut guard = self.fd.readable().await?;
            let result = guard.try_io(|inner| {
                // SAFETY: reading into a valid, writable buffer.
                let n = unsafe { libc::read(inner.as_raw_fd(), buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
                if n < 0 { Err(io::Error::last_os_error()) } else { Ok(n as usize) }
            });
            match result {
                Ok(Ok(n)) => {
                    // EOF first: with packet info a 0-byte read would otherwise look like a short
                    // packet and the loop would spin without ever yielding.
                    if n == 0 {
                        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "tunnel closed"));
                    }
                    if self.packet_info {
                        if n <= AF_HEADER_LEN {
                            continue;
                        }
                        buf.copy_within(AF_HEADER_LEN..n, 0);
                        return Ok(n - AF_HEADER_LEN);
                    }
                    return Ok(n);
                }
                Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
                Ok(Err(e)) => return Err(e),
                Err(_would_block) => continue,
            }
        }
    }

    async fn write_packet<'a>(&'a self, packet: &'a [u8]) -> io::Result<()> {
        if packet.is_empty() {
            return Ok(());
        }
        let family: u32 = match packet[0] >> 4 {
            6 => libc::AF_INET6 as u32,
            _ => libc::AF_INET as u32,
        };
        let header = family.to_be_bytes();
        loop {
            let mut guard = self.fd.writable().await?;
            let result = guard.try_io(|inner| {
                let fd = inner.as_raw_fd();
                // SAFETY: the iovecs point to live buffers for the duration of the call.
                let n = unsafe {
                    if self.packet_info {
                        let iov = [
                            libc::iovec { iov_base: header.as_ptr() as *mut libc::c_void, iov_len: AF_HEADER_LEN },
                            libc::iovec { iov_base: packet.as_ptr() as *mut libc::c_void, iov_len: packet.len() },
                        ];
                        libc::writev(fd, iov.as_ptr(), 2)
                    } else {
                        libc::write(fd, packet.as_ptr() as *const libc::c_void, packet.len())
                    }
                };
                if n < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
            });
            match result {
                Ok(Ok(())) => return Ok(()),
                Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
                Ok(Err(e)) => return Err(e),
                Err(_would_block) => continue,
            }
        }
    }
}

/// Finds the `utun` file descriptor of the running packet tunnel provider (iOS/macOS).
///
/// `NEPacketTunnelFlow` does not expose its descriptor, but the extension process owns exactly
/// one utun kernel-control socket, which can be identified with `getpeername` + `CTLIOCGINFO`.
#[cfg(any(target_os = "ios", target_os = "macos", target_os = "tvos"))]
pub fn find_utun_fd() -> Option<RawFd> {
    // These definitions are only exposed by the libc crate for macOS, but the ABI is the same on
    // all Apple platforms (<sys/kern_control.h>, <sys/sys_domain.h>).
    #[repr(C)]
    struct CtlInfo {
        ctl_id: u32,
        ctl_name: [libc::c_char; 96],
    }
    #[repr(C)]
    struct SockaddrCtl {
        sc_len: u8,
        sc_family: u8,
        ss_sysaddr: u16,
        sc_id: u32,
        sc_unit: u32,
        sc_reserved: [u32; 5],
    }
    const CTLIOCGINFO: libc::c_ulong = 0xc064_4e03;
    const AF_SYSTEM: u8 = 32;

    let mut info = CtlInfo { ctl_id: 0, ctl_name: [0; 96] };
    for (dst, src) in info.ctl_name.iter_mut().zip(b"com.apple.net.utun_control".iter()) {
        *dst = *src as libc::c_char;
    }
    for fd in 0..1024 {
        // SAFETY: getpeername/ioctl on arbitrary descriptors only fail for non-matching ones.
        unsafe {
            let mut addr: SockaddrCtl = std::mem::zeroed();
            let mut len = std::mem::size_of::<SockaddrCtl>() as libc::socklen_t;
            if libc::getpeername(fd, &mut addr as *mut SockaddrCtl as *mut libc::sockaddr, &mut len) != 0
                || addr.sc_family != AF_SYSTEM
            {
                continue;
            }
            if info.ctl_id == 0 && libc::ioctl(fd, CTLIOCGINFO, &mut info as *mut CtlInfo) != 0 {
                continue;
            }
            if addr.sc_id == info.ctl_id {
                return Some(fd);
            }
        }
    }
    None
}

#[cfg(not(any(target_os = "ios", target_os = "macos", target_os = "tvos")))]
pub fn find_utun_fd() -> Option<RawFd> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reads_and_writes_through_a_socketpair() {
        // A SOCK_DGRAM socketpair behaves like a TUN fd: one datagram per packet.
        let mut fds = [0; 2];
        // SAFETY: plain socketpair call.
        assert_eq!(unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) }, 0);
        let tun = FdTun::new(fds[0], false).unwrap();
        let peer = FdTun::new(fds[1], true).unwrap();

        let packet = [0x45u8, 0, 0, 20, 1, 2, 3, 4, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2];
        peer.write_packet(&packet).await.unwrap();
        let mut buf = [0u8; 64];
        let n = tun.read_packet(&mut buf).await.unwrap();
        assert_eq!(n, packet.len() + 4, "utun side prepends the AF header");
        assert_eq!(&buf[..4], &(libc::AF_INET as u32).to_be_bytes());

        tun.write_packet(&buf[..n]).await.unwrap();
        let mut buf2 = [0u8; 64];
        let n2 = peer.read_packet(&mut buf2).await.unwrap();
        assert_eq!(&buf2[..n2], &packet, "utun side strips the AF header");
    }

    #[tokio::test]
    async fn eof_is_reported_with_and_without_packet_info() {
        for packet_info in [false, true] {
            let mut fds = [0; 2];
            // SAFETY: plain socketpair call. SEQPACKET reports EOF once the peer is closed.
            assert_eq!(unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET, 0, fds.as_mut_ptr()) }, 0);
            let tun = FdTun::new(fds[0], packet_info).unwrap();
            // SAFETY: closing the peer descriptor we own.
            unsafe { libc::close(fds[1]) };
            let mut buf = [0u8; 64];
            let r = tokio::time::timeout(std::time::Duration::from_secs(2), tun.read_packet(&mut buf))
                .await
                .expect("read_packet must not spin on EOF");
            assert_eq!(r.unwrap_err().kind(), io::ErrorKind::UnexpectedEof, "packet_info={packet_info}");
        }
    }
}
