use std::io;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::sync::Arc;
use std::time::Duration;

use nix::libc;
use tokio::net::TcpStream;

/// Linux `TCP_NOTSENT_LOWAT` threshold (~16 KiB) to prevent Stream 2 head-of-line bloat.
pub const TCP_NOTSENT_LOWAT_BYTES: i32 = 16 * 1024;

/// Returns `true` if `err` represents `EADDRNOTAVAIL` (e.g. `tailscale0` not yet ready).
pub fn is_addr_not_available(err: &io::Error) -> bool {
    err.raw_os_error() == Some(libc::EADDRNOTAVAIL)
}

/// Apply required Unix / Linux TCP socket options:
/// - `TCP_NODELAY`
/// - `SO_KEEPALIVE` (plus Linux probe intervals 15s / 5s / 3)
/// - `TCP_NOTSENT_LOWAT` (~16 KiB) on Linux
pub fn configure_tcp_socket(stream: &TcpStream) -> io::Result<()> {
    stream.set_nodelay(true)?;
    let fd = stream.as_raw_fd();
    let enable: libc::c_int = 1;
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_KEEPALIVE,
            (&enable as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }

    #[cfg(target_os = "linux")]
    {
        for (opt, val) in [
            (libc::TCP_NOTSENT_LOWAT, TCP_NOTSENT_LOWAT_BYTES),
            (libc::TCP_KEEPIDLE, 15),
            (libc::TCP_KEEPINTVL, 5),
            (libc::TCP_KEEPCNT, 3),
        ] {
            let v: libc::c_int = val;
            let rc = unsafe {
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_TCP,
                    opt,
                    (&v as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }
    Ok(())
}

/// Lightweight TCP writability / LOWAT headroom probe derived from a cloned socket handle.
#[derive(Clone)]
pub struct LowatProbe {
    tcp: Arc<TcpStream>,
}

impl LowatProbe {
    /// Clone the underlying socket descriptor so Stream 2 interleaving can query
    /// kernel unsent bytes after `tokio::io::split(TlsStream)`.
    pub fn from_tcp(stream: &TcpStream) -> io::Result<Self> {
        let dup: OwnedFd = stream.as_fd().try_clone_to_owned()?;
        let std_tcp = std::net::TcpStream::from(dup);
        std_tcp.set_nonblocking(true)?;
        Ok(Self {
            tcp: Arc::new(TcpStream::from_std(std_tcp)?),
        })
    }

    /// Returns `true` when unsent queued bytes (`tcpi_notsent_bytes`, excluding in-flight RTT data)
    /// are below `TCP_NOTSENT_LOWAT` (~16 KiB).
    pub fn is_lowat_ready(&self) -> bool {
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        {
            let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
            let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
            let rc = unsafe {
                libc::getsockopt(
                    self.tcp.as_raw_fd(),
                    libc::IPPROTO_TCP,
                    libc::TCP_INFO,
                    (&mut info as *mut libc::tcp_info).cast(),
                    &mut len,
                )
            };
            let needed = std::mem::offset_of!(libc::tcp_info, tcpi_notsent_bytes)
                + std::mem::size_of::<u32>();
            if rc == 0 && (len as usize) >= needed {
                return info.tcpi_notsent_bytes < TCP_NOTSENT_LOWAT_BYTES as u32;
            }
        }
        true
    }

    /// Sleep briefly before re-checking `TCP_INFO` (`tcpi_notsent_bytes`).
    pub async fn wait_ready(&self) {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}
