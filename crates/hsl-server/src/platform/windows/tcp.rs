use std::io;
use std::os::windows::io::AsRawSocket;
use std::time::Duration;

use tokio::net::TcpStream;
use windows_sys::Win32::Networking::WinSock::{
    SO_KEEPALIVE, SOL_SOCKET, WSAEADDRNOTAVAIL, setsockopt,
};

/// Returns `true` if `err` represents Winsock `WSAEADDRNOTAVAIL` (`10049`).
pub fn is_addr_not_available(err: &io::Error) -> bool {
    err.raw_os_error() == Some(WSAEADDRNOTAVAIL)
}

/// Apply Windows TCP socket options: `TCP_NODELAY` and Winsock `SO_KEEPALIVE`.
/// (`TCP_NOTSENT_LOWAT` is unsupported on Winsock and intentionally omitted per SPEC.md.)
pub fn configure_tcp_socket(stream: &TcpStream) -> io::Result<()> {
    stream.set_nodelay(true)?;
    let raw = stream.as_raw_socket() as usize;
    let enable: i32 = 1;
    let rc = unsafe {
        setsockopt(
            raw,
            SOL_SOCKET,
            SO_KEEPALIVE,
            (&enable as *const i32).cast(),
            std::mem::size_of::<i32>() as i32,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Lightweight no-op `LowatProbe` on Windows (Winsock does not expose `TCP_NOTSENT_LOWAT`).
#[derive(Clone)]
pub struct LowatProbe;

impl LowatProbe {
    pub fn from_tcp(_stream: &TcpStream) -> io::Result<Self> {
        Ok(Self)
    }

    pub fn is_lowat_ready(&self) -> bool {
        true
    }

    pub async fn wait_ready(&self) {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}
