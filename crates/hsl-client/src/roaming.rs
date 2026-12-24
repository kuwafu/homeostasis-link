use std::io;
use std::net::{SocketAddr, UdpSocket};

use crate::error::ClientError;

/// Create a UDP socket matching `target`'s address family on an ephemeral port
/// (`0.0.0.0:0` or `[::]:0`) and apply platform socket fixes.
pub fn bind_ephemeral_udp(target: SocketAddr) -> io::Result<UdpSocket> {
    let bind_addr: SocketAddr = if target.is_ipv6() {
        "[::]:0".parse().expect("valid ipv6 unspecified")
    } else {
        "0.0.0.0:0".parse().expect("valid ipv4 unspecified")
    };
    let socket = UdpSocket::bind(bind_addr)?;
    suppress_udp_connreset(&socket);
    Ok(socket)
}

/// Rebind an existing QUIC endpoint to a fresh ephemeral UDP port matching `target`'s family
/// to survive IP roaming / NAT rebinding.
pub fn rebind_quic_endpoint(
    endpoint: &quinn::Endpoint,
    target: SocketAddr,
) -> Result<(), ClientError> {
    let socket = bind_ephemeral_udp(target)?;
    endpoint.rebind(socket)?;
    Ok(())
}

/// Disable Windows `WSAECONNRESET` notifications on unconnected UDP sockets
/// via `SIO_UDP_CONNRESET`.
#[cfg(windows)]
pub fn suppress_udp_connreset(socket: &UdpSocket) {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{SIO_UDP_CONNRESET, WSAIoctl};

    let raw = socket.as_raw_socket() as usize;
    let mut enable: u32 = 0; // FALSE: suppress ICMP Port Unreachable -> WSAECONNRESET
    let mut bytes_returned: u32 = 0;
    unsafe {
        let _ = WSAIoctl(
            raw,
            SIO_UDP_CONNRESET,
            (&mut enable as *mut u32).cast(),
            std::mem::size_of::<u32>() as u32,
            std::ptr::null_mut(),
            0,
            &mut bytes_returned,
            std::ptr::null_mut(),
            None,
        );
    }
}

#[cfg(not(windows))]
pub fn suppress_udp_connreset(_socket: &UdpSocket) {}
