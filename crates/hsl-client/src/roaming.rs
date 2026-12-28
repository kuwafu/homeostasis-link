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

/// Apply platform UDP socket reset suppression (`SIO_UDP_CONNRESET` on Windows; no-op on Unix).
pub fn suppress_udp_connreset(socket: &UdpSocket) {
    crate::platform::suppress_udp_connreset(socket);
}
