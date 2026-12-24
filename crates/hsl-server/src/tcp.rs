use std::collections::VecDeque;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use hsl_proto::{FRAME_HEADER_LEN, Frame, MAX_FRAME_PAYLOAD_LEN, StreamId, encode_frame};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::error::ServerError;

/// First timeout stage for TLS-over-TCP fallback: TLS 1.3 handshake (5 s).
pub const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Second timeout stage for TLS-over-TCP fallback: version + auth completion (4 s).
pub const AUTH_WAIT_TIMEOUT: Duration = Duration::from_secs(4);

/// Linux `TCP_NOTSENT_LOWAT` threshold (~16 KiB) to prevent Stream 2 head-of-line bloat.
#[cfg(target_os = "linux")]
pub const TCP_NOTSENT_LOWAT_BYTES: i32 = 16 * 1024;

/// Apply required TCP socket options:
/// - `TCP_NODELAY` on all platforms
/// - `TCP_NOTSENT_LOWAT` (~16 KiB) on Linux server only (Winsock unsupported)
pub fn configure_tcp_socket(stream: &TcpStream) -> io::Result<()> {
    stream.set_nodelay(true)?;
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let fd = stream.as_raw_fd();
        let val: nix::libc::c_int = TCP_NOTSENT_LOWAT_BYTES;
        let rc = unsafe {
            nix::libc::setsockopt(
                fd,
                nix::libc::IPPROTO_TCP,
                nix::libc::TCP_NOTSENT_LOWAT,
                (&val as *const nix::libc::c_int).cast(),
                std::mem::size_of::<nix::libc::c_int>() as nix::libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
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
    /// Clone the underlying socket descriptor so Stream 2 interleaving can query writability
    /// and kernel unsent bytes after `tokio::io::split(TlsStream)`.
    pub fn from_tcp(stream: &TcpStream) -> io::Result<Self> {
        let std_tcp = stream.try_into_std_clone()?;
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
            use std::os::fd::AsRawFd;
            let mut info: nix::libc::tcp_info = unsafe { std::mem::zeroed() };
            let mut len = std::mem::size_of::<nix::libc::tcp_info>() as nix::libc::socklen_t;
            let rc = unsafe {
                nix::libc::getsockopt(
                    self.tcp.as_raw_fd(),
                    nix::libc::IPPROTO_TCP,
                    nix::libc::TCP_INFO,
                    (&mut info as *mut nix::libc::tcp_info).cast(),
                    &mut len,
                )
            };
            let needed = std::mem::offset_of!(nix::libc::tcp_info, tcpi_notsent_bytes)
                + std::mem::size_of::<u32>();
            if rc == 0 && (len as usize) >= needed {
                return info.tcpi_notsent_bytes < TCP_NOTSENT_LOWAT_BYTES as u32;
            }
        }
        true
    }

    /// Sleep briefly before re-checking `TCP_INFO` (`tcpi_notsent_bytes`).
    ///
    /// Avoids busy-spinning on a cloned socket descriptor whose cached Tokio `WRITABLE`
    /// flag is never cleared by `try_write`.
    pub async fn wait_ready(&self) {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

trait TcpTryClone {
    fn try_into_std_clone(&self) -> io::Result<std::net::TcpStream>;
}

impl TcpTryClone for TcpStream {
    #[cfg(unix)]
    fn try_into_std_clone(&self) -> io::Result<std::net::TcpStream> {
        use std::os::fd::{AsFd, OwnedFd};
        let dup: OwnedFd = self.as_fd().try_clone_to_owned()?;
        Ok(std::net::TcpStream::from(dup))
    }

    #[cfg(not(unix))]
    fn try_into_std_clone(&self) -> io::Result<std::net::TcpStream> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "LowatProbe unsupported on non-Unix platforms",
        ))
    }
}

/// Priority-aware TCP frame send queue designed for Phase 4 Stream 2 interleaving.
///
/// Primary (Stream 1) frames always drain first. Secondary (Stream 2) frames are only
/// popped one chunk at a time when Stream 1 is empty **and** LOWAT headroom is available.
#[derive(Debug, Default)]
pub struct TcpFrameTxQueue {
    primary: VecDeque<Vec<u8>>,
    secondary: VecDeque<Vec<u8>>,
}

impl TcpFrameTxQueue {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn enqueue_primary(&mut self, encoded_frame: Vec<u8>) {
        self.primary.push_back(encoded_frame);
    }

    pub fn enqueue_secondary(&mut self, encoded_frame: Vec<u8>) {
        self.secondary.push_back(encoded_frame);
    }

    pub fn pop_next(&mut self, lowat_ready: bool) -> Option<Vec<u8>> {
        if let Some(frame) = self.primary.pop_front() {
            return Some(frame);
        }
        if lowat_ready {
            return self.secondary.pop_front();
        }
        None
    }

    pub fn primary_is_empty(&self) -> bool {
        self.primary.is_empty()
    }

    pub fn secondary_len(&self) -> usize {
        self.secondary.len()
    }
}

/// Write a length-prefixed frame to an async writer (QUIC or TLS-TCP).
pub async fn write_frame_io<W: AsyncWrite + Unpin>(
    writer: &mut W,
    stream: StreamId,
    payload: &[u8],
) -> Result<(), ServerError> {
    let encoded = encode_frame(stream, payload)?;
    writer.write_all(&encoded).await?;
    writer.flush().await?;
    Ok(())
}

/// Read a length-prefixed frame from an async reader, validating length before allocation.
pub async fn read_frame_io<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<Frame>, ServerError> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    match reader.read_exact(&mut header).await {
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(ServerError::Io(err)),
    }
    let len = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
    if len > MAX_FRAME_PAYLOAD_LEN {
        return Err(ServerError::Proto(hsl_proto::ProtoError::FrameTooLarge {
            len,
            max: MAX_FRAME_PAYLOAD_LEN,
        }));
    }
    let stream = StreamId::from_u8(header[4])?;
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    Ok(Some(Frame { stream, payload }))
}
