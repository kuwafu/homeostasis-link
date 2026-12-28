//! Platform-agnostic PTY facade delegating to [`crate::platform`].

pub use crate::platform::{
    PlatformPty as PtySession, PlatformPtyIo as PtyIo, PtyBackend, PtyLaunch,
};
