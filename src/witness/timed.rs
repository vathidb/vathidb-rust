//! Reading with one deadline for a whole exchange.

use std::io::{self, Read};
use std::net::TcpStream;
use std::time::Instant;

/// A connection with one deadline for the whole exchange, so a witness that sends a byte now
/// and then can't hold a request open past the time limit.
pub(super) struct Timed {
    pub(super) stream: TcpStream,
    pub(super) until: Instant,
}

impl Read for Timed {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "took too long"));
        }
        self.stream.set_read_timeout(Some(left))?;
        self.stream.read(buf)
    }
}
