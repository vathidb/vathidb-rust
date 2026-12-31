//! Keys held by a hardware token or a key server: it answers a challenge with a secret only it
//! can compute, and the answer stands in for a key file.

use std::ffi::OsString;
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::hmac::{ct_eq, hmac_sha256};
use super::keyfile::KeyFile;
use crate::VathiDbError;
use crate::encoding::decode_hex_vec;

const CHALLENGE: &[u8] = b"vathidb key service challenge v1";
const KEY: &[u8] = b"vathidb key service key v1";
/// An answer needs as many bits as the key made from it.
const MIN_ANSWER: usize = 32;
/// No device answers with more; anything longer is the wrong program.
const MAX_OUTPUT: u64 = 4096;
/// Long enough to find a token and touch it.
const TIME_LIMIT: Duration = Duration::from_secs(120);

/// Something that holds a key it never gives out, such as a hardware token, an HSM or a key
/// server, and computes a keyed function (for example HMAC-SHA256) of a challenge.
pub trait KeyService {
    /// The answer to `challenge`: at least 32 secret bytes, the same every time.
    fn answer(&self, challenge: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, VathiDbError>;
}

impl KeyFile {
    /// The key `service` gives the database with this salt (see `store::database_salt`). Use it
    /// like a key file: with `Store::use_key_file` and `OpenOptions::open_with_key_file`.
    pub fn from_service(service: &dyn KeyService, salt: &[u8]) -> Result<Self, VathiDbError> {
        let challenge: [u8; 32] = Sha256::new()
            .chain_update(CHALLENGE)
            .chain_update(salt)
            .finalize()
            .into();
        let answer = service.answer(&challenge)?;
        if answer.len() < MIN_ANSWER {
            return Err(failed("answered with fewer than 32 bytes"));
        }
        // The challenge is public, so a service that only repeats it protects nothing.
        if ct_eq(&answer, &challenge) {
            return Err(failed("answered with the challenge itself"));
        }
        let key = Zeroizing::new(hmac_sha256(&answer, &[KEY, &challenge].concat()));
        Ok(KeyFile::from_bytes(&key))
    }

    /// Like `from_service`, but asks twice and refuses a service whose answer changes, such as
    /// a device that signs with a random nonce. Use it when setting a database up to need one.
    pub fn enrol_service(service: &dyn KeyService, salt: &[u8]) -> Result<Self, VathiDbError> {
        let key = Self::from_service(service, salt)?;
        if !ct_eq(key.bytes(), Self::from_service(service, salt)?.bytes()) {
            return Err(failed("gave a different answer the second time"));
        }
        Ok(key)
    }
}

/// A key service reached through a program: it gets the challenge as one line of hex on its
/// standard input and prints the answer in hex. It runs directly, without a shell.
pub struct KeyCommand {
    program: OsString,
    limit: Duration,
}

impl KeyCommand {
    /// Ask `program`, a path or a name on the `PATH`; it has 120 seconds to answer.
    pub fn new(program: impl Into<OsString>) -> Self {
        KeyCommand {
            program: program.into(),
            limit: TIME_LIMIT,
        }
    }

    /// Stop the program and fail if it hasn't answered within `limit`.
    pub fn time_limit(mut self, limit: Duration) -> Self {
        self.limit = limit;
        self
    }
}

impl KeyService for KeyCommand {
    fn answer(&self, challenge: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, VathiDbError> {
        // Its standard error is ours, so it can ask for a touch or a PIN.
        let mut child = Command::new(&self.program)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            // A program that never reads the challenge may close this early; its answer decides.
            let _ = writeln!(stdin, "{}", hex::encode(challenge));
        }
        // Read on another thread, so a program that never answers can be stopped.
        let out = child.stdout.take();
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            // Sized once, so reading never frees a partly filled buffer unwiped.
            let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_OUTPUT as usize + 1));
            let read = out.map_or(Ok(0), |o| o.take(MAX_OUTPUT + 1).read_to_end(&mut bytes));
            let _ = tx.send(read.map(|_| bytes));
        });
        let Ok(read) = rx.recv_timeout(self.limit) else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(failed(&format!(
                "did not answer within {} s",
                self.limit.as_secs()
            )));
        };
        let status = child.wait()?;
        let bytes = read?;
        if !status.success() {
            return Err(failed(&format!("failed ({status})")));
        }
        if bytes.len() as u64 > MAX_OUTPUT {
            return Err(failed("printed more than 4096 bytes"));
        }
        std::str::from_utf8(&bytes)
            .ok()
            .and_then(|text| {
                let mut text = Zeroizing::new(text.trim().to_owned());
                text.make_ascii_lowercase();
                decode_hex_vec(&text)
            })
            .map(Zeroizing::new)
            .ok_or_else(|| failed("did not answer in hex"))
    }
}

fn failed(why: &str) -> VathiDbError {
    VathiDbError::BadSecret(format!("the key service {why}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixed(fn(&[u8; 32]) -> Vec<u8>);

    impl KeyService for Fixed {
        fn answer(&self, challenge: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, VathiDbError> {
            Ok(Zeroizing::new((self.0)(challenge)))
        }
    }

    #[test]
    fn the_key_depends_on_the_service_and_the_database() {
        let device = Fixed(|c| hmac_sha256(b"held by Pooja's device", c).to_vec());
        let other = Fixed(|c| hmac_sha256(b"another device", c).to_vec());
        let key = |s: &Fixed, salt: &[u8]| *KeyFile::from_service(s, salt).unwrap().bytes();
        assert_eq!(key(&device, b"db 1"), key(&device, b"db 1"));
        assert_ne!(key(&device, b"db 1"), key(&device, b"db 2"));
        assert_ne!(key(&device, b"db 1"), key(&other, b"db 1"));
    }

    #[test]
    fn a_short_or_repeated_answer_is_refused() {
        for bad in [
            Fixed(|_| Vec::new()),
            Fixed(|_| vec![7; 31]),
            Fixed(|c| c.to_vec()),
        ] {
            assert!(KeyFile::from_service(&bad, b"db").is_err());
        }
    }
}
