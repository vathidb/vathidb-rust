//! The store's side: an `Anchor` kept by a rollback witness.

use std::io::Write;
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::book::seen;
use super::reply::{self, LoadProof};
use super::timed::Timed;
use super::{Cosignature, MAX_LINE, channel, decode_key, format_proof, read_line};
use crate::VathiDbError;
use crate::signing::PublicSigner;
use crate::store::{Anchor, Prove};

/// How long to wait for the witness to connect or answer.
const TIMEOUT: Duration = Duration::from_secs(10);

/// Anchors kept by a witness at `address` (such as `witness.lan:7071`). If it can't be
/// reached, opening and writing fail, so a database is never used without its check.
pub struct WitnessAnchor {
    address: String,
    /// When pinned, every rooted save must come back cosigned by this key.
    key: Option<PublicSigner>,
    /// Requests and answers go over a post-quantum encrypted exchange (the default).
    encrypted: bool,
    last: Mutex<Option<Cosignature>>,
}

/// The cosigning key of the witness at `address`, to pin with `WitnessAnchor::pinned`.
pub fn fetch_key(address: &str) -> Result<PublicSigner, VathiDbError> {
    let reply = ask(address, "KEY")?;
    decode_key(
        reply
            .strip_prefix("KEY ")
            .ok_or_else(|| unexpected(&reply))?,
    )
}

fn ask(address: &str, request: &str) -> Result<String, VathiDbError> {
    ask_over(address, request, None)
}

/// Send `request` and read the answer: in the clear with `pq` None, otherwise over a fresh
/// post-quantum exchange, checked against the pinned key if there is one.
fn ask_over(
    address: &str,
    request: &str,
    pq: Option<Option<&PublicSigner>>,
) -> Result<String, VathiDbError> {
    let mut stream = Timed {
        stream: connect(address)?,
        until: Instant::now() + TIMEOUT,
    };
    stream.stream.set_read_timeout(Some(TIMEOUT))?;
    stream.stream.set_write_timeout(Some(TIMEOUT))?;
    let Some(pinned) = pq else {
        return exchange(&mut stream, request);
    };
    let (key, hello) = channel::hello();
    let offer =
        exchange(&mut stream, &hello).map_err(|e| match e.to_string().ends_with("bad salt") {
            true => VathiDbError::Witness(
                "the witness is older than encrypted connections; update it".into(),
            ),
            false => e,
        })?;
    let channel = channel::finish(&key, &offer, pinned)?;
    let sealed = exchange(&mut stream, &channel.seal_request(request)?)?;
    let reply = channel.open_answer(&sealed)?;
    match reply.strip_prefix("ERR ") {
        Some(why) => Err(VathiDbError::Witness(printable(why))),
        None => Ok(reply),
    }
}

/// Connect to the first of the name's addresses that answers, all within one time limit.
fn connect(address: &str) -> Result<TcpStream, VathiDbError> {
    let until = Instant::now() + TIMEOUT;
    let mut last = None;
    for addr in address.to_socket_addrs()? {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match TcpStream::connect_timeout(&addr, left) {
            Ok(stream) => return Ok(stream),
            Err(e) => last = Some(e),
        }
    }
    Err(match last {
        Some(e) => e.into(),
        None => VathiDbError::Witness(format!("no address for {address}")),
    })
}

/// Write one line and read one back; an `ERR` answer becomes an error.
fn exchange(stream: &mut Timed, line: &str) -> Result<String, VathiDbError> {
    stream.stream.write_all(format!("{line}\n").as_bytes())?;
    let reply = read_line(&mut *stream)?
        .ok_or_else(|| VathiDbError::Witness("answer too long or cut short".into()))?;
    match reply.strip_prefix("ERR ") {
        Some(why) => Err(VathiDbError::Witness(printable(why))),
        None => Ok(reply),
    }
}

/// The text with control and text-direction characters shown as escapes, so an answer can't
/// write to the terminal that prints the error.
fn printable(text: &str) -> String {
    text.chars()
        .flat_map(|c| match c {
            '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' => c.escape_unicode().collect(),
            c if c.is_control() => c.escape_default().collect(),
            c => vec![c],
        })
        .collect()
}

fn unexpected(reply: &str) -> VathiDbError {
    VathiDbError::Witness(format!("unexpected answer {reply:?}"))
}

impl WitnessAnchor {
    /// Use the witness at `address`.
    pub fn new(address: &str) -> Self {
        WitnessAnchor {
            address: address.to_owned(),
            key: None,
            encrypted: true,
            last: Mutex::new(None),
        }
    }

    /// Use the witness at `address`, accepting a rooted save only with a valid cosignature by
    /// `key`, and an answer to a load only when `key` signed it for this request.
    pub fn pinned(address: &str, key: PublicSigner) -> Self {
        WitnessAnchor {
            key: Some(key),
            ..Self::new(address)
        }
    }

    /// Send requests in the clear, for a witness from before encrypted exchanges.
    pub fn plain(mut self) -> Self {
        self.encrypted = false;
        self
    }

    fn ask(&self, request: &str) -> Result<String, VathiDbError> {
        ask_over(
            &self.address,
            request,
            self.encrypted.then_some(self.key.as_ref()),
        )
    }

    /// The witness's cosignature on the last anchor saved, if it gave one.
    pub fn last_cosignature(&self) -> Option<Cosignature> {
        self.last.lock().ok()?.clone()
    }

    /// Check the answer to a save of `data`, keeping any cosignature.
    fn accept(&self, salt: &[u8], data: &str, reply: &str) -> Result<(), VathiDbError> {
        let cosig = match (reply, reply.strip_prefix("OK ")) {
            ("OK", _) => None,
            (_, Some(c)) => Some(Cosignature::decode(c)?),
            _ => return Err(unexpected(reply)),
        };
        let anchor = seen(salt, data)?;
        if let (Some(key), Some(root)) = (&self.key, anchor.root) {
            let valid = cosig
                .as_ref()
                .is_some_and(|c| c.verify(key, salt, anchor.count, &root));
            if !valid {
                return Err(VathiDbError::Witness(
                    "missing or invalid cosignature".into(),
                ));
            }
        }
        if let Ok(mut last) = self.last.lock() {
            *last = cosig;
        }
        Ok(())
    }
}

impl Anchor for WitnessAnchor {
    fn names(&self) -> Vec<String> {
        let key = self.key.as_ref().map(|k| hex::encode(k.ed25519));
        std::iter::once(self.address.to_lowercase())
            .chain(key)
            .collect()
    }

    fn load(&self, salt: &[u8]) -> Result<Option<String>, VathiDbError> {
        let salt_hex = hex::encode(salt);
        if let Some(key) = &self.key {
            let nonce = crate::crypto::random_bytes::<32>();
            let reply = self.ask(&format!("LOAD {salt_hex} {}", hex::encode(nonce)))?;
            let (found, proof) = reply::split(&reply)?;
            let answer = found.unwrap_or(reply::NONE);
            if !LoadProof::verify(proof, key, salt, &nonce, answer) {
                return Err(VathiDbError::Witness(
                    "answer not signed by the pinned witness".into(),
                ));
            }
            return Ok(found.map(str::to_owned));
        }
        let reply = self.ask(&format!("LOAD {salt_hex}"))?;
        match (reply.as_str(), reply.strip_prefix("FOUND ")) {
            ("NONE", _) => Ok(None),
            (_, Some(data)) => Ok(Some(data.to_owned())),
            _ => Err(unexpected(&reply)),
        }
    }

    fn save(&self, salt: &[u8], data: &str) -> Result<(), VathiDbError> {
        self.save_proven(salt, data, &|_| {
            Err(VathiDbError::Witness(
                "no consistency proof available".into(),
            ))
        })
    }

    fn save_proven(&self, salt: &[u8], data: &str, prove: Prove<'_>) -> Result<(), VathiDbError> {
        if data.contains([' ', '\n']) || data.len() > MAX_LINE / 2 {
            return Err(VathiDbError::Witness(
                "anchor too long or not one line".into(),
            ));
        }
        let request = format!("SAVE {} {data}", hex::encode(salt));
        let mut reply = self.ask(&request)?;
        if let Some(count) = reply.strip_prefix("NEED ") {
            let count = count.parse().map_err(|_| unexpected(&reply))?;
            reply = self.ask(&format!("{request} {}", format_proof(&prove(count)?)))?;
        }
        self.accept(salt, data, &reply)?;
        // In the clear an old `OK` can be replayed; a load under a fresh nonce shows the save.
        if self.key.is_some() && !self.encrypted && self.load(salt)?.as_deref() != Some(data) {
            return Err(VathiDbError::Witness(
                "the pinned witness does not hold the anchor just saved".into(),
            ));
        }
        Ok(())
    }
}
