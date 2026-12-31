//! The witness service: one request per connection, one thread per connection.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::book::Saved;
use super::timed::Timed;
use super::{Book, parse_proof, read_line};
use crate::encoding::decode_hex_vec;

/// How long a client may take to send its request.
const READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Most connections answered at once; more wait to be accepted.
const MAX_CONNECTIONS: usize = 256;

/// Answer clients on `listener` with anchors kept in `book`. Running out of file handles or
/// threads only slows it down: it waits and goes on, and never exits for a client's sake.
pub fn serve(listener: TcpListener, book: Book) -> io::Result<()> {
    // One lock, so two saves for the same database can't both pass the comparison.
    let book = Arc::new(Mutex::new(book));
    let open = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let busy = || open.load(std::sync::atomic::Ordering::SeqCst) >= MAX_CONNECTIONS;
    for stream in listener.incoming() {
        while busy() {
            std::thread::sleep(Duration::from_millis(10));
        }
        let Ok(stream) = stream else {
            std::thread::sleep(Duration::from_millis(100));
            continue;
        };
        let (book, open) = (Arc::clone(&book), Arc::clone(&open));
        open.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let spawned = std::thread::Builder::new().spawn({
            let open = Arc::clone(&open);
            move || {
                // A client that hangs up or times out only loses its own answer.
                let _ = answer(stream, &book);
                open.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            }
        });
        if spawned.is_err() {
            open.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    Ok(())
}

fn answer(stream: TcpStream, book: &Mutex<Book>) -> io::Result<()> {
    // One deadline for every read, so a client sending a byte now and then can't hold a thread.
    let mut stream = Timed {
        stream,
        until: Instant::now() + READ_TIMEOUT,
    };
    stream.stream.set_write_timeout(Some(READ_TIMEOUT))?;
    let reply = match read_line(&mut stream)? {
        Some(request) => match request.strip_prefix("PQ ") {
            Some(hello) => encrypted(&mut stream, hello, book)?,
            None => handle(&request, book),
        },
        None => TOO_LONG.to_owned(),
    };
    stream.stream.write_all(format!("{reply}\n").as_bytes())?;
    // Read the rest of an over-long request, or closing resets it before the client's answer.
    stream.stream.shutdown(Shutdown::Write)?;
    io::copy(&mut (&mut stream).take(1 << 20), &mut io::sink())?;
    Ok(())
}

const TOO_LONG: &str = "ERR request too long or not ended by a newline";

/// The answer, encrypted, to a request that follows a `PQ` exchange; a failed exchange is
/// answered in the clear, since it carries no secret.
fn encrypted(stream: &mut Timed, hello: &str, book: &Mutex<Book>) -> io::Result<String> {
    let lock = || match book.lock() {
        Ok(b) => b,
        Err(poisoned) => poisoned.into_inner(),
    };
    let accepted = lock().accept_pq(hello);
    let (line, channel) = match accepted {
        Ok(a) => a,
        Err(e) => return Ok(refused(e)),
    };
    stream.stream.write_all(format!("{line}\n").as_bytes())?;
    let Some(sealed) = read_line(&mut *stream)? else {
        return Ok(TOO_LONG.to_owned());
    };
    let reply = match channel.open_request(&sealed) {
        Ok(request) => handle(&request, book),
        Err(e) => return Ok(refused(e)),
    };
    Ok(channel.seal_answer(&reply).unwrap_or_else(refused))
}

/// An `ERR` line for a failed exchange, without the error's own "rollback witness" prefix.
fn refused(e: crate::VathiDbError) -> String {
    let why = match e {
        crate::VathiDbError::Witness(why) => why,
        other => other.to_string(),
    };
    format!("ERR {}", one_line(&why))
}

/// The answer to one request line.
fn handle(request: &str, book: &Mutex<Book>) -> String {
    let book_lock = || match book.lock() {
        Ok(b) => b,
        Err(poisoned) => poisoned.into_inner(),
    };
    if request == "KEY" {
        return format!("KEY {}", super::encode_key(&book_lock().key()));
    }
    let mut parts = request.splitn(3, ' ');
    let (verb, salt, data) = (parts.next(), parts.next(), parts.next());
    let Some(salt) = salt.filter(|s| is_salt(s)).and_then(decode_hex_vec) else {
        return "ERR bad salt".into();
    };
    let book = book_lock();
    let result = match (verb, data) {
        (Some("LOAD"), None) => book.load(&salt).map(|found| match found {
            Some(a) => format!("FOUND {a}"),
            None => "NONE".into(),
        }),
        (Some("LOAD"), Some(nonce)) => match crate::encoding::decode_hex::<32>(nonce) {
            Some(nonce) => book.signed_load(&salt, &nonce),
            None => return "ERR bad nonce".into(),
        },
        (Some("SAVE"), Some(rest)) => save(&book, &salt, rest),
        _ => return "ERR unknown request".into(),
    };
    result.unwrap_or_else(|e| format!("ERR {}", one_line(&e.to_string())))
}

/// `SAVE <salt> <anchor> [<proof>]`: the anchor is compact JSON, so it holds no space.
fn save(book: &Book, salt: &[u8], rest: &str) -> Result<String, crate::VathiDbError> {
    let (data, proof) = match rest.split_once(' ') {
        Some((data, proof)) => (data, Some(parse_proof(proof)?)),
        None => (rest, None),
    };
    Ok(match book.save(salt, data, proof)? {
        Saved::Done(None) => "OK".into(),
        Saved::Done(Some(cosign)) => format!("OK {}", cosign.encode()),
        Saved::NeedProof(count) => format!("NEED {count}"),
    })
}

/// Lowercase hex of 16 to 64 bytes, so the salt is safe to use in a file name.
fn is_salt(s: &str) -> bool {
    (32..=128).contains(&s.len())
        && s.len().is_multiple_of(2)
        && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn one_line(s: &str) -> String {
    s.replace(['\n', '\r'], " ")
}
