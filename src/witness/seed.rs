//! The witness's key file.

use std::fs;
use std::path::Path;

use zeroize::Zeroizing;

use crate::VathiDbError;

/// File in the witness folder holding its signing seed.
const KEY_FILE: &str = "witness.key";

/// The witness's signing seed, made and saved (readable by its owner only) on first use.
/// A file cut short before its 64 hex digits was never a finished key, so it is replaced; an
/// empty one is reported, as damage to a key in use looks the same.
pub(super) fn seed(dir: &Path) -> Result<Zeroizing<[u8; 32]>, VathiDbError> {
    let path = dir.join(KEY_FILE);
    let unfinished =
        |t: &[u8]| !t.is_empty() && t.len() < 64 && t.iter().all(u8::is_ascii_hexdigit);
    let not_a_key = || VathiDbError::Witness(format!("{} is not a witness key", path.display()));
    // Only a missing or unfinished file makes a new key; any other read error or damage is reported.
    match fs::read(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
        Ok(bytes) if unfinished(bytes.trim_ascii()) => return replace_unfinished(dir),
        Ok(bytes) => {
            let text = std::str::from_utf8(bytes.trim_ascii()).map_err(|_| not_a_key())?;
            let seed = crate::encoding::decode_hex::<32>(text);
            return seed.map(Zeroizing::new).ok_or_else(not_a_key);
        }
    }
    fs::create_dir_all(dir)?;
    let seed = Zeroizing::new(crate::crypto::random_bytes::<32>());
    // Written whole to a temporary file of its own, synced, then linked in place.
    let tag = hex::encode(crate::crypto::random_bytes::<8>());
    let tmp = dir.join(format!("{KEY_FILE}.{tag}.tmp"));
    let mut file = fs::OpenOptions::new();
    file.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut file, 0o600);
    let mut file = file.open(&tmp)?;
    std::io::Write::write_all(&mut file, hex::encode(*seed).as_bytes())?;
    file.sync_all()?;
    // A link fails if the key exists, so two programs started together keep the first key.
    let linked = fs::hard_link(&tmp, &path);
    let _ = fs::remove_file(&tmp);
    match linked {
        // The folder is synced too, so a power cut can't lose a key already signed with.
        Ok(()) => {
            use crate::store::Storage;
            crate::store::RealDisk.sync_parent(&path)?;
            Ok(seed)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => self::seed(dir),
        Err(e) => Err(e.into()),
    }
}

/// Replace an unfinished key file under a lock file, checking it again once the lock is held,
/// so witnesses started together all end up with the one key that is on disk.
fn replace_unfinished(dir: &Path) -> Result<Zeroizing<[u8; 32]>, VathiDbError> {
    let lock = dir.join(format!("{KEY_FILE}.replacing"));
    let started = std::time::Instant::now();
    loop {
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock)
        {
            Ok(_) => break,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                // A lock left by a crashed start is cleared after a while.
                if started.elapsed() > std::time::Duration::from_secs(10) {
                    let _ = fs::remove_file(&lock);
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(e) => return Err(e.into()),
        }
    }
    let path = dir.join(KEY_FILE);
    let still = fs::read(&path).map(|b| b.trim_ascii().len() < 64 && !b.trim_ascii().is_empty());
    if matches!(still, Ok(true)) {
        let _ = fs::remove_file(&path);
    }
    let result = seed(dir);
    let _ = fs::remove_file(&lock);
    result
}
