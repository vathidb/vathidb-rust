//! Password strength: a database is only as strong as the password that unlocks it.

use zeroize::Zeroizing;
use zxcvbn::{Score, zxcvbn};

use crate::VathiDbError;

/// Shortest password accepted for a new database or a password change, in characters.
pub const MIN_PASSWORD_LEN: usize = 12;

/// At least `MIN_PASSWORD_LEN` characters, and hard to guess by zxcvbn's estimate (score 3 or
/// 4 of 4), which catches common passwords, words, names, dates and keyboard patterns. A
/// password that is not valid UTF-8 is refused, so the text judged is always the exact bytes.
pub fn check_password(password: &[u8]) -> Result<(), VathiDbError> {
    let text = Zeroizing::new(
        String::from_utf8(password.to_vec()).map_err(|_| VathiDbError::WeakPassword)?,
    );
    if text.chars().count() < MIN_PASSWORD_LEN {
        return Err(VathiDbError::WeakPassword);
    }
    match zxcvbn(&text, &[]).score() {
        Score::Three | Score::Four => Ok(()),
        _ => Err(VathiDbError::WeakPassword),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weak_passwords_are_refused() {
        for weak in ["pw", "password1234", "qwertyuiop123", "aaaaaaaaaaaaaaaa"] {
            assert!(check_password(weak.as_bytes()).is_err(), "{weak}");
        }
        assert!(check_password(b"Tq8-vexed-Lunar-orbit-51").is_ok());
    }

    #[test]
    fn a_password_that_is_not_utf8_is_refused() {
        assert!(check_password(b"pass\xffword1234").is_err());
        assert!(check_password(b"Tq8-vexed-Lunar-orbit-51\xff").is_err());
    }
}
