//! A random 256-bit secret, wiped from memory when dropped.

use zeroize::Zeroizing;

use crate::encoding::is_lower_hex;

/// Shared by recovery keys and key files. The bytes live on the heap, so moving a key copies
/// only a pointer and leaves no copy of them behind on the stack.
pub(crate) struct Secret256(Box<Zeroizing<[u8; 32]>>);

impl zeroize::ZeroizeOnDrop for Secret256 {}

impl Secret256 {
    // Filled in place, so no plain copy of the bytes is left on the stack.
    pub fn generate() -> Self {
        let mut s = Secret256(Box::new(Zeroizing::new([0u8; 32])));
        getrandom::fill(&mut s.0[..]).expect("the operating system's random generator failed");
        s
    }

    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        let mut s = Secret256(Box::new(Zeroizing::new([0u8; 32])));
        s.0.copy_from_slice(bytes);
        s
    }

    pub fn from_hex(hex: &str) -> Option<Self> {
        let mut s = Secret256(Box::new(Zeroizing::new([0u8; 32])));
        is_lower_hex(hex).then_some(())?;
        hex::decode_to_slice(hex, &mut s.0[..]).ok()?;
        Some(s)
    }

    pub fn to_hex(&self) -> Zeroizing<String> {
        super::hex_text("", &self.0[..])
    }

    pub fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}
