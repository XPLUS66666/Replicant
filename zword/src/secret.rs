//! Key material that is cleared when it is dropped.
//!
//! The crate has no `zeroize` dependency, so this module provides the small
//! part of it that zword needs: [`wipe`] overwrites a buffer with volatile
//! writes followed by a compiler fence, which the optimiser may not remove
//! as dead stores, and the wrappers below call it on drop. Their `Debug`
//! output never shows the bytes.
//!
//! Limits, stated plainly: copies the program made before a value was
//! wrapped (a moved array, a reallocated `Vec`, a request `String` held by a
//! caller, registers and spilled stack slots) are not reached; the memory is
//! not locked, so it may be paged to disk; and the derive-free types keep
//! one owner so that copies are not made implicitly.

#![allow(unsafe_code)]

use std::fmt;
use std::sync::atomic::{Ordering, compiler_fence};

/// Overwrite `bytes` with zeros in a way the compiler keeps.
pub(crate) fn wipe(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        // SAFETY: `byte` is a valid, aligned, exclusive reference to an
        // initialised `u8`, so a volatile write through it is sound. Volatile
        // is used only so the store is not elided as dead.
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Clear and release the text of a `String` (for example a hex key).
pub(crate) fn wipe_string(text: &mut String) {
    let mut bytes = std::mem::take(text).into_bytes();
    wipe(&mut bytes);
}

/// A fixed-size key cleared on drop.
pub struct Secret<const N: usize>([u8; N]);

impl<const N: usize> Secret<N> {
    pub fn new(bytes: [u8; N]) -> Self {
        Self(bytes)
    }

    pub fn expose(&self) -> &[u8; N] {
        &self.0
    }
}

impl<const N: usize> Drop for Secret<N> {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

impl<const N: usize> fmt::Debug for Secret<N> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Secret([redacted; {N}])")
    }
}

/// A variable-size key or decrypted key buffer cleared on drop.
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    /// Append within the reserved capacity: growing would leave a freed
    /// copy of the bytes behind, so callers reserve the full size first.
    pub(crate) fn push(&mut self, byte: u8) {
        debug_assert!(
            self.0.len() < self.0.capacity(),
            "secret buffer would reallocate"
        );
        self.0.push(byte);
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        // Clear the whole allocation, not only the initialised length.
        let capacity = self.0.capacity();
        self.0.resize(capacity, 0);
        wipe(&mut self.0);
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "SecretBytes([redacted; {}])", self.0.len())
    }
}

/// Key text (such as a hex IV+key argument) cleared on drop.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SecretText(String);

impl SecretText {
    pub fn new(text: String) -> Self {
        Self(text)
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl From<String> for SecretText {
    fn from(text: String) -> Self {
        Self(text)
    }
}

impl From<&str> for SecretText {
    fn from(text: &str) -> Self {
        Self(text.to_owned())
    }
}

impl Drop for SecretText {
    fn drop(&mut self) {
        wipe_string(&mut self.0);
    }
}

impl fmt::Debug for SecretText {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretText([redacted])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wipe_clears_every_byte_and_debug_never_shows_key_bytes() {
        let mut buffer = vec![0xa5_u8; 64];
        wipe(&mut buffer);
        assert!(buffer.iter().all(|&byte| byte == 0));

        let key = Secret::new([0x41_u8; 32]);
        let shown = format!("{key:?}");
        assert!(!shown.contains("65") && !shown.contains("41") && !shown.contains('A'));
        assert_eq!(key.expose()[0], 0x41);

        let bytes = SecretBytes::new(vec![0x42; 16]);
        assert!(!format!("{bytes:?}").contains("66"));
        let text = SecretText::from("00112233445566778899aabbccddeeff");
        assert!(!format!("{text:?}").contains("0011"));
        assert_eq!(text.clone().expose(), text.expose());

        let mut owned = String::from("deadbeef");
        wipe_string(&mut owned);
        assert!(owned.is_empty());
    }
}
