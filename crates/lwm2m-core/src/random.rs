//! Where the randomness comes from.

/// A source of random bytes, which the caller has: nothing here can ask an operating system.
///
/// It has to be cryptographically secure. Tokens are made from it, and one that can be guessed
/// lets others forge responses (RFC 7252, section 5.3.1).
///
/// A closure or a function that fills a slice is one.
pub trait Random {
    /// Fills `bytes` with random ones.
    fn fill(&mut self, bytes: &mut [u8]);
}

impl<F: FnMut(&mut [u8])> Random for F {
    fn fill(&mut self, bytes: &mut [u8]) {
        self(bytes);
    }
}
