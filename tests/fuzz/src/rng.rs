//! Randomness that is the same for the same seed, and changes to what is valid.

use std::time::Duration;

/// Xorshift.
pub struct Rng(u64);

/// What the clients and the servers take their random bytes from.
pub type Random = Box<dyn FnMut(&mut [u8])>;

/// Bytes that mean something in many formats: lengths, signs, type bytes and separators.
const BYTES: &[u8] = b"\x00\x01\x07\x08\x0F\x10\x1F\x20\x40\x7F\x80\x9F\xBF\xC0\xF9\xFB\xFE\xFF/<>;,=\"'\\-.0159[]{}:";

impl Rng {
    pub fn new(seed: u64) -> Self {
        // Seeds that follow each other give nothing alike.
        let mut state = seed.wrapping_add(1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        state = (state ^ (state >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        Self((state ^ (state >> 27)) | 1)
    }

    /// Another source, whose bytes depend on this one.
    pub fn source(&mut self) -> Random {
        let mut source = Self::new(self.next());
        Box::new(move |bytes| source.fill(bytes))
    }

    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Less than `limit`, which is not 0.
    pub fn below(&mut self, limit: usize) -> usize {
        ((self.next() >> 11) % limit as u64) as usize
    }

    pub fn percent(&mut self, chance: usize) -> bool {
        self.below(100) < chance
    }

    pub fn pick<T: Clone>(&mut self, from: &[T]) -> T {
        from[self.below(from.len())].clone()
    }

    pub fn maybe<T>(&mut self, chance: usize, make: impl FnOnce(&mut Self) -> T) -> Option<T> {
        self.percent(chance).then(|| make(self))
    }

    pub fn millis(&mut self, limit: usize) -> Duration {
        Duration::from_millis(self.below(limit) as u64)
    }

    pub fn fill(&mut self, bytes: &mut [u8]) {
        bytes.fill_with(|| self.next() as u8);
    }

    pub fn bytes(&mut self, limit: usize) -> Vec<u8> {
        let mut bytes = vec![0; self.below(limit)];
        self.fill(&mut bytes);
        bytes
    }

    /// An ID: mostly a small one, so that two are often the same.
    pub fn id(&mut self) -> u16 {
        match self.below(20) {
            0 => self.pick(&[255, 256, 65534]),
            1 => self.below(65535) as u16,
            _ => self.below(12) as u16,
        }
    }

    /// Any number, but often one at the edge of a type.
    pub fn number(&mut self) -> u64 {
        let edge = 1u64 << self.below(64);
        match self.below(4) {
            0 => edge,
            1 => edge - 1,
            2 => edge.wrapping_neg(),
            _ => self.next() >> self.below(64),
        }
    }

    pub fn float(&mut self) -> f64 {
        match self.below(6) {
            0 => self.pick(&[
                0.0,
                -0.0,
                f64::MAX,
                f64::MIN_POSITIVE,
                5e-324,
                f64::INFINITY,
                f64::NAN,
                1e22,
                0.1,
            ]),
            1 => f64::from_bits(self.next()),
            2 => f64::from(f32::from_bits(self.next() as u32)),
            3 => self.number() as i64 as f64,
            _ => self.below(100_000) as f64 / 100.0 - 300.0,
        }
    }

    /// Text of mostly ASCII, with what has to be escaped somewhere.
    pub fn text(&mut self, limit: usize) -> String {
        let length = self.below(limit);
        (0..length)
            .map(|_| match self.below(12) {
                0 => self.pick(&[
                    '"', '\\', '\n', '\0', '\u{7f}', '\'', '<', '>', ',', ';', '=',
                ]),
                1 => self.pick(&['é', '€', '\u{1F600}', '\u{FEFF}', '\u{2028}', '\u{FFFF}']),
                _ => char::from(b' ' + self.below(95) as u8),
            })
            .collect()
    }

    /// Changes a few bytes. `words` are what the format is made of.
    pub fn mutate(&mut self, bytes: &mut Vec<u8>, words: &[&str]) {
        for _ in 0..self.pick(&[1, 1, 1, 2, 5]) {
            let at = self.below(bytes.len() + 1);
            let end = (at + 1 + self.below(8)).min(bytes.len());
            let to = self.below(bytes.len() + 1);
            match self.below(10) {
                0 | 1 if at < bytes.len() => bytes[at] ^= 1 << self.below(8),
                2 | 3 if at < bytes.len() => bytes[at] = self.pick(BYTES),
                4 if at < bytes.len() => {
                    bytes[at] = bytes[at].wrapping_add(self.pick(&[1, 0xFF]));
                }
                5 => bytes.insert(at, self.pick(BYTES)),
                6 => {
                    bytes.drain(at..end);
                }
                // A part that is there already, somewhere else.
                7 => {
                    let end = (at + 1 + self.below(40)).min(bytes.len());
                    let part = bytes[at..end].to_vec();
                    bytes.splice(to..to, part);
                }
                8 if self.percent(20) => bytes.truncate(at),
                _ if !words.is_empty() => {
                    let word = self.pick(words);
                    bytes.splice(at..at, word.bytes());
                }
                _ => {
                    let more = self.bytes(5);
                    bytes.splice(at..at, more);
                }
            }
        }
    }

    /// The same for text.
    pub fn mutate_text(&mut self, text: &str, words: &[&str]) -> String {
        let mut bytes = text.as_bytes().to_vec();
        self.mutate(&mut bytes, words);
        String::from_utf8_lossy(&bytes).into_owned()
    }
}
