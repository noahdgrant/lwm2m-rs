//! The randomness of the sessions.
//!
//! `dimpl` takes it from a `static`, and the application gives a source of its own to each client.
//! So there is one generator for all of them, and each session adds from its client's source to it.

use core::{cell::RefCell, fmt};

use dimpl::{CryptoError, CryptoOperation, crypto::SecureRandom};
use embassy_sync::blocking_mutex::{Mutex, raw::CriticalSectionRawMutex};
use rand::{Rng, SeedableRng, rngs::StdRng};

/// There is none until the first session.
static GENERATOR: Mutex<CriticalSectionRawMutex, RefCell<Option<StdRng>>> =
    Mutex::new(RefCell::new(None));

/// Adds 32 bytes of a source. The generator is then as good as the best that it ever got.
pub fn add(fill: impl FnOnce(&mut [u8])) {
    let mut seed = [0; 32];
    fill(&mut seed);
    GENERATOR.lock(|generator| {
        let mut generator = generator.borrow_mut();
        if let Some(generator) = generator.as_mut() {
            let mut before = [0; 32];
            generator.fill_bytes(&mut before);
            for (byte, before) in seed.iter_mut().zip(before) {
                *byte ^= before;
            }
        }
        *generator = Some(StdRng::from_seed(seed));
    });
}

pub struct Generator;

impl fmt::Debug for Generator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Generator")
    }
}

impl SecureRandom for Generator {
    fn fill(&self, bytes: &mut [u8]) -> Result<(), CryptoError> {
        GENERATOR.lock(|generator| {
            let mut generator = generator.borrow_mut();
            let generator = generator.as_mut();
            // Never something that is not random.
            let generator =
                generator.ok_or(CryptoError::OperationFailed(CryptoOperation::FillRandom))?;
            generator.fill_bytes(bytes);
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_source_that_is_always_the_same_does_not_repeat_the_numbers_of_another() {
        let draw = || {
            let mut bytes = [0; 32];
            Generator.fill(&mut bytes).unwrap();
            bytes
        };
        add(|seed| seed.fill(1));
        let first = draw();
        assert_ne!(first, draw());
        add(|seed| seed.fill(1));
        assert_ne!(first, draw());
    }
}
