//! Raw public keys for the tests, and certificates.
#![allow(dead_code)] // Each test has some of it.

mod certificates;

#[allow(unused_imports)]
pub use certificates::*;

/// A key pair, in hex.
pub struct Keys {
    public: &'static str,
    private: &'static str,
}

impl Keys {
    pub fn public(&self) -> Vec<u8> {
        decode(self.public)
    }

    pub fn private(&self) -> Vec<u8> {
        decode(self.private)
    }

    /// The public key of the curve P-256 as a compressed point: one coordinate, and whether the other is
    /// even (SEC 1, section 2.3.3).
    pub fn compressed(&self) -> Vec<u8> {
        let public = self.public();
        let (before, point) = public.split_at(public.len() - 65);
        let algorithm = &before[2..before.len() - 3];
        let sign = 2 + (point[64] & 1);
        let bits = tlv(0x03, &[&[0, sign], &point[1..33]]);
        tlv(SEQUENCE, &[algorithm, &bits])
    }
}

fn decode(hex: &str) -> Vec<u8> {
    let byte = |at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap();
    (0..hex.len()).step_by(2).map(byte).collect()
}

/// The client's in the example of LwM2M Core 1.1, table F.-4. The private key is an ECPrivateKey (RFC
/// 5915), though the table says that it is PKCS #8.
pub const DEVICE: Keys = Keys {
    public: "3059301306072a8648ce3d020106082a8648ce3d03010703420004a09dcb1bc739e7f19afa9adcb1944968bf\
     ba73efcec29b50486eb44d1b29c193449970a3736830cb2bd5d7ec05d2bd1fc07b6df5e48b54ce77a6a7229c\
     3a91c2",
    private: "307702010104209f352da16495748e146fcb5370b8e96d292ced5567a8fae55a22bb67d91651b8a00a06082a\
     8648ce3d030107a14403420004a09dcb1bc739e7f19afa9adcb1944968bfba73efcec29b50486eb44d1b29c1\
     93449970a3736830cb2bd5d7ec05d2bd1fc07b6df5e48b54ce77a6a7229c3a91c2",
};

/// The private key is a OneAsymmetricKey (RFC 5958), as in those that follow.
pub const SERVER: Keys = Keys {
    public: "3059301306072a8648ce3d020106082a8648ce3d0301070342000438a0233e1dbcbfc26aa1e05eafa3d50df9\
     65a72f8f8b9902a128383c618bef82c2d362ee0d331afec6eed21ba7d86bbb1f85930effc4bd33773f82aab4\
     170649",
    private: "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b0201010420532018894c3a69ec\
     7cfaaaf3394f59164d7d7973bd122f6d9067c8a9b52bf6c0a1440342000438a0233e1dbcbfc26aa1e05eafa3\
     d50df965a72f8f8b9902a128383c618bef82c2d362ee0d331afec6eed21ba7d86bbb1f85930effc4bd33773f\
     82aab4170649",
};

/// Of neither of the two.
pub const OTHER: Keys = Keys {
    public: "3059301306072a8648ce3d020106082a8648ce3d030107034200044b65cf0815857608cbf6ea761579e83797\
     70bff583dd32924aa0324722d04ee95073b054214a0b291abd1ab4b90ecf4949cb0f64f405023e05df0fa3b0\
     2a50cb",
    private: "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b02010104209d6b47066a545b3a\
     888b781d7a432fb0408a3046f1fa3fb3c882259ad0dcace6a144034200044b65cf0815857608cbf6ea761579\
     e8379770bff583dd32924aa0324722d04ee95073b054214a0b291abd1ab4b90ecf4949cb0f64f405023e05df\
     0fa3b02a50cb",
};

/// Of another curve.
pub const P384: Keys = Keys {
    public: "3076301006072a8648ce3d020106052b8104002203620004f1eaf644307e155376da31ab319e7ebda0648e91\
     2ce76308a705b0a4f4b2e0c1c1b5a6076f361071606194069862e6bde309f63f3e05276916e0e27248104947\
     4d8d71dcb879d6f66725371f6ab754c4b6c3be9c669619bdce2fdf060732bcb9",
    private: "3081b6020100301006072a8648ce3d020106052b8104002204819e30819b02010104306ec7b0662d6d4432d2\
     ed1f8d15a2d3be5430b09140219bc83a5d9202c55f995db607dfac074f502f51a52d60be9f6a86a164036200\
     04f1eaf644307e155376da31ab319e7ebda0648e912ce76308a705b0a4f4b2e0c1c1b5a6076f361071606194\
     069862e6bde309f63f3e05276916e0e272481049474d8d71dcb879d6f66725371f6ab754c4b6c3be9c669619\
     bdce2fdf060732bcb9",
};

/// A public key of a kind that DTLS here does not have.
pub const ED25519: &str =
    "302a300506032b657003210041f98d4ffcafa9e78bf8b6ae76025aa862f503f357d46beb0f78d348093beaa8";

pub fn ed25519() -> Vec<u8> {
    decode(ED25519)
}
