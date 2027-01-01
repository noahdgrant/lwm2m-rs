//! Handshakes that end with an alert, also where the library finds what is wrong (RFC 5246, section 7.2.2).

use dtls::{
    CryptoError, SecurityError,
    crypto::{HashAlgorithm, HmacProvider},
};

use super::{
    raw_public_keys::{HERE, flight},
    *,
};

const HANDSHAKE_FAILURE: u8 = 40;

/// What a datagram says that has only a fatal alert, which is not encrypted.
fn fatal(datagram: &[u8]) -> u8 {
    assert_eq!(datagram.len(), 15);
    assert_eq!((datagram[0], datagram[4], datagram[13]), (ALERT, 0, FATAL));
    datagram[14]
}

#[test]
fn a_handshake_without_the_extended_master_secret_ends_with_an_alert() {
    let now = Instant::now();
    // The server, for a client that does not offer it.
    let mut server = server(DtlsConfig::default(), now);
    let mut device = Device::new(HERE, "device", now);
    let hello = without_extension(&device.take_sent()[0], EXTENDED_MASTER_SECRET);
    server.receive(device.address, &hello, now);
    device.receive(&take_sent(&mut server)[0].1, now);
    let with_cookie = device.take_sent().remove(0);
    let hello = without_extension(&with_cookie, EXTENDED_MASTER_SECRET);
    server.receive(device.address, &hello, now);
    let sent = take_sent(&mut server);
    assert_eq!(sent.len(), 1);
    assert_eq!(fatal(&sent[0].1), HANDSHAKE_FAILURE);
    assert_eq!(server.poll_timeout(), None);

    // The client, for a server that does not take it.
    server.receive(device.address, &with_cookie, now);
    let answer = take_sent(&mut server).remove(0).1;
    device.receive(&without_extension(&answer, EXTENDED_MASTER_SECRET), now);
    let error = SecurityError::ExtendedMasterSecretNotNegotiated;
    assert_eq!(device.failed, Some(error.into()));
    assert_eq!(fatal(&device.take_sent().concat()), HANDSHAKE_FAILURE);
}

/// Nobody can then tell the client whether its handshake is the first of the session for the server
/// (RFC 5746, section 1), which a client may end the handshake for (section 3.4).
#[test]
fn a_client_does_not_connect_to_a_server_without_renegotiation_info() {
    let now = Instant::now();
    let mut server = server(DtlsConfig::default(), now);
    let mut device = Device::new(HERE, "device", now);
    for _ in 0..2 {
        server.receive(device.address, &device.take_sent().remove(0), now);
        let answer = take_sent(&mut server).remove(0).1;
        // A HelloVerifyRequest comes first.
        let answer = match message(&answer).0 {
            2 => without_extension(&answer, RENEGOTIATION_INFO),
            _ => answer,
        };
        device.receive(&answer, now);
    }
    assert!(device.failed.is_some());
    assert_eq!(fatal(&device.take_sent().concat()), HANDSHAKE_FAILURE);
}

/// Computes what is in the Finished of one side wrong.
#[derive(Debug)]
struct Miscounts {
    right: &'static dyn HmacProvider,
    /// What only that is computed with (RFC 5246, section 7.4.9).
    label: &'static [u8],
}

impl HmacProvider for Miscounts {
    fn hmac(
        &self,
        hash: HashAlgorithm,
        key: &[u8],
        data: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        let length = self.right.hmac(hash, key, data, out)?;
        if data.windows(self.label.len()).any(|it| it == self.label) {
            out[0] ^= 1;
        }
        Ok(length)
    }
}

/// A client that computes the Finished with this label in another way than its server.
fn miscounting(label: &'static [u8], now: Instant) -> Device {
    let mut provider = dtls::Config::default().crypto_provider().clone();
    let right = provider.hmac_provider;
    provider.hmac_provider = Box::leak(Box::new(Miscounts { right, label }));
    let config = configure(HandshakeParams::DEFAULT, HANDSHAKE_TIMEOUT)
        .with_crypto_provider(provider)
        .with_psk_client(b"device".to_vec(), Arc::new(Only(key(&KEY))));
    Device::start(HERE, &Setup::new(config, None), now)
}

#[test]
fn a_handshake_with_a_wrong_finished_ends_with_an_alert() {
    let now = Instant::now();
    // The server, for that of a client.
    let mut to_server = server(DtlsConfig::default(), now);
    let mut device = miscounting(b"client finished", now);
    let last = flight(&mut to_server, &mut device, now);
    to_server.receive(device.address, &last, now);
    let sent = take_sent(&mut to_server);
    assert_eq!(sent.len(), 1);
    assert_eq!(fatal(&sent[0].1), DECRYPT_ERROR[1]);
    assert_eq!(to_server.poll_timeout(), None);

    // The client, for that of a server.
    let mut to_client = server(DtlsConfig::default(), now);
    let mut device = miscounting(b"server finished", now);
    let last = flight(&mut to_client, &mut device, now);
    to_client.receive(device.address, &last, now);
    for (_, datagram) in take_sent(&mut to_client) {
        device.receive(&datagram, now);
    }
    let error = SecurityError::ServerFinishedVerificationFailed;
    assert_eq!(device.failed, Some(error.into()));
    // It is encrypted, as the client has changed its keys by then.
    let sent = device.take_sent();
    assert_eq!(sent.len(), 1);
    assert_eq!((sent[0][0], sent[0][4]), (ALERT, 1));
}
