//! An authority that both sides trust, and certificates that lead to it.

use base64::{Engine, prelude::BASE64_STANDARD};
use lwm2m_tokio::{Certificate, CertificateKeyPair};

use crate::keys::{
    CLIENT_AUTH, DEVICE, DNS_NAME, IP_ADDRESS, Keys, P384, SERVER, SERVER_AUTH, SIGNS,
    SIGNS_CERTIFICATES, Template,
};

/// The name of the server besides its address, which is 127.0.0.1.
pub const SERVER_NAME: &str = "lwm2m.example.com";

/// The certificate of the authority.
pub fn root() -> Vec<u8> {
    let root = Template::new("root", &P384).authority();
    root.usage(SIGNS_CERTIFICATES).self_signed(&P384)
}

/// That of another below it.
pub fn middle() -> Vec<u8> {
    let middle = Template::new("middle", &DEVICE).authority_over(0);
    middle.usage(SIGNS_CERTIFICATES).signed_by("root", &P384)
}

fn server() -> Template {
    let names = [
        (DNS_NAME, SERVER_NAME.as_bytes()),
        (IP_ADDRESS, &[127, 0, 0, 1]),
    ];
    let server = Template::new(SERVER_NAME, &SERVER).names(&names);
    server.usage(SIGNS).purpose(SERVER_AUTH)
}

fn client(name: &str, keys: &Keys) -> Template {
    let client = Template::new(name, keys);
    client.usage(SIGNS).purpose(CLIENT_AUTH)
}

/// That of a server, which the authority in the middle has signed.
pub fn server_below_middle() -> Vec<u8> {
    server().signed_by("middle", &DEVICE)
}

/// That of a server, which the root has signed itself.
pub fn server_below_root() -> Vec<u8> {
    server().signed_by("root", &P384)
}

/// That of a client, which the root has signed itself.
pub fn client_below_root(name: &str, keys: &Keys) -> Vec<u8> {
    client(name, keys).signed_by("root", &P384)
}

/// What a server or a client shows when the authority in the middle has signed its certificate.
fn with_middle(certificate: Vec<u8>, keys: &Keys) -> CertificateKeyPair {
    let certificate = Certificate::new(certificate).unwrap();
    let own = CertificateKeyPair::new(certificate, keys.private()).unwrap();
    own.with_authorities([Certificate::new(middle()).unwrap()])
}

pub fn own_of_server() -> CertificateKeyPair {
    with_middle(server_below_middle(), &SERVER)
}

pub fn own_of_client(name: &str, keys: &Keys) -> CertificateKeyPair {
    with_middle(client(name, keys).signed_by("middle", &DEVICE), keys)
}

/// The same as [`own_of_server`] in PEM, for the options of a demo.
pub fn chain_of_server() -> String {
    let pem = |der: Vec<u8>| {
        let text = BASE64_STANDARD.encode(der);
        let lines = text.as_bytes().chunks(64);
        let lines: Vec<_> = lines.map(|line| str::from_utf8(line).unwrap()).collect();
        let lines = lines.join("\n");
        format!("-----BEGIN CERTIFICATE-----\n{lines}\n-----END CERTIFICATE-----\n")
    };
    pem(server_below_middle()) + &pem(middle())
}
