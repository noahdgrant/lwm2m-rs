//! The handshakes that a server starts, with devices that let it.

use std::{io, net::SocketAddr, sync::Arc, time::Instant};

use dtls::CachedCertificate;
use lwm2m_core::dtls::FATAL;

use super::{
    DtlsPeer,
    cached::{Accepted, Attempt, Cached},
    credentials::{Claim, Expected},
    names::ServerName,
    session::{ClientOptions, Output, Own, Proof, Session, Setup, io_error},
    sessions::{MAX_HANDSHAKE_DATAGRAM, Made, Sessions, Timer},
};
use crate::{Alert, UdpPeer};

/// A device that a [`DtlsServer`](crate::DtlsServer) connects to, and who it has to be: see
/// [`DtlsHandle::connect`](crate::DtlsHandle::connect).
///
/// The server has the rest already, in its [`DtlsCredentials`](crate::DtlsCredentials): the keys of
/// the devices, and what it shows them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DtlsDevice {
    pub(super) address: SocketAddr,
    who: Who,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Who {
    PreSharedKey(Vec<u8>),
    RawPublicKey(Arc<str>),
    Certificate(Arc<str>),
}

impl DtlsDevice {
    /// The one with the pre-shared key of this identity, which is that in the device's account of the
    /// bootstrap server. The server sends it, without encryption, and both have to have the key. No
    /// other server should have that key: [`DtlsHandle::connect`](crate::DtlsHandle::connect) says what
    /// can come of it.
    pub fn with_pre_shared_key(address: SocketAddr, identity: impl Into<Vec<u8>>) -> Self {
        let who = Who::PreSharedKey(identity.into());
        Self { address, who }
    }

    /// The one with a raw public key that the server knows as that of this endpoint
    /// ([`DtlsCredentials::with_raw_public_keys`](crate::DtlsCredentials::with_raw_public_keys)).
    pub fn with_raw_public_key(address: SocketAddr, endpoint: &str) -> Self {
        let who = Who::RawPublicKey(endpoint.into());
        Self { address, who }
    }

    /// The one with a certificate that is that of this endpoint by the server's
    /// [`DtlsCredentials`](crate::DtlsCredentials). It is checked as that of a device that connects by
    /// itself.
    ///
    /// When the endpoint name is a DNS name, the certificate also has to have that name, as whoever
    /// connects compares it (LwM2M 1.0.2, sections 7.1.6 and 7.1.9). A name such as
    /// `urn:dev:ops:32473-1` is none, and then what the credentials say is enough.
    pub fn with_certificate(address: SocketAddr, endpoint: &str) -> Self {
        let who = Who::Certificate(endpoint.into());
        Self { address, who }
    }
}

/// A handshake that this side has started.
pub struct Call {
    number: u64,
    device: DtlsDevice,
    pub session: Session,
    /// Who it is, if that is known before: whoever has the pre-shared key.
    claim: Option<Claim>,
    /// What was offered to a device with a certificate.
    attempt: Option<Attempt>,
    /// The last that came and was not encrypted, so that it may be forged.
    alert: Option<Alert>,
    /// When it has something to do. It is in the timers of the [`Sessions`].
    timer: Instant,
}

/// Another has asked for a handshake with the same address.
pub fn replaced() -> io::Error {
    let error = "another call for the address of the device has taken its place";
    io::Error::new(io::ErrorKind::ConnectionAborted, error)
}

impl Call {
    pub fn number(&self) -> u64 {
        self.number
    }
}

impl Sessions {
    /// Starts a handshake with a device at this address, and gives its number. One that is under way
    /// goes on, as an answer to that would confuse the next. When it is with another device it ends.
    pub fn call(&mut self, to: UdpPeer, device: &DtlsDevice, now: Instant) -> io::Result<u64> {
        if let Some(call) = self.calls.get(&to).filter(|call| call.device == *device) {
            return Ok(call.number);
        }
        let (cached, attempt) = self.begin_with(device).unzip();
        let offered = attempt.as_ref().and_then(|it| it.offered.clone());
        let (setup, claim) = self.setup_for(device, offered)?;
        self.hang_up(&to, replaced);
        if self.calls.len() >= self.limits.max_handshakes.max(1) {
            let error = "too many handshakes with devices are under way";
            return Err(io::Error::new(io::ErrorKind::QuotaExceeded, error));
        }
        let (session, output) = Session::client(&setup, None, now).map_err(io_error)?;
        self.remember(device, cached);
        self.count += 1;
        let number = self.count;
        let timer = session.timeout;
        self.timers.insert((timer, Timer::Call(to)));
        let call = Call {
            number,
            device: device.clone(),
            session,
            claim,
            attempt,
            alert: None,
            timer,
        };
        self.calls.insert(to, call);
        self.after_call(to, output, now);
        Ok(number)
    }

    /// What came of the handshake with this number.
    pub fn poll_called(&mut self) -> Option<(u64, io::Result<DtlsPeer>)> {
        self.called.pop_front()
    }

    /// Begins a handshake with a device that has a certificate: what is known of that, and what to offer.
    fn begin_with(&self, device: &DtlsDevice) -> Option<(Cached, Attempt)> {
        let Who::Certificate(endpoint) = &device.who else {
            return None;
        };
        let mut cached = self.devices.get(endpoint);
        // The credentials have a certificate only for who shows it.
        let attempt = cached.begin(None);
        Some((cached, attempt))
    }

    fn remember(&mut self, device: &DtlsDevice, cached: Option<Cached>) {
        if let (Who::Certificate(endpoint), Some(cached)) = (&device.who, cached) {
            self.devices.set(endpoint, cached);
        }
    }

    fn setup_for(
        &self,
        device: &DtlsDevice,
        offered: Option<CachedCertificate>,
    ) -> io::Result<(Setup, Option<Claim>)> {
        let none = || {
            let error = "the server has no such credentials";
            io::Error::new(io::ErrorKind::NotFound, error)
        };
        let trust = self.trust.as_ref().ok_or_else(none)?;
        let suites = trust.suites.as_deref();
        // The endpoint name is what to ask for (LwM2M 1.0.2, section 7.1.6), if it is a DNS name.
        let known_as = |endpoint: &str| {
            Some(ServerName::new(endpoint)).filter(|name| name.to_ask_for().is_some())
        };
        let name = |endpoint: &str| known_as(endpoint)?.to_ask_for().map(str::to_owned);
        // One way and no other: see `Proof`.
        let (own, endpoint) = match &device.who {
            Who::PreSharedKey(identity) => {
                let key = trust.clients.find_key(identity, None).ok_or_else(none)?;
                let claim = Claim::with_pre_shared_key(identity);
                let name = claim.endpoint.as_deref().and_then(name);
                let proof = Proof::PreSharedKey(identity.clone(), key);
                let setup = Setup::client(
                    proof,
                    ClientOptions {
                        suites,
                        server_name: name,
                        handshake: trust.handshake,
                        ..ClientOptions::default()
                    },
                );
                return Ok((setup, Some(claim)));
            }
            Who::RawPublicKey(endpoint) => {
                let own = Own {
                    raw_public_key: Some(trust.own.raw_public_key.clone().ok_or_else(none)?),
                    certificate: None,
                };
                (own, endpoint)
            }
            Who::Certificate(endpoint) => {
                let own = Own {
                    raw_public_key: None,
                    certificate: Some(trust.own.certificate.clone().ok_or_else(none)?),
                };
                (own, endpoint)
            }
        };
        let (clients, relied) = trust.in_session();
        let accepted = Accepted::default();
        let expected = Expected {
            accepted: accepted.clone(),
            clients,
            endpoint: endpoint.clone(),
            name: known_as(endpoint),
        };
        let mut setup = Setup::to_device(
            own,
            Arc::new(expected),
            suites,
            name(endpoint),
            trust.handshake,
            (offered, accepted),
        );
        setup.relied = relied;
        Ok((setup, None))
    }

    /// Takes a datagram from the address of a device that is being connected to.
    pub(super) fn answered(&mut self, from: UdpPeer, datagram: &[u8], now: Instant) {
        let Some(call) = self.calls.get_mut(&from) else {
            return;
        };
        if datagram.len() > MAX_HANDSHAKE_DATAGRAM {
            return;
        }
        let output = call.session.receive(datagram, now);
        // A warning is not why a handshake fails.
        let fatal = (output.plain_alerts.iter()).rfind(|alert| alert.level() == FATAL);
        call.alert = fatal.map(|alert| Alert(alert.description())).or(call.alert);
        self.after_call(from, output, now);
    }

    /// Does what is due in a handshake, such as to send again what had no answer.
    pub(super) fn call_again(&mut self, to: UdpPeer, now: Instant) {
        if let Some(call) = self.calls.get_mut(&to) {
            let output = call.session.handle_timeout(now);
            self.after_call(to, output, now);
        }
    }

    fn after_call(&mut self, to: UdpPeer, output: Output, now: Instant) {
        let Some(call) = self.calls.get_mut(&to) else {
            return;
        };
        if !output.connected || output.failed.is_some() {
            // Also when it has failed, which tells a device that is refused.
            let sent = output.send.into_iter().map(|sent| (to, sent));
            self.send.extend(sent);
            if let Some(error) = output.failed {
                let alert = call.alert;
                return self.hang_up(&to, || match (io_error(error), alert) {
                    (error, Some(alert)) if error.kind() == io::ErrorKind::TimedOut => {
                        io::Error::new(error.kind(), alert)
                    }
                    (error, _) => error,
                });
            }
            let timer = Timer::Call(to);
            self.timers.remove(&(call.timer, timer));
            call.timer = call.session.timeout;
            self.timers.insert((call.timer, timer));
            return;
        }
        if let Some(mut call) = self.take_call(&to)
            && let Some(claim) = call.claim.take().or_else(|| call.session.take_peer())
        {
            if let Some(attempt) = call.attempt.take() {
                let (accepted, is_resumed) =
                    (call.session.take_accepted(), call.session.is_resumed());
                let cached = attempt.complete(accepted, is_resumed);
                self.remember(&call.device, Some(cached));
            }
            let made = Made {
                number: call.number,
                session: call.session,
                claim,
            };
            let peer = self.establish(to, made, output, now);
            self.called.push_back((call.number, peer));
        }
    }

    fn take_call(&mut self, to: &UdpPeer) -> Option<Call> {
        let call = self.calls.remove(to)?;
        self.timers.remove(&(call.timer, Timer::Call(*to)));
        Some(call)
    }

    /// Ends a handshake that came to nothing.
    fn hang_up(&mut self, to: &UdpPeer, why: impl FnOnce() -> io::Error) {
        if let Some(call) = self.take_call(to) {
            self.called.push_back((call.number, Err(why())));
        }
    }
}
