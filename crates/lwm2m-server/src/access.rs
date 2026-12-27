use alloc::string::String;

use lwm2m_core::{bootstrap::BootstrapRequest, data::Node, registration::Register};

use crate::{Registration, bootstrap};

/// Decides who may register, and who a registration belongs to.
///
/// An endpoint name proves nothing: any client can send any name. Over a secure transport it has
/// to be checked against the identity the transport authenticated (LwM2M Transport 1.1, section
/// 5.2.6). For that, make the identity a part of the server's address type `A`, so that it is in
/// each `from` and in [`Registration::address`].
///
/// Without one it has to be checked against what the network authenticated (section 5.3), which only
/// the application knows: see [`NamesByAddress`].
pub trait Access<A> {
    /// Gives the endpoint name a client registers under, or refuses it.
    ///
    /// `parameters` has the name the client sent. From LwM2M 1.1 on it may be left out when the
    /// identity says it.
    ///
    /// It is called for each well-formed Register. When it allows one, an
    /// [`Event::Registered`](crate::Event::Registered) follows unless the server is full.
    fn register(&mut self, from: &A, parameters: &Register) -> Result<String, Refusal>;

    /// Whether what `from` sends is from the client that made `registration`. It is called for
    /// each Update and De-register. When it is not, the answer is 4.04, as if there were no
    /// such registration.
    ///
    /// It is also called for a Register under the name of `registration`, which this ends. When it is
    /// from the same client, its [observations](crate::Server#observations) go on with the new
    /// registration, and so do the requests that wait for a device in [Queue
    /// Mode](crate::Server#queue-mode). When it is not, all of these end, and the new client is sent
    /// none of them. The client before it may still be at its address then, so others that
    /// registered from there are not sent requests until they are heard again.
    ///
    /// [`register`](Self::register) has allowed that Register before this is called. So an `Access`
    /// that notes there who has a name now has to answer for the client that made `registration`,
    /// and not from that note.
    ///
    /// The address may have changed since, such as behind a NAT, so compare identities and not
    /// addresses. Without identities, [`NamesByAddress`] asks whether the name may come from where
    /// the client is now.
    fn owns(&mut self, from: &A, registration: &Registration<A>) -> bool;

    /// Whether to take the values that a client sends by itself (LwM2M Core 1.1, section 6.4.6).
    /// It is called for each Send that is well-formed, and only of instances the client has
    /// registered. It does not get the values that are ignored, as [`Event::Sent`](crate::Event::Sent)
    /// says, and is not called when there are no others. When it does, an [`Event::Sent`](crate::Event::Sent) follows. When it does
    /// not, the answer is 4.00, as LwM2M Transport 1.1, section 6.7, has no code for it.
    ///
    /// Values that mean nothing to the application are no reason to refuse the others. By default
    /// all are taken.
    fn takes(&mut self, registration: &Registration<A>, nodes: &[Node]) -> bool {
        let _ = (registration, nodes);
        true
    }
}

/// Why a Register or a Bootstrap-Request is refused (LwM2M Transport 1.1, section 6.7).
///
/// The answers named here are those to these two. When a bootstrap is refused later
/// ([`Provider::answered`](crate::bootstrap::Provider::answered)), or was started by the server, there
/// is nothing to answer.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refusal {
    /// The endpoint name is not known, is not the one of the client's identity, or was left out
    /// with no identity that says it. The answer is 4.00.
    UnknownEndpoint,
    /// The endpoint may not register, or be bootstrapped. The answer is 4.03.
    Forbidden,
}

/// Lets every client register and be bootstrapped, under the name it sends. Nothing checks that the
/// name is its own.
///
/// It is for tests, and for a network that authenticates nobody, where there is nothing to compare a
/// name with (LwM2M 1.0.2, section 7.1.10). LwM2M 1.1 does not allow such a network without a
/// secure transport (LwM2M Transport 1.1, section 5.3). Where the network does authenticate its
/// devices, both want the name compared with that: use [`NamesByAddress`].
///
/// Whoever knows a registration's ID may update and end it. The ID cannot be guessed, but without
/// a secure transport it can be read on the network, and anyone can register under a name that is
/// in use.
///
/// Anyone can also fill the server, up to [`Config::max_registrations`](crate::Config), and keep
/// it full: a registration with a lifetime of 0 does not end by itself. Where that matters, refuse
/// such lifetimes and names that are not known in an [`Access`] of your own.
///
/// It has no `Default`, so that only who writes its name gets it:
///
/// ```compile_fail,E0277
/// let access: lwm2m_server::AnyNameFromAnywhere = Default::default();
/// ```
#[derive(Clone, Copy, Debug)]
pub struct AnyNameFromAnywhere;

impl<A> Access<A> for AnyNameFromAnywhere {
    fn register(&mut self, _: &A, parameters: &Register) -> Result<String, Refusal> {
        parameters.endpoint.clone().ok_or(Refusal::UnknownEndpoint)
    }

    fn owns(&mut self, _: &A, _: &Registration<A>) -> bool {
        true
    }
}

/// Lets a client register and be bootstrapped only under a name that may come from its address. It is
/// for a server without DTLS, on a network that authenticates its devices.
///
/// Such a server has to compare the endpoint name with what the network authenticated (LwM2M
/// Transport 1.1, section 5.3; LwM2M 1.0.2, section 7.1.10). Only the application knows what that is,
/// such as the addresses that a private mobile network gives to its SIM cards. So it gives a function
/// that says whether a name may come from an address. Any other name is answered with 4.00.
///
/// ```
/// use std::{collections::BTreeMap, net::{IpAddr, SocketAddr}};
///
/// use lwm2m_server::NamesByAddress;
///
/// let table = BTreeMap::from([
///     ("pump-1", IpAddr::from([192, 0, 2, 1])),
///     ("pump-2", IpAddr::from([192, 0, 2, 2])),
/// ]);
/// let access = NamesByAddress::new(move |from: &SocketAddr, name: &str| {
///     // An IPv6 socket that also takes IPv4 has the address of an IPv4 client as an IPv6 one.
///     let ip = from.ip().to_canonical();
///     // The port is not compared, as it can change.
///     match ip {
///         // A network where each meter may have any address.
///         IpAddr::V4(ip) if matches!(ip.octets(), [198, 51, 100, _]) => name.starts_with("meter-"),
///         _ => table.get(name) == Some(&ip),
///     }
/// });
/// # use lwm2m_core::registration::Register;
/// # let mut access = access;
/// # let mut may = |ip: &str, name: &str| {
/// #     let from = SocketAddr::new(ip.parse().unwrap(), 5683);
/// #     lwm2m_server::Access::register(&mut access, &from, &Register::new(name, 60)).is_ok()
/// # };
/// # assert!(may("192.0.2.1", "pump-1") && may("::ffff:192.0.2.1", "pump-1"));
/// # assert!(may("198.51.100.7", "meter-7"));
/// # assert!(!may("192.0.2.2", "pump-1") && !may("198.51.100.7", "pump-1"));
/// # assert!(!may("192.0.2.1", "meter-7") && !may("192.0.2.1", "pump-3"));
/// ```
///
/// It is as good as the network is. An address proves something only where nobody can send from the
/// address of another. Devices behind one NAT have the same address, so each can take the name of
/// another there. So can those in a network where any name may come from any address. And nothing is
/// encrypted: whoever is on the path can read and change it all.
///
/// - A client that sends no name is refused with 4.00 too. It may leave it out only when it is the
///   same as an identity that the server has from the security protocol (LwM2M Core 1.1, section
///   7.3.1), and here there is none. If your network does say the name of a client, implement
///   [`Access`] and [`bootstrap::Access`] to give it.
/// - A registered device that moves to another address from which its name may come stays registered
///   with its next Update. If it registers again there, its observations and the requests that wait
///   for it go on.
/// - One that moves to any other address is answered 4.04 to an Update, as if it were not registered,
///   and 4.00 when it registers again. Its registration stays where it was until its lifetime is
///   over.
/// - The function is called for each Register, Update, De-register and Bootstrap-Request, and before
///   a bootstrap that the server [starts](bootstrap::BootstrapServer::start). It holds up the server,
///   so it may not block. When what it says changes, the registrations there are do not end:
///   [`remove`](crate::Server::remove) those that should.
#[derive(Clone, Copy, Debug)]
pub struct NamesByAddress<F>(F);

impl<F> NamesByAddress<F> {
    /// `may_come_from` gets the address and the name that a client sent, and says whether the one
    /// may have the other.
    pub fn new<A>(may_come_from: F) -> Self
    where
        F: FnMut(&A, &str) -> bool,
    {
        Self(may_come_from)
    }

    /// The name that a client sent, if it may come from there.
    fn check<A>(&mut self, from: &A, sent: Option<&str>) -> Result<String, Refusal>
    where
        F: FnMut(&A, &str) -> bool,
    {
        sent.filter(|name| self.0(from, name))
            .map(String::from)
            .ok_or(Refusal::UnknownEndpoint)
    }
}

impl<A, F: FnMut(&A, &str) -> bool> Access<A> for NamesByAddress<F> {
    fn register(&mut self, from: &A, parameters: &Register) -> Result<String, Refusal> {
        self.check(from, parameters.endpoint.as_deref())
    }

    fn owns(&mut self, from: &A, registration: &Registration<A>) -> bool {
        self.0(from, &registration.endpoint)
    }
}

impl<A, F: FnMut(&A, &str) -> bool> bootstrap::Access<A> for NamesByAddress<F> {
    fn endpoint(&mut self, from: &A, request: &BootstrapRequest) -> Result<String, Refusal> {
        self.check(from, request.endpoint.as_deref())
    }
}
