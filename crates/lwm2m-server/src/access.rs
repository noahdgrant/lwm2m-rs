use alloc::string::String;

use lwm2m_core::registration::Register;

use crate::Registration;

/// Decides who may register, and who a registration belongs to.
///
/// An endpoint name proves nothing: any client can send any name. Over a secure transport it has
/// to be checked against the identity the transport authenticated (LwM2M Transport 1.1, section
/// 5.2.6). For that, make the identity a part of the server's address type `A`, so that it is in
/// each `from` and in [`Registration::address`].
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
    /// The address may have changed since, such as behind a NAT, so compare identities and not
    /// addresses.
    fn owns(&mut self, from: &A, registration: &Registration<A>) -> bool;
}

/// Why a Register is refused (LwM2M Transport 1.1, section 6.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refusal {
    /// The endpoint name is not known, is not the one of the client's identity, or was left out
    /// with no identity that says it. The answer is 4.00.
    UnknownEndpoint,
    /// The endpoint may not register. The answer is 4.03.
    Forbidden,
}

/// Lets every client register, under the name it sends.
///
/// Whoever knows a registration's ID may update and end it. The ID cannot be guessed, but without
/// a secure transport it can be read on the network, and anyone can register under a name that is
/// in use.
///
/// Anyone can also fill the server, up to [`Config::max_registrations`](crate::Config), and keep
/// it full: a registration with a lifetime of 0 does not end by itself. Where that matters, refuse
/// such lifetimes and names that are not known in an [`Access`] of your own.
#[derive(Clone, Copy, Debug, Default)]
pub struct AllowAll;

impl<A> Access<A> for AllowAll {
    fn register(&mut self, _: &A, parameters: &Register) -> Result<String, Refusal> {
        parameters.endpoint.clone().ok_or(Refusal::UnknownEndpoint)
    }

    fn owns(&mut self, _: &A, _: &Registration<A>) -> bool {
        true
    }
}
