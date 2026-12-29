//! What the driver of an [`Endpoint`](crate::Endpoint) has of the port where the device lets its
//! bootstrap server connect.

/// What came there next.
#[cfg_attr(not(feature = "dtls"), allow(dead_code))]
pub enum Arrived {
    /// Somebody begins a handshake, which waits for the credentials of the account.
    Handshake,
    /// The bootstrap server has sent this, the first of a session if that `is_new`.
    Datagram { length: usize, is_new: bool },
    /// The session has ended.
    Ended,
}

#[cfg(feature = "dtls")]
mod listening {
    use super::Arrived;
    use crate::{DtlsConnector, DtlsListener};

    /// `C` is the connector that the endpoint has for an account.
    pub struct Accept<C> {
        pub listener: DtlsListener,
        /// What the device has of the server of an account, if that is one with DTLS.
        pub account: fn(C) -> Option<DtlsConnector>,
    }

    impl<C> Accept<C> {
        /// Whether the server of this account can connect.
        pub fn takes(&self, connector: C) -> bool {
            (self.account)(connector).is_some()
        }

        pub async fn next(&mut self, is_open: bool, buffer: &mut [u8]) -> Arrived {
            self.listener.next(is_open, buffer).await
        }

        /// Goes on with the handshake that begins, if there is an account for it.
        pub fn begin(&mut self, connector: Option<C>) {
            self.listener.begin(connector.and_then(self.account));
        }

        /// Gives whether it was sent.
        pub async fn send(&mut self, datagram: &[u8]) -> bool {
            self.listener.send(datagram).await
        }

        /// Whether there is anything that belongs to an account.
        pub fn is_in_use(&mut self) -> bool {
            self.listener.is_in_use()
        }

        /// Whether that is this account.
        pub fn is_of(&self, connector: Option<C>) -> bool {
            let account = connector.and_then(self.account);
            account.is_some_and(|account| self.listener.is_of(&account))
        }

        /// Ends the session and the handshakes.
        pub fn close(&mut self) {
            self.listener.close();
        }

        /// Ends the handshakes only.
        pub fn close_handshakes(&mut self) {
            self.listener.close_handshakes();
        }
    }
}

/// There is none without DTLS.
#[cfg(not(feature = "dtls"))]
mod listening {
    use std::{convert::Infallible, marker::PhantomData};

    use super::Arrived;

    pub struct Accept<C>(Infallible, PhantomData<fn(C)>);

    impl<C> Accept<C> {
        pub fn takes(&self, _: C) -> bool {
            match self.0 {}
        }

        pub async fn next(&mut self, _: bool, _: &mut [u8]) -> Arrived {
            match self.0 {}
        }

        pub fn begin(&mut self, _: Option<C>) {
            match self.0 {}
        }

        pub async fn send(&mut self, _: &[u8]) -> bool {
            match self.0 {}
        }

        pub fn is_in_use(&mut self) -> bool {
            match self.0 {}
        }

        pub fn is_of(&self, _: Option<C>) -> bool {
            match self.0 {}
        }

        pub fn close(&mut self) {
            match self.0 {}
        }

        pub fn close_handshakes(&mut self) {
            match self.0 {}
        }
    }
}

pub use listening::Accept;
