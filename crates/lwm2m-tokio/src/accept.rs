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
    use crate::{DtlsCredentials, DtlsListener};

    /// `C` is the connector that the endpoint has for an account.
    pub struct Accept<C> {
        pub listener: DtlsListener,
        /// How to let the server of an account connect, if it is one with DTLS.
        pub credentials: fn(C) -> Option<DtlsCredentials>,
    }

    impl<C> Accept<C> {
        /// Whether the server of this account can connect.
        pub fn takes(&self, connector: C) -> bool {
            (self.credentials)(connector).is_some()
        }

        pub async fn next(&mut self, is_open: bool, buffer: &mut [u8]) -> Arrived {
            self.listener.next(is_open, buffer).await
        }

        /// Goes on with the handshake that begins, if there is an account for it.
        pub fn begin(&mut self, connector: Option<C>) {
            self.listener.begin(connector.and_then(self.credentials));
        }

        pub async fn send(&mut self, datagram: &[u8]) {
            self.listener.send(datagram).await;
        }

        pub fn close(&mut self) {
            self.listener.close();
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

        pub async fn send(&mut self, _: &[u8]) {
            match self.0 {}
        }

        pub fn close(&mut self) {
            match self.0 {}
        }
    }
}

pub use listening::Accept;
