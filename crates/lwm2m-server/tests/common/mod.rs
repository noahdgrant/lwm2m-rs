//! Devices that answer what the test says, and a server that they reach without a network.

#![allow(dead_code)] // Not every test uses all of it.

use std::{cell::Cell, time::Duration};

use lwm2m_core::{
    blockwise::{Event as Received, Params, Transfers},
    coap::{
        CoapOption, ContentFormat, MessageClass, MessageType, Packet, RequestType, ResponseType,
    },
};
use lwm2m_server::{Access, AnyNameFromAnywhere, Config, Event, RegistrationId, Server};

pub type Address = u16;
pub type TestServer<P = AnyNameFromAnywhere> = Server<Address, fn(&mut [u8]), P>;

pub const START: Duration = Duration::from_secs(1000);

pub fn seconds(seconds: u64) -> Duration {
    Duration::from_secs(seconds)
}

/// Not random, but different each time, and the same in every run of a test.
pub fn count(bytes: &mut [u8]) {
    std::thread_local!(static NEXT: Cell<u64> = const { Cell::new(1) });
    let mut next = NEXT.replace(NEXT.get() + 1);
    for byte in bytes {
        *byte = (next & 63) as u8;
        next >>= 6;
    }
}

pub fn server_with(config: Config) -> TestServer {
    Server::with_access(config, count as fn(&mut [u8]), AnyNameFromAnywhere)
}

pub fn server() -> TestServer {
    server_with(Config::default())
}

pub fn events<P: Access<Address>>(server: &mut TestServer<P>) -> Vec<Event<Address>> {
    std::iter::from_fn(|| server.poll_event()).collect()
}

/// A device's end of the network.
pub struct Device {
    pub address: Address,
    pub transfers: Transfers,
    token: u16,
}

impl Device {
    pub fn new(address: Address) -> Self {
        Self {
            address,
            transfers: Transfers::new(Params::default(), u32::from(address) << 16),
            token: 0,
        }
    }

    /// Sends the server a request such as `/rd?ep=dev`.
    pub fn send(&mut self, method: RequestType, uri: &str, payload: &str) {
        let mut request = Packet::new();
        request.header.set_type(MessageType::Confirmable);
        request.header.code = MessageClass::Request(method);
        self.token += 1;
        request.set_token(self.token.to_be_bytes().to_vec());
        let (path, query) = uri.split_once('?').unwrap_or((uri, ""));
        for segment in path.split('/').skip(1) {
            request.add_option(CoapOption::UriPath, segment.into());
        }
        for parameter in query.split('&').filter(|text| !text.is_empty()) {
            request.add_option(CoapOption::UriQuery, parameter.into());
        }
        if !payload.is_empty() {
            request.set_content_format(ContentFormat::ApplicationLinkFormat);
            request.payload = payload.into();
        }
        self.transfers.send(request).unwrap();
    }

    /// Passes datagrams both ways until there are none. What is for another address is lost.
    /// Gives what this device received.
    pub fn exchange<P: Access<Address>>(
        &mut self,
        server: &mut TestServer<P>,
        now: Duration,
    ) -> Vec<Received> {
        loop {
            let up: Vec<_> = std::iter::from_fn(|| self.transfers.poll_transmit(now)).collect();
            for datagram in &up {
                server.receive(self.address, datagram, now);
            }
            let down: Vec<_> = std::iter::from_fn(|| server.poll_transmit(now)).collect();
            for (_, datagram) in down.iter().filter(|(to, _)| *to == self.address) {
                self.transfers.receive(datagram, now);
            }
            if up.is_empty() && down.is_empty() {
                return std::iter::from_fn(|| self.transfers.poll_event()).collect();
            }
        }
    }

    /// Sends the server a request, and gives the code of its answer.
    pub fn ask(
        &mut self,
        server: &mut TestServer,
        method: RequestType,
        uri: &str,
        payload: &str,
        now: Duration,
    ) -> Packet {
        self.send(method, uri, payload);
        let events = self.exchange(server, now);
        let response = events.into_iter().find_map(|event| match event {
            Received::Response(response) => Some(response),
            _ => None,
        });
        response.unwrap()
    }

    pub fn register(
        &mut self,
        server: &mut TestServer,
        query: &str,
        objects: &str,
    ) -> RegistrationId {
        let uri = format!("/rd?{query}");
        let created = self.ask(server, RequestType::Post, &uri, objects, START);
        assert_eq!(created.header.get_code(), "2.01");
        let location = created.get_option(CoapOption::LocationPath).unwrap();
        location.back().unwrap().as_slice().try_into().unwrap()
    }

    /// The one request the server has sent.
    pub fn asked<P: Access<Address>>(
        &mut self,
        server: &mut TestServer<P>,
        now: Duration,
    ) -> Packet {
        let mut events = self.exchange(server, now);
        events.retain(|event| matches!(event, Received::Request(_)));
        match &events[..] {
            [Received::Request(request)] => request.clone(),
            other => panic!("{} requests", other.len()),
        }
    }

    pub fn respond<P: Access<Address>>(
        &mut self,
        server: &mut TestServer<P>,
        request: &Packet,
        response: Packet,
        now: Duration,
    ) {
        self.transfers.respond(request, response).unwrap();
        self.exchange(server, now);
    }
}

pub fn response(code: ResponseType) -> Packet {
    let mut response = Packet::new();
    response.header.code = MessageClass::Response(code);
    response
}

/// A 2.05 with a payload in the format with this number.
pub fn content(format: u16, payload: impl Into<Vec<u8>>) -> Packet {
    let mut response = response(ResponseType::Content);
    let format = [(format >> 8) as u8, format as u8];
    response.add_option(CoapOption::ContentFormat, format.to_vec());
    response.payload = payload.into();
    response
}
