# Changelog

The changes that matter to those who use the crates, in the format of [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). All crates are released together with the same version, take exactly that version of each other, and follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html), except for the message layer of `lwm2m-core`, which [its documentation](https://docs.rs/lwm2m-core) names.

## [0.1.0] - Unreleased

The first release.

### Added

- LwM2M 1.0 and 1.1 over UDP, as a client and as a server.
- Register, Update and Deregister.
- Read, Write, Execute, Create, Delete, Discover and Write-Attributes, with block-wise transfers.
- The data formats text, opaque, CBOR, TLV, SenML JSON and SenML CBOR, and the JSON of LwM2M 1.0.
- Observe, as a client and as a server. The client stores notifications while the server cannot be reached.
- Values that devices send by themselves (Send), as a client and as a server.
- Read-Composite and Write-Composite, as a client and as a server, and Observe-Composite in the client. A write to several object instances is done whole or not at all, for which an object can say beforehand whether it takes the values.
- Queue Mode in the server: requests wait for a device that sleeps. The client says when the device may sleep, and until when.
- Bootstrap over UDP and DTLS, as a client and as a bootstrap server.
- DTLS 1.2 with pre-shared keys, on Tokio.
- The client on a microcontroller with Embassy, over UDP.
- The Security, Server and Device objects for the client.

[0.1.0]: https://github.com/noahdgrant/lwm2m-rs/releases/tag/v0.1.0
