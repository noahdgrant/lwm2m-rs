# Changelog

## [0.2.0](https://github.com/noahdgrant/lwm2m-rs/compare/v0.1.0...v0.2.0) (2026-12-26)


### ⚠ BREAKING CHANGES

* **client:** a server can write the Current Time and the Binding ([#157](https://github.com/noahdgrant/lwm2m-rs/issues/157))
* **client:** `start` and `bootstrap` of `lwm2m_client::endpoint::Endpoint` return the new `StartError` in place of `NoAccount`. A client whose objects lack the Server or the Device object is an error.
* **server:** an observation does not end any more when its device registers again. An application that observes at each Event::Registered gets RequestError::AlreadyObserved for what goes on, and can ignore that. Config::restart_observations = false brings the old behaviour back.

### Features

* bootstrap that the bootstrap server starts ([#116](https://github.com/noahdgrant/lwm2m-rs/issues/116)) ([9102f42](https://github.com/noahdgrant/lwm2m-rs/commit/9102f42dc4c63d63d29bf67d64883922c41c049b))
* **client:** a bootstrap server can write and delete every object ([#158](https://github.com/noahdgrant/lwm2m-rs/issues/158)) ([35aef37](https://github.com/noahdgrant/lwm2m-rs/commit/35aef376eb933d54867e23e37b60e582fc60784c))
* **client:** a server can write the Current Time and the Binding ([#157](https://github.com/noahdgrant/lwm2m-rs/issues/157)) ([d9d1778](https://github.com/noahdgrant/lwm2m-rs/commit/d9d17781d9593c50eae5e6af865db2196ebc1be6))
* **client:** access rights for each server, with the Access Control object ([#126](https://github.com/noahdgrant/lwm2m-rs/issues/126)) ([901f4a7](https://github.com/noahdgrant/lwm2m-rs/commit/901f4a7e3c7d04b242e0e8fbb027f9abfa254191))
* **client:** an endpoint deletes the account of its bootstrap server when its time is over ([#162](https://github.com/noahdgrant/lwm2m-rs/issues/162)) ([83edf03](https://github.com/noahdgrant/lwm2m-rs/commit/83edf03eaa64f9df0d9c11f663b596b7df1c84eb))
* **client:** bootstrap when a DTLS alert says that the credentials are wrong ([#154](https://github.com/noahdgrant/lwm2m-rs/issues/154)) ([72620b5](https://github.com/noahdgrant/lwm2m-rs/commit/72620b58507d48fad6176f79cb5197fa564774f1))
* **client:** Connectivity Monitoring, Location and Connectivity Statistics objects ([#130](https://github.com/noahdgrant/lwm2m-rs/issues/130)) ([33e47fa](https://github.com/noahdgrant/lwm2m-rs/commit/33e47fa3aaad2917641a51a1c1e68dc6e24f8a58))
* **client:** Execute arguments in SenML, and a device of 1.0 bootstraps only when all its servers fail ([#172](https://github.com/noahdgrant/lwm2m-rs/issues/172)) ([c7ee887](https://github.com/noahdgrant/lwm2m-rs/commit/c7ee8871ecacee0e3fb133f5f59d8aba1eb85341))
* **client:** Firmware Update object that takes a package piece by piece ([#117](https://github.com/noahdgrant/lwm2m-rs/issues/117)) ([26f01ff](https://github.com/noahdgrant/lwm2m-rs/commit/26f01ffe0f829cfcf7060c1db44814a35a291885))
* **client:** the Echo option, to know that a request was made just now ([#161](https://github.com/noahdgrant/lwm2m-rs/issues/161)) ([6ac057a](https://github.com/noahdgrant/lwm2m-rs/commit/6ac057a3bbd12438ac0f853135da1270a7e0de5d))
* **client:** the order of servers, and bootstrap when registration fails ([#107](https://github.com/noahdgrant/lwm2m-rs/issues/107)) ([4677bf7](https://github.com/noahdgrant/lwm2m-rs/commit/4677bf74b7b61b462602dcad6768dff6145f65c8))
* **client:** the time of the bootstrap server's account goes on over a restart ([#173](https://github.com/noahdgrant/lwm2m-rs/issues/173)) ([275331c](https://github.com/noahdgrant/lwm2m-rs/commit/275331ce8c066acca2f2ca663528bfba907f363a))
* **embassy:** bootstrap ([b61ebd1](https://github.com/noahdgrant/lwm2m-rs/commit/b61ebd15a9309ed94d3ccbc5a266ae92fd941aea))
* **embassy:** Endpoint::run takes whatever makes an address ([#123](https://github.com/noahdgrant/lwm2m-rs/issues/123)) ([cd58a52](https://github.com/noahdgrant/lwm2m-rs/commit/cd58a520d27d01d472e67864757a9aad8d65c92e))
* **examples:** the client on a DWM3001CDK ([#113](https://github.com/noahdgrant/lwm2m-rs/issues/113)) ([8ff27a2](https://github.com/noahdgrant/lwm2m-rs/commit/8ff27a2013d4d8f6ceef7b24fea3a5750a93e5af))
* observe several paths of a device in one request (Observe-Composite) ([#165](https://github.com/noahdgrant/lwm2m-rs/issues/165)) ([b1eb0c5](https://github.com/noahdgrant/lwm2m-rs/commit/b1eb0c52370c6447ce5c127ec0c85179659c0016))
* **server:** bootstrap can ask a device what it has before it is configured ([#115](https://github.com/noahdgrant/lwm2m-rs/issues/115)) ([3989488](https://github.com/noahdgrant/lwm2m-rs/commit/3989488511976b8bfa2f5a472563fe9520d727c5))
* **server:** observations go on when a device registers again ([#147](https://github.com/noahdgrant/lwm2m-rs/issues/147)) ([2744540](https://github.com/noahdgrant/lwm2m-rs/commit/274454094e0f3f616ecc1884c093466ec75a9e9b))
* **server:** say which endpoint names may come from which addresses ([#155](https://github.com/noahdgrant/lwm2m-rs/issues/155)) ([63aed5e](https://github.com/noahdgrant/lwm2m-rs/commit/63aed5e019fda1c3e7bf86c5e0a8ba306458ed4a))
* **tokio:** a bootstrap that stores the new configuration before it is used, with `run_with_store` ([b61ebd1](https://github.com/noahdgrant/lwm2m-rs/commit/b61ebd15a9309ed94d3ccbc5a266ae92fd941aea))
* **tokio:** register again when the address of the device changes ([#148](https://github.com/noahdgrant/lwm2m-rs/issues/148)) ([767af4e](https://github.com/noahdgrant/lwm2m-rs/commit/767af4ee99bae9af312f502dfdf42c298dfe9e4e))


### Bug Fixes

* **client:** 4.05 for what cannot be executed and for a malformed path, and an error without a Server or Device object ([#156](https://github.com/noahdgrant/lwm2m-rs/issues/156)) ([07826a4](https://github.com/noahdgrant/lwm2m-rs/commit/07826a4830b5e57d7deb263ff32405b2478401e5))
* **client:** a flood of Disable or of writes costs few registrations and hides no other event ([#164](https://github.com/noahdgrant/lwm2m-rs/issues/164)) ([3f99028](https://github.com/noahdgrant/lwm2m-rs/commit/3f9902889aefbe538277243972b37a4e71c69ce8))
* **client:** a flood of requests that are not confirmable costs few Updates and no events of its own ([#159](https://github.com/noahdgrant/lwm2m-rs/issues/159)) ([2994c8d](https://github.com/noahdgrant/lwm2m-rs/commit/2994c8dbc433c0ac515c0c80c14a903f4ef72d26))
* **client:** a limit for the Updates that servers cause, and no events or failed attempts from a flood ([2994c8d](https://github.com/noahdgrant/lwm2m-rs/commit/2994c8dbc433c0ac515c0c80c14a903f4ef72d26))
* **client:** a rejected message no longer ends an unrelated observation ([#118](https://github.com/noahdgrant/lwm2m-rs/issues/118)) ([baad4b8](https://github.com/noahdgrant/lwm2m-rs/commit/baad4b8cc7e326255d2ad291ff5ea29d9e797fab))
* **client:** a Send that times out leads to an Update ([#146](https://github.com/noahdgrant/lwm2m-rs/issues/146)) ([1b9a33d](https://github.com/noahdgrant/lwm2m-rs/commit/1b9a33d084694d9876e52ef002214b85843d4bcc))
* **client:** a very short Lifetime does not have the device send Updates all the time ([#168](https://github.com/noahdgrant/lwm2m-rs/issues/168)) ([a7606a8](https://github.com/noahdgrant/lwm2m-rs/commit/a7606a8282df4c98587e204a90d6952d142c1d62))
* **client:** give up on a Send that keeps a due Update waiting ([#124](https://github.com/noahdgrant/lwm2m-rs/issues/124)) ([e555f93](https://github.com/noahdgrant/lwm2m-rs/commit/e555f93f474ea600469764204ac4e31304f5ecae))
* **client:** limit the memory that a bootstrap server can make a device use ([b61ebd1](https://github.com/noahdgrant/lwm2m-rs/commit/b61ebd15a9309ed94d3ccbc5a266ae92fd941aea))
* **client:** one value that cannot be read does not silence the observation of a whole object ([#177](https://github.com/noahdgrant/lwm2m-rs/issues/177)) ([c7cc1c6](https://github.com/noahdgrant/lwm2m-rs/commit/c7cc1c63271a054eaa2c8eb0aed9921f0515aa04))
* **client:** register again when a server refuses a Send with 4.00 ([#111](https://github.com/noahdgrant/lwm2m-rs/issues/111)) ([1901d66](https://github.com/noahdgrant/lwm2m-rs/commit/1901d66749a11d850bccc7fc257af6326b71f13a))
* **core:** a message ID is not used again too soon when many messages are sent ([#125](https://github.com/noahdgrant/lwm2m-rs/issues/125)) ([f9f52af](https://github.com/noahdgrant/lwm2m-rs/commit/f9f52afef718edca356f8370e2a981eee3405128))
* **core:** answers to requests that are not confirmable leave message IDs for the rest ([#144](https://github.com/noahdgrant/lwm2m-rs/issues/144)) ([878e8a5](https://github.com/noahdgrant/lwm2m-rs/commit/878e8a547a72533eeac07529881b20b43fb91771))
* **core:** requests of a peer do not use up the message IDs that others need ([878e8a5](https://github.com/noahdgrant/lwm2m-rs/commit/878e8a547a72533eeac07529881b20b43fb91771))
* **embassy:** the bootstrap server gets its last answer after a longer outage too ([#120](https://github.com/noahdgrant/lwm2m-rs/issues/120)) ([ca2fe83](https://github.com/noahdgrant/lwm2m-rs/commit/ca2fe83787028a9c86351b7d14e64997ef2524de))
* **server:** a client whose name another takes may still be at its address ([#153](https://github.com/noahdgrant/lwm2m-rs/issues/153)) ([c9a640f](https://github.com/noahdgrant/lwm2m-rs/commit/c9a640f2cfb6396874b260f7e6aad5265f4b3219))
* **server:** what waits for a sleeping device goes only to the same client ([#150](https://github.com/noahdgrant/lwm2m-rs/issues/150)) ([d975359](https://github.com/noahdgrant/lwm2m-rs/commit/d975359bce45fc702824140dbf90570c0d8eff1a))

## 0.1.0 (2026-12-25)


### Features

* bootstrap over UDP and DTLS, as a client and as a bootstrap server ([83a1c67](https://github.com/noahdgrant/lwm2m-rs/commit/83a1c67c0c0743960dabae410170f77caa25bcb7))
* DTLS 1.2 with pre-shared keys, on Tokio ([83a1c67](https://github.com/noahdgrant/lwm2m-rs/commit/83a1c67c0c0743960dabae410170f77caa25bcb7))
* LwM2M 1.0 and 1.1 over UDP, as a client and as a server ([83a1c67](https://github.com/noahdgrant/lwm2m-rs/commit/83a1c67c0c0743960dabae410170f77caa25bcb7))
* Observe, as a client and as a server, and the client stores notifications while the server cannot be reached ([83a1c67](https://github.com/noahdgrant/lwm2m-rs/commit/83a1c67c0c0743960dabae410170f77caa25bcb7))
* Queue Mode, where the server keeps requests for a device that sleeps, and the client says when it may sleep ([83a1c67](https://github.com/noahdgrant/lwm2m-rs/commit/83a1c67c0c0743960dabae410170f77caa25bcb7))
* Read-Composite and Write-Composite, as a client and as a server ([83a1c67](https://github.com/noahdgrant/lwm2m-rs/commit/83a1c67c0c0743960dabae410170f77caa25bcb7))
* Read, Write, Execute, Create, Delete, Discover and Write-Attributes, with block-wise transfers ([83a1c67](https://github.com/noahdgrant/lwm2m-rs/commit/83a1c67c0c0743960dabae410170f77caa25bcb7))
* Register, Update and Deregister ([83a1c67](https://github.com/noahdgrant/lwm2m-rs/commit/83a1c67c0c0743960dabae410170f77caa25bcb7))
* Send, for values that a device sends by itself, as a client and as a server ([83a1c67](https://github.com/noahdgrant/lwm2m-rs/commit/83a1c67c0c0743960dabae410170f77caa25bcb7))
* the client on a microcontroller with Embassy, over UDP ([83a1c67](https://github.com/noahdgrant/lwm2m-rs/commit/83a1c67c0c0743960dabae410170f77caa25bcb7))
* the data formats text, opaque, CBOR, TLV, SenML JSON and SenML CBOR, and the JSON of LwM2M 1.0 ([83a1c67](https://github.com/noahdgrant/lwm2m-rs/commit/83a1c67c0c0743960dabae410170f77caa25bcb7))
* the Security, Server and Device objects for the client ([83a1c67](https://github.com/noahdgrant/lwm2m-rs/commit/83a1c67c0c0743960dabae410170f77caa25bcb7))
