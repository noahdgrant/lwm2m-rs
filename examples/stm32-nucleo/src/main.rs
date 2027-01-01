//! An LwM2M client on an STM32 Nucleo-F429ZI, over its Ethernet port. The green LED is on while the
//! board is registered, and the blue one is an IPSO Light Control (3311) for the server.
//!
//! It gets its address with DHCP. The server's is `LWM2M_SERVER` when this is built. With the feature
//! `bootstrap` that is a bootstrap server, which gives the board up to two others. With the feature
//! `dtls` the board has a key for it: `LWM2M_IDENTITY` and `LWM2M_KEY`, in hex.

#![no_std]
#![no_main]

#[cfg(feature = "client")]
extern crate alloc;

use embassy_executor::Spawner;
use embassy_net::StackResources;
use embassy_stm32::{
    Config, bind_interrupts,
    eth::{self, Ethernet, GenericPhy, PacketQueue, Sma},
    gpio::{Level, Output, Speed},
    peripherals::{ETH, ETH_SMA, RNG},
    rcc, rng,
    time::Hertz,
    uid,
};
use static_cell::{ConstStaticCell, StaticCell};

/// Those of the network, and of the client or the endpoint.
#[cfg(not(feature = "bootstrap"))]
const SOCKETS: usize = 3;
#[cfg(feature = "bootstrap")]
const SOCKETS: usize = 2 + endpoint::SOCKETS;

type Driver = Ethernet<'static, ETH, GenericPhy<Sma<'static, ETH_SMA>>>;

/// Starts again, as nobody may be near to do it. A product also needs a watchdog, for when it hangs.
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    cortex_m::peripheral::SCB::sys_reset()
}

bind_interrupts!(struct Irqs {
    ETH => eth::InterruptHandler;
    HASH_RNG => rng::InterruptHandler<RNG>;
});

#[embassy_executor::task]
async fn network(mut runner: embassy_net::Runner<'static, Driver>) -> ! {
    runner.run().await
}

/// 168 MHz from the 8 MHz of the debug probe, and 48 MHz for the random number generator.
fn clocks() -> Config {
    let mut config = Config::default();
    config.rcc.hse = Some(rcc::Hse {
        freq: Hertz(8_000_000),
        mode: rcc::HseMode::Bypass,
    });
    config.rcc.pll_src = rcc::PllSource::HSE;
    config.rcc.pll = Some(rcc::Pll {
        prediv: rcc::PllPreDiv::DIV4,
        mul: rcc::PllMul::MUL168,
        divp: Some(rcc::PllPDiv::DIV2),
        divq: Some(rcc::PllQDiv::DIV7),
        divr: None,
    });
    config.rcc.ahb_pre = rcc::AHBPrescaler::DIV1;
    config.rcc.apb1_pre = rcc::APBPrescaler::DIV4;
    config.rcc.apb2_pre = rcc::APBPrescaler::DIV2;
    config.rcc.sys = rcc::Sysclk::PLL1_P;
    config
}

#[embassy_executor::main]
async fn main(spawner: Spawner) {
    let board = embassy_stm32::init(clocks());
    let mut random = rng::Rng::new(board.RNG, Irqs);
    let registered = Output::new(board.PB0, Level::Low, Speed::Low);
    let light = Output::new(board.PB7, Level::Low, Speed::Low);

    // An address of its own for each board, which none is assigned (IEEE 802, the local bit).
    let id = uid::uid();
    let mac = [2, id[0], id[2], id[4], id[6], id[8]];
    // Made here and not in the task, these are never on the stack.
    static PACKETS: ConstStaticCell<PacketQueue<4, 4>> = ConstStaticCell::new(PacketQueue::new());
    let driver = Ethernet::new(
        PACKETS.take(),
        board.ETH,
        Irqs,
        board.PA1,
        board.PA7,
        board.PC4,
        board.PC5,
        board.PG13,
        board.PB13,
        board.PG11,
        mac,
        board.ETH_SMA,
        board.PA2,
        board.PC1,
    );
    // One is for DHCP.
    static RESOURCES: StaticCell<StackResources<SOCKETS>> = StaticCell::new();
    let config = embassy_net::Config::dhcpv4(Default::default());
    let resources = RESOURCES.init_with(StackResources::new);
    let (stack, runner) = embassy_net::new(driver, config, resources, random.next_u64());
    spawner.spawn(network(runner).unwrap());
    application(stack, random, registered, light).await;
}

#[cfg(feature = "client")]
use client::application;

/// What the board does without the client: it shows that it has an address.
#[cfg(not(feature = "client"))]
async fn application(
    stack: embassy_net::Stack<'static>,
    _random: rng::Rng<'static, RNG>,
    mut registered: Output<'static>,
    _light: Output<'static>,
) {
    loop {
        stack.wait_config_up().await;
        registered.set_high();
        stack.wait_config_down().await;
        registered.set_low();
    }
}

#[cfg(feature = "client")]
mod client {
    use alloc::{collections::BTreeMap, vec::Vec};
    use core::{cell::RefCell, mem::MaybeUninit, net::Ipv4Addr, ptr::addr_of_mut};

    use embassy_net::Stack;
    use embassy_stm32::{gpio::Output, peripherals::RNG, rng::Rng};
    use embedded_alloc::LlffHeap as Heap;
    use lwm2m_client::{Contents, Definition, Error, Object, Request, Resource, Values};
    use lwm2m_core::data::{Value, ValueType};

    #[cfg(feature = "bootstrap")]
    use super::endpoint::run;
    #[cfg(not(feature = "bootstrap"))]
    use super::one_server::run;

    const SERVER: &str = match option_env!("LWM2M_SERVER") {
        Some(address) => address,
        None => "192.168.1.10",
    };

    #[global_allocator]
    static HEAP: Heap = Heap::empty();
    /// With `bootstrap` it is for two servers and the bootstrap server. The README says what was
    /// measured.
    const HEAP_SIZE: usize = match (cfg!(feature = "bootstrap"), cfg!(feature = "dtls")) {
        (true, true) => 152 * 1024,
        (true, false) => 128 * 1024,
        (false, true) => 80 * 1024,
        (false, false) => 64 * 1024,
    };

    /// The identity and the key of the board. A product has one of its own in each device, where
    /// nobody can read it. This one is in the README of the repository, so everyone knows it.
    #[cfg(feature = "dtls")]
    pub fn credentials() -> (&'static str, alloc::vec::Vec<u8>) {
        let identity = option_env!("LWM2M_IDENTITY").unwrap_or("my-device");
        let key = option_env!("LWM2M_KEY").unwrap_or("000102030405060708090a0b0c0d0e0f");
        let digit = |digit: &u8| char::from(*digit).to_digit(16);
        let byte = |digits: &[u8]| match digits {
            [high, low] => u8::try_from(digit(high)? * 16 + digit(low)?).ok(),
            _ => None,
        };
        let key: Option<_> = key.as_bytes().chunks(2).map(byte).collect();
        (identity, key.expect("LWM2M_KEY is in hex"))
    }

    /// The endpoint name.
    #[cfg(not(feature = "dtls"))]
    pub fn name() -> &'static str {
        embassy_stm32::uid::uid_hex()
    }

    /// The endpoint name, which is the identity of the key too: a server compares them (LwM2M
    /// Transport 1.1, section 5.2.6).
    #[cfg(feature = "dtls")]
    pub fn name() -> &'static str {
        credentials().0
    }

    const LIGHT: Definition<'static> = Definition::new(
        3311,
        &[Resource::read_write(5850, ValueType::Boolean).mandatory()],
    );

    pub struct Light {
        led: Output<'static>,
        /// By a bootstrap server, until it writes the light again or the board restarts.
        is_deleted: bool,
    }

    /// Whether a bootstrap server asks, and not one of the others.
    fn is_bootstrap(request: &Request) -> bool {
        request.server() == u16::MAX
    }

    impl Object for Light {
        fn definition(&self) -> Definition<'_> {
            LIGHT
        }

        fn instances(&self) -> Vec<u16> {
            (!self.is_deleted).then_some(0).into_iter().collect()
        }

        fn read(
            &mut self,
            _instance: u16,
            _resource: u16,
            _request: &mut Request<Contents>,
        ) -> Result<Contents, Error> {
            Ok(self.led.is_set_high().into())
        }

        fn write(
            &mut self,
            _instance: u16,
            mut values: Values,
            _request: &mut Request,
        ) -> Result<(), Error> {
            if let Some(Contents::Single(Value::Boolean(on))) = values.remove(&5850) {
                self.led.set_level(on.into());
            }
            Ok(())
        }

        fn create(
            &mut self,
            mut instances: BTreeMap<u16, Values>,
            request: &mut Request,
        ) -> Result<(), Error> {
            let Some(values) = instances.remove(&0).filter(|_| is_bootstrap(request)) else {
                return Err(Error::NotAllowed);
            };
            self.is_deleted = false;
            self.write(0, values, request)
        }

        // Many bootstrap servers delete everything first, and a bootstrap fails when something stays.
        fn delete(&mut self, _instance: u16, request: &mut Request) -> Result<(), Error> {
            if !is_bootstrap(request) {
                return Err(Error::NotAllowed);
            }
            self.is_deleted = true;
            Ok(())
        }
    }

    pub async fn application(
        stack: Stack<'static>,
        random: Rng<'static, RNG>,
        registered: Output<'static>,
        light: Output<'static>,
    ) {
        static mut MEMORY: [MaybeUninit<u8>; HEAP_SIZE] = [MaybeUninit::uninit(); HEAP_SIZE];
        // SAFETY: this runs once, before anything is allocated, and nothing else uses MEMORY.
        unsafe { HEAP.init(addr_of_mut!(MEMORY) as usize, HEAP_SIZE) }

        let server: Ipv4Addr = SERVER.parse().expect("LWM2M_SERVER is an IPv4 address");
        let random = RefCell::new(random);
        // All that draw from it have the same source.
        let random = |bytes: &mut [u8]| random.borrow_mut().fill_bytes(bytes);
        let light = Light {
            led: light,
            is_deleted: false,
        };
        run(stack, server, random, registered, light).await;
    }
}

/// The board knows its server.
#[cfg(all(feature = "client", not(feature = "bootstrap")))]
mod one_server {
    use core::net::Ipv4Addr;

    use embassy_futures::join::join;
    use embassy_net::Stack;
    use embassy_stm32::gpio::Output;
    use lwm2m_client::objects::{Device, Server};
    use lwm2m_core::{random::Random, registration::Register};
    use lwm2m_embassy::{Buffers, Client, Remote, default_client_config};
    use static_cell::ConstStaticCell;

    use super::client::{Light, name};

    #[cfg(not(feature = "dtls"))]
    fn remote(server: Ipv4Addr) -> Remote {
        (server, 5683).into()
    }

    #[cfg(feature = "dtls")]
    fn remote(server: Ipv4Addr) -> Remote {
        let (identity, key) = super::client::credentials();
        let key = lwm2m_embassy::PreSharedKey::new(identity, key);
        Remote::secure((server, 5684), key.expect("the key has 1 to 256 bytes"))
    }

    /// In seconds.
    const LIFETIME: u32 = 300;

    pub async fn run(
        stack: Stack<'static>,
        server: Ipv4Addr,
        random: impl Random,
        mut registered: Output<'static>,
        light: Light,
    ) {
        static BUFFERS: ConstStaticCell<Buffers> = ConstStaticCell::new(Buffers::new());
        // Every device has to have the Server and the Device object.
        let objects = (Server::new(1, LIFETIME), Device::default(), light);
        let parameters = Register::new(name(), LIFETIME);
        let client = Client::new(parameters, objects, default_client_config(), random)
            .expect("the registration can be sent");
        client.register();

        let show = async {
            loop {
                client.next_event().await;
                registered.set_level(client.is_registered().into());
            }
        };
        join(client.run(stack, remote(server), BUFFERS.take()), show).await;
    }
}

/// A bootstrap server gives the board its servers.
#[cfg(feature = "bootstrap")]
mod endpoint {
    use core::{
        convert::Infallible,
        future::ready,
        net::{IpAddr, Ipv4Addr},
    };

    use alloc::format;
    use embassy_futures::join::join;
    use embassy_net::Stack;
    use embassy_stm32::gpio::Output;
    use lwm2m_client::objects::{Credentials, Device, Security, SecurityAccount, Server};
    use lwm2m_core::{random::Random, registration::Register};
    #[cfg(feature = "dtls")]
    use lwm2m_embassy::coaps_server;
    use lwm2m_embassy::{Endpoint, EndpointBuffers, Remote, coap_server, default_endpoint_config};
    use static_cell::ConstStaticCell;

    use super::client::{Light, name};

    /// One for the bootstrap server, and one for each of two others.
    pub const SOCKETS: usize = 3;

    type Objects = (Security, Server, Device, Light);

    /// This board asks no name server.
    fn address(objects: &Objects, instance: u16) -> Option<Remote> {
        let account = objects.0.accounts.get(&instance)?;
        let parse = |host: &str| match host.parse().ok()? {
            IpAddr::V4(address) => Some(address),
            IpAddr::V6(_) => None,
        };
        #[cfg(feature = "dtls")]
        if let Some((host, port, key)) = coaps_server(account) {
            return Some(Remote::secure((parse(&host)?, port), key));
        }
        let (host, port) = coap_server(account)?;
        Some((parse(&host)?, port).into())
    }

    /// What the board has from the factory.
    #[cfg(not(feature = "dtls"))]
    fn bootstrap_server(server: Ipv4Addr) -> SecurityAccount {
        SecurityAccount::bootstrap(format!("coap://{server}:5783"), Credentials::None)
    }

    #[cfg(feature = "dtls")]
    fn bootstrap_server(server: Ipv4Addr) -> SecurityAccount {
        let (identity, key) = super::client::credentials();
        let identity = identity.into();
        let key = Credentials::PreSharedKey { identity, key };
        SecurityAccount::bootstrap(format!("coaps://{server}:5784"), key)
    }

    pub async fn run(
        stack: Stack<'static>,
        server: Ipv4Addr,
        random: impl Random + Clone,
        mut registered: Output<'static>,
        light: Light,
    ) {
        static BUFFERS: ConstStaticCell<EndpointBuffers<SOCKETS>> =
            ConstStaticCell::new(EndpointBuffers::new());
        let account = bootstrap_server(server);
        let mut servers = Server::default();
        servers.can_bootstrap = true;
        let objects = (Security::new(account), servers, Device::default(), light);

        // Each server has a lifetime of its own.
        let parameters = Register::new(name(), 300);
        let config = default_endpoint_config();
        let endpoint = Endpoint::<_, _, SOCKETS>::new(parameters, objects, config, random)
            .expect("the registration can be sent");
        endpoint
            .start()
            .expect("there is an account of the bootstrap server");

        // A product writes what changes to the flash here, all or nothing, and starts with it. This
        // board gets it again after each reset.
        let store = |_: &Objects, _: &_, _| ready(Ok::<_, Infallible>(()));
        let show = async {
            loop {
                endpoint.next_event().await;
                let ids = endpoint.with_objects(|objects| {
                    let accounts = objects.1.accounts.values();
                    accounts.map(|account| account.short_server_id).collect()
                });
                let ids: alloc::vec::Vec<u16> = ids;
                let is_registered = ids.into_iter().any(|id| endpoint.is_registered(id));
                registered.set_level(is_registered.into());
            }
        };
        join(endpoint.run(stack, BUFFERS.take(), address, store), show).await;
    }
}
