//! An LwM2M client on an STM32 Nucleo-F429ZI, over its Ethernet port. The green LED is on while the
//! board is registered, and the blue one is an IPSO Light Control (3311) for the server.
//!
//! It gets its address with DHCP. The server's is `LWM2M_SERVER` when this is built. With the feature
//! `bootstrap` that is a bootstrap server, which gives the board the other.

#![no_std]
#![no_main]

#[cfg(feature = "bootstrap")]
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
    static RESOURCES: StaticCell<StackResources<3>> = StaticCell::new();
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
    use core::{cell::RefCell, mem::MaybeUninit, net::Ipv4Addr, ptr::addr_of_mut};

    use embassy_futures::join::join;
    use embassy_net::Stack;
    use embassy_stm32::{gpio::Output, peripherals::RNG, rng::Rng, uid};
    use embedded_alloc::LlffHeap as Heap;
    use lwm2m_client::{
        Contents, Definition, Error, Object, Request, Resource, Values,
        objects::{Device, Server},
    };
    use lwm2m_core::{
        data::{Value, ValueType},
        registration::Register,
    };
    use lwm2m_embassy::{Buffers, Client, default_client_config};
    use static_cell::ConstStaticCell;

    const SERVER: &str = match option_env!("LWM2M_SERVER") {
        Some(address) => address,
        None => "192.168.1.10",
    };
    #[cfg(not(feature = "bootstrap"))]
    const PORT: u16 = 5683;
    /// In seconds.
    #[cfg(not(feature = "bootstrap"))]
    const LIFETIME: u32 = 300;

    #[global_allocator]
    static HEAP: Heap = Heap::empty();
    const HEAP_SIZE: usize = 64 * 1024;

    const LIGHT: Definition<'static> = Definition::new(
        3311,
        &[Resource::read_write(5850, ValueType::Boolean).mandatory()],
    );

    struct Light(Output<'static>);

    impl Object for Light {
        fn definition(&self) -> Definition<'_> {
            LIGHT
        }

        fn read(
            &mut self,
            _instance: u16,
            _resource: u16,
            _request: &mut Request<Contents>,
        ) -> Result<Contents, Error> {
            Ok(self.0.is_set_high().into())
        }

        fn write(
            &mut self,
            _instance: u16,
            mut values: Values,
            _request: &mut Request,
        ) -> Result<(), Error> {
            if let Some(Contents::Single(Value::Boolean(on))) = values.remove(&5850) {
                self.0.set_level(on.into());
            }
            Ok(())
        }
    }

    pub async fn application(
        stack: Stack<'static>,
        random: Rng<'static, RNG>,
        mut registered: Output<'static>,
        light: Output<'static>,
    ) {
        static mut MEMORY: [MaybeUninit<u8>; HEAP_SIZE] = [MaybeUninit::uninit(); HEAP_SIZE];
        // SAFETY: this runs once, before anything is allocated, and nothing else uses MEMORY.
        unsafe { HEAP.init(addr_of_mut!(MEMORY) as usize, HEAP_SIZE) }

        let server: Ipv4Addr = SERVER.parse().expect("LWM2M_SERVER is an IPv4 address");
        let random = RefCell::new(random);
        let random = |bytes: &mut [u8]| random.borrow_mut().fill_bytes(bytes);
        static BUFFERS: ConstStaticCell<Buffers> = ConstStaticCell::new(Buffers::new());
        let buffers = BUFFERS.take();
        let device = Device::default();
        #[cfg(not(feature = "bootstrap"))]
        let (server, lifetime, config, objects) = (
            (server, PORT),
            LIFETIME,
            default_client_config(),
            (Server::new(1, LIFETIME), device, Light(light)),
        );
        #[cfg(feature = "bootstrap")]
        let (server, lifetime, config, objects) = {
            let account = super::bootstrap::account(server);
            let mut objects = (account, Server::default(), device, Light(light));
            let (server, lifetime, server_instance) =
                super::bootstrap::run(stack, server, &random, buffers, &mut objects).await;
            let mut config = default_client_config();
            config.server_instance = server_instance;
            (server, lifetime, config, objects)
        };

        let parameters = Register::new(uid::uid_hex(), lifetime);
        let client =
            Client::new(parameters, objects, config, random).expect("the registration can be sent");
        client.register();

        let show = async {
            loop {
                client.next_event().await;
                registered.set_level(client.is_registered().into());
            }
        };
        join(client.run(stack, server, buffers), show).await;
    }
}

#[cfg(feature = "bootstrap")]
mod bootstrap {
    use core::{convert::Infallible, net::Ipv4Addr};

    use alloc::format;
    use embassy_net::Stack;
    use embassy_stm32::uid;
    use embassy_time::Timer;
    use lwm2m_client::{
        Objects,
        objects::{Credentials, Device, Security, SecurityAccount, Server},
    };
    use lwm2m_core::{bootstrap::BootstrapRequest, random::Random};
    use lwm2m_embassy::{Bootstrap, Bootstrapped, Buffers, coap_server, default_bootstrap_config};

    const PORT: u16 = 5783;

    /// What the board has from the factory.
    pub fn account(server: Ipv4Addr) -> Security {
        let uri = format!("coap://{server}:{PORT}");
        Security::new(SecurityAccount::bootstrap(uri, Credentials::None))
    }

    /// A product writes what changes to the flash here, all or nothing, and starts with it. This board
    /// gets it again after each reset.
    async fn store<O>(_done: &Bootstrapped, _objects: &O) -> Result<(), Infallible> {
        Ok(())
    }

    /// Tries until there is a server that can be reached. Gives where that is, its lifetime, and its
    /// instance of the Server object.
    pub async fn run<L>(
        stack: Stack<'static>,
        server: Ipv4Addr,
        random: impl Random,
        buffers: &mut Buffers,
        objects: &mut (Security, Server, Device, L),
    ) -> ((Ipv4Addr, u16), u32, u16)
    where
        (Security, Server, Device, L): Objects,
    {
        let parameters = BootstrapRequest::new(uid::uid_hex());
        let mut bootstrap = Bootstrap::new(parameters, default_bootstrap_config(), random)
            .expect("the request can be sent");
        loop {
            // After one that failed, the next waits until it is time.
            let run = bootstrap.run(stack, (server, PORT), buffers, objects, store);
            let Ok(done) = run.await else { continue };
            for server in done.servers {
                let account = objects.0.accounts.get(&server.security_instance);
                let address = account.and_then(coap_server);
                // This board asks no name server.
                let address = address.and_then(|(host, port)| Some((host.parse().ok()?, port)));
                let instance = objects.1.accounts.get(&server.server_instance);
                if let (Some(address), Some(instance)) = (address, instance) {
                    return (address, instance.lifetime, server.server_instance);
                }
            }
            // The bootstrap server has to be given another first.
            Timer::after_secs(60).await;
        }
    }
}
