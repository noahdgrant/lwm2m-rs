//! An LwM2M client on a DWM3001CDK, over the USB of its nRF52833 (J20), which is a network
//! interface of the computer there. The green LED (D9) is on while the board is registered, and the
//! blue one (D10) is an IPSO Light Control (3311) for the server.
//!
//! The board is 192.168.77.2, and the server is at 192.168.77.1.

#![no_std]
#![no_main]

#[cfg(feature = "client")]
extern crate alloc;

#[cfg(feature = "client")]
mod client;
#[cfg(feature = "soak")]
mod soak;

use embassy_executor::Spawner;
use embassy_net::{ConfigV4, Ipv4Address, Ipv4Cidr, StackResources, StaticConfigV4};
use embassy_nrf::{
    bind_interrupts,
    config::{Config, HfclkSource, LfclkSource},
    gpio::{Level, Output, OutputDrive},
    peripherals::USBD,
    rng::Rng,
    temp::{self, Temp},
    usb::{self, vbus_detect::HardwareVbusDetect},
    wdt::{self, Watchdog, WatchdogHandle},
};
use embassy_time::Timer;
use embassy_usb::{
    UsbDevice,
    class::cdc_ncm::{
        self, CdcNcmClass,
        embassy_net::{Device, Runner},
    },
};
use static_cell::{ConstStaticCell, StaticCell};

type Usb = usb::Driver<'static, HardwareVbusDetect>;

const MTU: usize = 1514;

// Both are made up, which the 2 says (IEEE 802, the local bit). With them, one computer can have
// one such board.
const COMPUTERS_MAC: [u8; 6] = [2, 0, 0, 0, 0x77, 1];
const BOARDS_MAC: [u8; 6] = [2, 0, 0, 0, 0x77, 2];

/// Starts again, as nobody may be near to do it.
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    // Only where: with the messages of all panics it does not fit into the flash with DTLS.
    #[cfg(feature = "soak")]
    if let Some(place) = _info.location() {
        soak::remember(format_args!("panic at {place}"));
    }
    cortex_m::peripheral::SCB::sys_reset()
}

bind_interrupts!(struct Irqs {
    CLOCK_POWER => usb::vbus_detect::InterruptHandler;
    TEMP => temp::InterruptHandler;
    USBD => usb::InterruptHandler<USBD>;
});

#[embassy_executor::task]
async fn device(mut device: UsbDevice<'static, Usb>) -> ! {
    device.run().await
}

#[embassy_executor::task]
async fn interface(runner: Runner<'static, Usb, MTU>) -> ! {
    runner.run().await
}

#[embassy_executor::task]
async fn network(mut runner: embassy_net::Runner<'static, Device<'static, MTU>>) -> ! {
    runner.run().await
}

/// The board starts again when no task has run for 8 seconds.
#[embassy_executor::task]
async fn watchdog(mut handle: WatchdogHandle) -> ! {
    loop {
        handle.pet();
        Timer::after_secs(2).await;
    }
}

/// Both clocks run from the crystals of the module. USB needs the fast one.
fn config() -> Config {
    let mut config = Config::default();
    config.hfclk_source = HfclkSource::ExternalXtal;
    config.lfclk_source = LfclkSource::ExternalXtal;
    config.dcdc.reg1 = true;
    config
}

/// The board's address, with this at its end.
fn address(host: u8) -> ConfigV4 {
    ConfigV4::Static(StaticConfigV4 {
        address: Ipv4Cidr::new(Ipv4Address::new(192, 168, 77, host), 24),
        gateway: None,
        dns_servers: Default::default(),
    })
}

/// A network interface for the computer.
fn usb_device(driver: Usb) -> (UsbDevice<'static, Usb>, CdcNcmClass<'static, Usb>) {
    // These are for tests only (pid.codes). A product needs its own.
    let mut config = embassy_usb::Config::new(0x1209, 0x0001);
    config.manufacturer = Some("lwm2m-rs");
    config.product = Some("LwM2M client");

    static CONFIG_DESCRIPTOR: ConstStaticCell<[u8; 128]> = ConstStaticCell::new([0; 128]);
    static BOS_DESCRIPTOR: ConstStaticCell<[u8; 16]> = ConstStaticCell::new([0; 16]);
    static CONTROL: ConstStaticCell<[u8; 64]> = ConstStaticCell::new([0; 64]);
    let mut builder = embassy_usb::Builder::new(
        driver,
        config,
        CONFIG_DESCRIPTOR.take(),
        BOS_DESCRIPTOR.take(),
        &mut [],
        CONTROL.take(),
    );
    static STATE: StaticCell<cdc_ncm::State<'static>> = StaticCell::new();
    let state = STATE.init_with(cdc_ncm::State::new);
    let class = CdcNcmClass::new(&mut builder, state, COMPUTERS_MAC, 64);
    (builder.build(), class)
}

#[embassy_executor::main]
async fn main(spawner: Spawner) {
    let board = embassy_nrf::init(config());
    #[cfg(feature = "soak")]
    soak::start();

    let mut config = wdt::Config::default();
    config.timeout_ticks = 8 * 32_768;
    config.action_during_debug_halt = wdt::HaltConfig::Pause;
    // The one of the program that ran before goes on after it was replaced, and cannot be changed or
    // stopped. It then resets the board once.
    if let Ok((_, [handle])) = Watchdog::try_new(board.WDT, config) {
        spawner.spawn(watchdog(handle).unwrap());
    }

    let mut random = Rng::new_blocking(board.RNG);
    random.set_bias_correction(true);
    // They are on while their pin is low.
    let registered = Output::new(board.P0_04, Level::High, OutputDrive::Standard);
    let light = Output::new(board.P0_05, Level::High, OutputDrive::Standard);

    let driver = Usb::new(board.USBD, Irqs, HardwareVbusDetect::new(Irqs));
    let (usb, class) = usb_device(driver);
    spawner.spawn(device(usb).unwrap());

    // Made here and not in the task, these are never on the stack.
    static PACKETS: ConstStaticCell<cdc_ncm::embassy_net::State<MTU, 3, 3>> =
        ConstStaticCell::new(cdc_ncm::embassy_net::State::new());
    let (runner, driver) = class.into_embassy_net_device(PACKETS.take(), BOARDS_MAC);
    spawner.spawn(interface(runner).unwrap());

    static RESOURCES: StaticCell<StackResources<1>> = StaticCell::new();
    let mut config = embassy_net::Config::default();
    config.ipv4 = address(2);
    let resources = RESOURCES.init_with(StackResources::new);
    let seed = random.blocking_next_u64();
    let (stack, runner) = embassy_net::new(driver, config, resources, seed);
    spawner.spawn(network(runner).unwrap());

    let sensor = Temp::new(board.TEMP, Irqs);
    application(stack, random, sensor, registered, light).await;
}

#[cfg(feature = "client")]
use client::application;
#[cfg(not(feature = "client"))]
use embassy_nrf::mode::Blocking;

/// What the board does without the client: it shows that the computer has taken the interface.
#[cfg(not(feature = "client"))]
async fn application(
    stack: embassy_net::Stack<'static>,
    _random: Rng<'static, Blocking>,
    _sensor: Temp<'static>,
    mut registered: Output<'static>,
    _light: Output<'static>,
) {
    loop {
        stack.wait_link_up().await;
        registered.set_low();
        stack.wait_link_down().await;
        registered.set_high();
    }
}
