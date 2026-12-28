//! The client: its objects, and what the board does besides.

use core::{mem::MaybeUninit, ptr::addr_of_mut};

use embassy_futures::join::join3;
use embassy_net::{Ipv4Address, Stack};
use embassy_nrf::{gpio::Output, mode::Blocking, pac, rng::Rng, temp::Temp};
use embassy_time::Timer;
#[cfg(not(feature = "soak"))]
use embedded_alloc::LlffHeap as Heap;
use lwm2m_client::{
    Contents, Definition, Error, Object, Objects, Request, Resource, Values,
    objects::{Device, Server},
};
use lwm2m_core::{
    data::{Value, ValueType},
    path::Path,
    random::Random,
    registration::Register,
};
use lwm2m_embassy::{Buffers, Client, default_client_config};
use static_cell::ConstStaticCell;

#[cfg(feature = "soak")]
use crate::soak::{self, Heap};

const SERVER: (Ipv4Address, u16) = (Ipv4Address::new(192, 168, 77, 1), 5683);
/// In seconds.
const LIFETIME: u32 = 300;

#[global_allocator]
pub static HEAP: Heap = Heap::empty();
pub const HEAP_SIZE: usize = 56 * 1024;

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
        Ok(self.0.is_set_low().into())
    }

    fn write(
        &mut self,
        _instance: u16,
        mut values: Values,
        _request: &mut Request,
    ) -> Result<(), Error> {
        if let Some(Contents::Single(Value::Boolean(on))) = values.remove(&5850) {
            self.0.set_level((!on).into());
        }
        Ok(())
    }

    fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
        Err(Error::NotAllowed)
    }
}

const THERMOMETER: Definition<'static> =
    Definition::new(3303, &[Resource::read(5700, ValueType::Float).mandatory()]);

/// An IPSO Temperature (3303): the one inside the nRF52833.
struct Temperature {
    celsius: f64,
}

pub const TEMPERATURE: Path = Path::Resource(3303, 0, 5700);

impl Object for Temperature {
    fn definition(&self) -> Definition<'_> {
        THERMOMETER
    }

    fn read(
        &mut self,
        _instance: u16,
        _resource: u16,
        _request: &mut Request<Contents>,
    ) -> Result<Contents, Error> {
        Ok(self.celsius.into())
    }

    fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
        Err(Error::NotAllowed)
    }
}

pub async fn application(
    stack: Stack<'static>,
    mut random: Rng<'static, Blocking>,
    mut sensor: Temp<'static>,
    mut registered: Output<'static>,
    light: Output<'static>,
) {
    static mut MEMORY: [MaybeUninit<u8>; HEAP_SIZE] = [MaybeUninit::uninit(); HEAP_SIZE];
    // SAFETY: this runs once, before anything is allocated, and nothing else uses MEMORY.
    unsafe { HEAP.init(addr_of_mut!(MEMORY) as usize, HEAP_SIZE) }

    let id = [pac::FICR.deviceid(0).read(), pac::FICR.deviceid(1).read()];
    let mut parameters = Register::new(alloc::format!("{:08x}{:08x}", id[1], id[0]), LIFETIME);
    parameters.queue_mode = cfg!(feature = "queue-mode");
    let mut server = Server::new(1, LIFETIME);
    // The server may be sent values that it did not ask for.
    if let Some(account) = server.accounts.get_mut(&0) {
        account.mute_send = Some(false);
    }
    let temperature = Temperature { celsius: 0.0 };
    // Every device has to have the Server and the Device object.
    #[cfg(not(feature = "soak"))]
    let objects = (temperature, server, Device::default(), Light(light));
    #[cfg(feature = "soak")]
    let objects = (
        temperature,
        server,
        Device::default(),
        Light(light),
        soak::Large::default(),
    );
    let client = Client::new(
        parameters,
        objects,
        default_client_config(),
        move |bytes: &mut [u8]| random.blocking_fill_bytes(bytes),
    )
    .expect("the registration can be sent");
    client.register();

    static BUFFERS: ConstStaticCell<Buffers> = ConstStaticCell::new(Buffers::new());
    let show = async {
        loop {
            let _event = client.next_event().await;
            registered.set_level((!client.is_registered()).into());
            #[cfg(feature = "soak")]
            soak::happened(&_event);
        }
    };
    let measure = async {
        loop {
            let celsius = sensor.read().await.to_num();
            client.with_objects(|objects| objects.0.celsius = celsius);
            client.values_changed(TEMPERATURE);
            #[cfg(feature = "soak")]
            soak::measured(&client, celsius);
            pause(&client, stack).await;
        }
    };
    let run = join3(client.run(stack, SERVER, BUFFERS.take()), show, measure);
    #[cfg(feature = "soak")]
    let run = embassy_futures::join::join(run, soak::report(stack));
    run.await;
}

/// Waits until it is time to measure again.
#[cfg(not(feature = "queue-mode"))]
async fn pause(_client: &Client<impl Objects, impl Random>, _stack: Stack<'static>) {
    Timer::after_secs(10).await;
}

/// Sleeps for a minute as soon as the server knows of it. A board with a radio would turn that off.
/// This one gives up its address, so nothing is sent or received either.
#[cfg(feature = "queue-mode")]
async fn pause(client: &Client<impl Objects, impl Random>, stack: Stack<'static>) {
    use embassy_net::ConfigV4;
    use embassy_time::{Duration, Instant};

    let until = client.may_sleep().await;
    let minute = Instant::now() + Duration::from_secs(60);
    stack.set_config_v4(ConfigV4::None);
    #[cfg(feature = "soak")]
    rtt_target::rprintln!("{} sleeps", Instant::now().as_secs());
    Timer::at(until.unwrap_or(minute).min(minute)).await;
    stack.set_config_v4(crate::address(2));
    // The server sends what waits when it gets this.
    client.update();
    #[cfg(feature = "soak")]
    rtt_target::rprintln!("{} wakes", Instant::now().as_secs());
}
