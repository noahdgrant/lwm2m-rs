//! The client: its objects, and what the board does besides.

use core::{mem::MaybeUninit, ptr::addr_of_mut};

use embassy_futures::join::join3;
use embassy_net::{Ipv4Address, Stack};
#[cfg(not(feature = "dtls"))]
use embassy_nrf::pac;
use embassy_nrf::{gpio::Output, mode::Blocking, rng::Rng, temp::Temp};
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
use lwm2m_embassy::{Buffers, Client, Remote, default_client_config};
use static_cell::ConstStaticCell;

#[cfg(feature = "soak")]
use crate::soak::{self, Heap};

const SERVER: Ipv4Address = Ipv4Address::new(192, 168, 77, 1);
/// In seconds.
const LIFETIME: u32 = 300;

#[global_allocator]
pub static HEAP: Heap = Heap::empty();
pub const HEAP_SIZE: usize = match cfg!(feature = "dtls") {
    false => 56 * 1024,
    true => 80 * 1024,
};

#[cfg(not(feature = "dtls"))]
fn remote() -> Remote {
    (SERVER, 5683).into()
}

/// The bytes that an environment variable has in hex when this is built, or these if it is not there.
#[cfg(feature = "dtls")]
macro_rules! in_hex {
    ($variable:literal, $otherwise:literal $(,)?) => {{
        const HEX: &str = match option_env!($variable) {
            Some(hex) => hex,
            None => $otherwise,
        };
        const BYTES: [u8; HEX.len() / 2] = decode(HEX.as_bytes());
        &BYTES
    }};
}

#[cfg(feature = "dtls")]
const fn decode<const N: usize>(hex: &[u8]) -> [u8; N] {
    assert!(hex.len() == 2 * N, "the key has half a byte");
    let mut bytes = [0; N];
    let mut at = 0;
    while at < hex.len() {
        let digit = match hex[at] {
            digit @ b'0'..=b'9' => digit - b'0',
            digit @ b'a'..=b'f' => digit - b'a' + 10,
            digit @ b'A'..=b'F' => digit - b'A' + 10,
            _ => panic!("the key is not in hex"),
        };
        bytes[at / 2] = bytes[at / 2] << 4 | digit;
        at += 1;
    }
    bytes
}

/// The board has the key of `LWM2M_IDENTITY` and `LWM2M_KEY`, in hex, when this is built. A product
/// has one of its own in each device, where nobody can read it. Without them it is the one in the
/// README of the repository, which everyone knows.
#[cfg(all(feature = "dtls", not(feature = "raw-public-keys")))]
fn remote() -> Remote {
    const KEY: &[u8] = in_hex!("LWM2M_KEY", "000102030405060708090a0b0c0d0e0f");

    let key = lwm2m_embassy::PreSharedKey::new(name(), KEY);
    Remote::secure((SERVER, 5684), key.expect("the key has 1 to 256 bytes"))
}

/// The board has the key pair of `LWM2M_PUBLIC_KEY` and `LWM2M_PRIVATE_KEY`, and knows its server by
/// `LWM2M_SERVER_PUBLIC_KEY`, all in DER and hex, when this is built. Without them they are keys of
/// examples and tests, which everyone knows.
#[cfg(feature = "raw-public-keys")]
fn remote() -> Remote {
    use lwm2m_embassy::{RawKeyPair, RawPublicKey, RawPublicKeys};

    // Those of the client in the example of LwM2M Core 1.1, table F.-4.
    const PUBLIC_KEY: &[u8] = in_hex!(
        "LWM2M_PUBLIC_KEY",
        "3059301306072a8648ce3d020106082a8648ce3d03010703420004a09dcb1bc739e7f19afa9adcb1944968bf\
         ba73efcec29b50486eb44d1b29c193449970a3736830cb2bd5d7ec05d2bd1fc07b6df5e48b54ce77a6a7229c\
         3a91c2"
    );
    const PRIVATE_KEY: &[u8] = in_hex!(
        "LWM2M_PRIVATE_KEY",
        "307702010104209f352da16495748e146fcb5370b8e96d292ced5567a8fae55a22bb67d91651b8a00a06082a\
         8648ce3d030107a14403420004a09dcb1bc739e7f19afa9adcb1944968bfba73efcec29b50486eb44d1b29c1\
         93449970a3736830cb2bd5d7ec05d2bd1fc07b6df5e48b54ce77a6a7229c3a91c2"
    );
    const SERVERS_KEY: &[u8] = in_hex!(
        "LWM2M_SERVER_PUBLIC_KEY",
        "3059301306072a8648ce3d020106082a8648ce3d0301070342000438a0233e1dbcbfc26aa1e05eafa3d50df9\
         65a72f8f8b9902a128383c618bef82c2d362ee0d331afec6eed21ba7d86bbb1f85930effc4bd33773f82aab4\
         170649"
    );

    let public = |key| RawPublicKey::new(key).expect("it is a public key of P-256");
    let own = RawKeyPair::new(public(PUBLIC_KEY), PRIVATE_KEY);
    let own = own.expect("the private key is that of the public key");
    Remote::secure((SERVER, 5684), RawPublicKeys::new(own, public(SERVERS_KEY)))
}

/// The endpoint name.
#[cfg(not(feature = "dtls"))]
fn name() -> alloc::string::String {
    let id = [pac::FICR.deviceid(0).read(), pac::FICR.deviceid(1).read()];
    alloc::format!("{:08x}{:08x}", id[1], id[0])
}

/// The endpoint name, which is the identity of a pre-shared key too: a server compares them (LwM2M
/// Transport 1.1, section 5.2.6).
#[cfg(feature = "dtls")]
fn name() -> &'static str {
    option_env!("LWM2M_IDENTITY").unwrap_or("my-device")
}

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

    let mut parameters = Register::new(name(), LIFETIME);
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
    let run = join3(client.run(stack, remote(), BUFFERS.take()), show, measure);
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
