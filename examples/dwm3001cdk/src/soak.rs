//! What a run of days needs to be of use. Each minute the board says over the debug probe how long
//! it has run, what it takes of the heap and the stack, and what has happened, and after a fault it
//! says which one it was.
//!
//! It also does more: it sends each temperature, takes another address every 20 minutes, and has an
//! object with a large value.

use core::{
    alloc::{GlobalAlloc, Layout},
    fmt::{self, Write},
    mem::MaybeUninit,
    ptr::addr_of_mut,
    sync::atomic::{AtomicU32, AtomicUsize, Ordering::Relaxed},
};

use alloc::{vec, vec::Vec};
use cortex_m_rt::{ExceptionFrame, exception};
use embassy_net::Stack;
use embassy_nrf::pac;
use embassy_time::{Instant, Timer};
use embedded_alloc::LlffHeap;
use lwm2m_client::{
    Contents, Definition, Error, Event, Object, Objects, Request, Resource, Values,
};
use lwm2m_core::{
    data::{DataFormat, Node, Value, ValueType},
    random::Random,
};
use lwm2m_embassy::Client;
use rtt_target::{ChannelMode, rprintln, rtt_init_print};

use crate::client::{HEAP, HEAP_SIZE, TEMPERATURE};

/// The heap, which knows the most that was ever taken of it.
pub struct Heap {
    heap: LlffHeap,
    most: AtomicUsize,
}

impl Heap {
    pub const fn empty() -> Self {
        Self {
            heap: LlffHeap::empty(),
            most: AtomicUsize::new(0),
        }
    }

    /// # Safety
    ///
    /// As for [`LlffHeap::init`].
    pub unsafe fn init(&self, start: usize, size: usize) {
        // SAFETY: the caller's.
        unsafe { self.heap.init(start, size) }
    }
}

// SAFETY: it is what LlffHeap does.
unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's.
        let memory = unsafe { self.heap.alloc(layout) };
        self.most.fetch_max(self.heap.used(), Relaxed);
        memory
    }

    unsafe fn dealloc(&self, memory: *mut u8, layout: Layout) {
        // SAFETY: the caller's.
        unsafe { self.heap.dealloc(memory, layout) }
    }
}

/// The last fault, which outlives a reset.
struct Fault {
    /// Whether the rest is something: [`IS_SET`].
    set: u32,
    starts: u32,
    /// The seconds from the start to the fault.
    after: u32,
    length: usize,
    text: [u8; 256],
}

const IS_SET: u32 = 0x4c57_4d32;

// SAFETY: the linker script of cortex-m-rt has this section.
#[unsafe(link_section = ".uninit.FAULT")]
static mut FAULT: MaybeUninit<Fault> = MaybeUninit::uninit();

/// As much of a text as there is room for.
struct Text<'a>(&'a mut Fault);

impl Write for Text<'_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for byte in text.bytes() {
            let place = self.0.text.get_mut(self.0.length).ok_or(fmt::Error)?;
            *place = byte;
            self.0.length += 1;
        }
        Ok(())
    }
}

/// Keeps this for after the reset.
pub fn remember(fault: fmt::Arguments<'_>) {
    cortex_m::interrupt::disable();
    // SAFETY: `start` has set it, and no one else has it, as nothing interrupts this.
    let kept = unsafe { (*addr_of_mut!(FAULT)).assume_init_mut() };
    kept.after = Instant::now().as_secs() as u32;
    kept.length = 0;
    // What there is no room for is left out.
    let _ = Text(kept).write_fmt(fault);
}

#[exception]
unsafe fn HardFault(frame: &ExceptionFrame) -> ! {
    // SAFETY: it only reads a register.
    let status = unsafe { (*cortex_m::peripheral::SCB::PTR).cfsr.read() };
    let (pc, lr) = (frame.pc(), frame.lr());
    remember(format_args!(
        "HardFault at {pc:#x}, called from {lr:#x}, CFSR {status:#x}"
    ));
    cortex_m::peripheral::SCB::sys_reset()
}

/// Says why the board started.
pub fn start() {
    rtt_init_print!(ChannelMode::NoBlockSkip, 4096);
    let reasons = pac::POWER.resetreas().read();
    // Each stays set until it is written.
    pac::POWER.resetreas().write_value(reasons);
    // SAFETY: every bit pattern is a Fault, and no one else has it yet.
    let fault = unsafe { (*addr_of_mut!(FAULT)).assume_init_mut() };
    if fault.set != IS_SET {
        *fault = Fault {
            set: IS_SET,
            starts: 0,
            after: 0,
            length: 0,
            text: [0; 256],
        };
    }
    fault.starts += 1;
    rprintln!("start {}, reset by {:?}", fault.starts, reasons);
    if let Some(text) = fault
        .text
        .get(..fault.length)
        .filter(|text| !text.is_empty())
    {
        let text = core::str::from_utf8(text).unwrap_or("no text");
        rprintln!("FAULT {} s after the last start: {}", fault.after, text);
    }
    fault.length = 0;
}

/// Where the stack starts, and where it has to end, below that.
fn stack_ends() -> (*const u32, *const u32) {
    unsafe extern "C" {
        static _stack_start: u32;
        static _stack_end: u32;
    }
    (&raw const _stack_start, &raw const _stack_end)
}

/// How deep the stack ever was, in bytes, and how large it can be.
fn stack() -> (usize, usize) {
    let (top, end) = stack_ends();
    let size = top as usize - end as usize;
    let words = (0..size / 4).take_while(|word| {
        // SAFETY: it is between the ends of the stack, and aligned.
        unsafe { end.add(*word).read_volatile() == cortex_m_rt::STACK_PAINT_VALUE }
    });
    (size - 4 * words.count(), size)
}

static REGISTERED: AtomicU32 = AtomicU32::new(0);
static UPDATED: AtomicU32 = AtomicU32::new(0);
static NOTIFIED: AtomicU32 = AtomicU32::new(0);
static SENT: AtomicU32 = AtomicU32::new(0);
static OTHER: AtomicU32 = AtomicU32::new(0);
static FAILED: AtomicU32 = AtomicU32::new(0);

pub fn happened(event: &Event) {
    let count = match event {
        Event::Registered => &REGISTERED,
        Event::Updated => &UPDATED,
        Event::Notified { .. } => &NOTIFIED,
        Event::Sent => &SENT,
        Event::RegisterFailed { .. } | Event::RegistrationLost(_) | Event::SendFailed(_) => &FAILED,
        _ => &OTHER,
    };
    count.fetch_add(1, Relaxed);
    // These come so often that the rest would be hard to find.
    let often = matches!(
        event,
        Event::Updated | Event::Notified { .. } | Event::Sent | Event::Written(_)
    );
    if !often {
        rprintln!("{} {:?}", Instant::now().as_secs(), event);
    }
}

pub fn measured(client: &Client<impl Objects, impl Random>, celsius: f64) {
    let node = Node::new(TEMPERATURE, Value::Float(celsius));
    // It is refused while the one before is on its way, or the board is not registered.
    let _ = client.send_values(&[node], DataFormat::SenmlCbor);
}

pub async fn report(network: Stack<'static>) {
    rprintln!(
        "the client's task has {} bytes of stack above it",
        stack_ends().0 as usize - cortex_m::register::msp::read() as usize
    );
    let mut minute = 0u32;
    loop {
        let (stack, size) = stack();
        rprintln!(
            "{} heap {} most {} of {}, stack {} of {}, registered {} updated {} notified {} sent {} failed {}",
            Instant::now().as_secs(),
            HEAP.heap.used(),
            HEAP.most.load(Relaxed),
            HEAP_SIZE,
            stack,
            size,
            REGISTERED.load(Relaxed),
            UPDATED.load(Relaxed),
            NOTIFIED.load(Relaxed),
            SENT.load(Relaxed),
            FAILED.load(Relaxed),
        );
        Timer::after_secs(60).await;
        minute = minute.wrapping_add(1);
        // In Queue Mode it has an address only while it is awake.
        if minute.is_multiple_of(20) && cfg!(not(feature = "queue-mode")) {
            let host = if minute.is_multiple_of(40) { 2 } else { 3 };
            rprintln!("{} takes the address .{}", Instant::now().as_secs(), host);
            network.set_config_v4(crate::address(host));
        }
    }
}

const LARGE: Definition<'static> =
    Definition::new(3442, &[Resource::read_write(150, ValueType::Opaque)]);

/// The opaque resource of the OMA's LwM2M Test Object (3442), of up to 4,000 bytes.
pub struct Large(Vec<u8>);

impl Default for Large {
    fn default() -> Self {
        Self(vec![0x5a; 3000])
    }
}

impl Object for Large {
    fn definition(&self) -> Definition<'_> {
        LARGE
    }

    fn read(
        &mut self,
        _instance: u16,
        _resource: u16,
        _request: &mut Request<Contents>,
    ) -> Result<Contents, Error> {
        Ok(Value::Opaque(self.0.clone()).into())
    }

    fn write(
        &mut self,
        _instance: u16,
        mut values: Values,
        _request: &mut Request,
    ) -> Result<(), Error> {
        match values.remove(&150) {
            Some(Contents::Single(Value::Opaque(bytes))) if bytes.len() <= 4000 => {
                self.0 = bytes;
                Ok(())
            }
            _ => Err(Error::BadRequest),
        }
    }

    fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
        Err(Error::NotAllowed)
    }
}
