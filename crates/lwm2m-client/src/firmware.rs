//! The Firmware Update object (5): a server gives the device new firmware, and says when to install
//! it (LwM2M Core 1.1, appendix E.6).
//!
//! [`FirmwareUpdate`] is the object. It keeps the State (3) and the Update Result (5), and refuses
//! what the server may not do in a state. What it needs of the device is a [`Firmware`], which the
//! application writes: where to store the package, how to fetch one, and how to install it.
//!
//! # Check the signature
//!
//! **The object does not check the package.** It stores what a server sends, and has it installed
//! when a server says so. Whoever can write to it, such as anyone on the network when there is no
//! DTLS, can install what they like on a device that does not check where the package is from. So
//! have the package signed, and check the signature against a key in the device before anything of
//! the package runs: when the last piece is stored, in the bootloader, or both. A checksum is no
//! protection from that. When the check fails, the result is
//! [`Failure::IntegrityCheckFailed`].
//!
//! # Push
//!
//! The server writes the package, and the object gives it to [`Firmware::store`] piece by piece. A
//! piece is at most a block of 1024 bytes and what was left of the one before, and the package is
//! never in memory as a whole. The server sends the next piece when this one is stored, so a flash
//! that takes long to erase slows it down, and nothing else. It gives up after a time of its own, and
//! the client does after 93 seconds by default.
//!
//! The package comes in pieces when it is sent as opaque bytes or in TLV. In another format, such as
//! SenML, it has to fit in the largest Write that the client takes
//! ([`max_request_body`](lwm2m_core::blockwise::Params::max_request_body)), and then it is one piece.
//!
//! - When the server stops half-way, or the connection to it or the registration ends, or the
//!   [client is closed](crate::Client::close), the result is [`Failure::ConnectionLost`]. The
//!   client waits [`idle_timeout`](lwm2m_core::blockwise::Params::idle_timeout) for the next block,
//!   which is 247 seconds by default. The server has to send the package from the start again, and
//!   any other may send one.
//! - An application that drops a client without [`close`](crate::Client::close) leaves the object
//!   waiting, and it refuses the packages of others. A server gets it out of that when it cancels the
//!   update, with an empty Package.
//! - When the server begins again, so does the object: the next piece has the offset 0.
//! - A block that is not the next is refused with 4.08 (Request Entity Incomplete), and changes
//!   nothing. So the pieces are always in order, with none left out or there twice.
//! - The first of two servers that write at once goes on, and the other is refused with 4.05 (Method
//!   Not Allowed). But any of them can cancel the update.
//!
//! # Pull
//!
//! With [`with_pull`](FirmwareUpdate::with_pull) a server can also write the URI of a package. The
//! object gives it to [`Firmware::fetch`]. How the device gets the package from there is for the
//! application: this library has no code for it.
//!
//! # Work that takes a while
//!
//! No method of a [`Firmware`] may block for long, as the client does nothing else meanwhile. One
//! that needs time keeps the [`Work`] that it is given, returns [`Progress::Later`], and has the work
//! done elsewhere. When that is over, the application tells [`FirmwareUpdate::finished`].
//!
//! With `embassy-boot` that is a task with the `FirmwareUpdater`. The
//! [`alignment`](Firmware::alignment) is the `WRITE_SIZE` of the flash, and the task fills up the
//! last piece to that. It writes each piece with `write_firmware`, which erases a sector before it
//! writes to it. As the `FirmwareUpdater` remembers which one that was, the task makes a new one for
//! a piece with the offset 0. It installs as below, and restarts. The new firmware calls
//! `mark_booted` when it works, and makes the object with [`UpdateResult::Success`].
//!
//! Most should have `embassy-boot` check the signature too, with its feature `ed25519-dalek` or
//! `ed25519-salty`. Then the task installs with `verify_and_mark_updated`, which takes the public
//! key, the signature and the length of the firmware, and has the bootloader take it only when the
//! signature is right. When it is not, the result is [`Failure::IntegrityCheckFailed`]. The
//! signature is of the SHA-512 digest of the firmware, and not of its bytes. It can be the last 64
//! bytes of the package, which are then no part of that length. Without those features there is only
//! `mark_updated`, which checks nothing, and with them it does not exist.
//!
//! There is a
//! [test](https://github.com/noahdgrant/lwm2m-rs/blob/main/crates/lwm2m-embassy/tests/firmware.rs)
//! that does this but for the signature and the restart.
//!
//! # Install, and after a restart
//!
//! When the server executes Update (2), there is a [`Firmware::install`]. It nearly always ends with
//! a restart, and then only the application knows what came of it. So it makes the object with what
//! the bootloader says: [`with_result`](FirmwareUpdate::with_result) for the result, and
//! [`with_package`](FirmwareUpdate::with_package) if there is a whole package that is not installed.
//! With neither the object begins as the specification has it: idle, with no result. That is also
//! right after a restart in the middle of a download, as what was stored is then of no use.
//!
//! After an update the application also has to give the Device object the new version, as its
//! [`firmware_version`](crate::objects::Device::firmware_version): this object does not.
//!
//! # Bootstrap
//!
//! A bootstrap server can delete the instance, as it does with a Delete of everything, and make it
//! again with a Bootstrap-Write of `/5/0` that has no values. Either ends a download, and forgets a
//! package that is not installed yet. An install that a server has started goes on.
//!
//! It can also write a package or a URI, as a server can, but not both in one bootstrap, and not while
//! the device installs one. Then the bootstrap is refused (4.06). **So a bootstrap
//! can begin a download**, once it is done. A package comes whole, and so only when it fits in
//! [`max_configuration_size`](crate::bootstrap::Config::max_configuration_size). What came of it only the
//! state and the result say, which no bootstrap server can write. To install it takes an Update (2),
//! which only a server can execute.
//!
//! With [`bootstrap::Config::only_configurable`](crate::bootstrap::Config::only_configurable) a
//! Bootstrap-Write with a package, a URI or a state is refused with 4.00.
//!
//! **Without the instance no server can update the firmware.** An application that is to have it
//! whatever the bootstrap server deletes sets [`FirmwareUpdate::is_deleted`] to false after the
//! bootstrap, and calls [`objects_changed`](crate::Client::objects_changed). When it does not store
//! the deletion, the instance is there again after a restart, as the object is made anew.
//!
//! That can also come about when a bootstrap deletes the account of the server that owns the instance:
//! when no other had rights to it, it goes with that. With `Config::keep_rights` it does not, but then nobody can update
//! the firmware until a bootstrap server writes rights to it: see
//! [`Bootstrap`](crate::bootstrap::Bootstrap#rights).
//!
//! # Example
//!
//! This stores the package in a file, and checks it once it is whole.
//!
//! ```
//! use std::{fs::File, io::{self, Write}, path::PathBuf};
//!
//! use lwm2m_client::{
//!     firmware::{Failure, Firmware, FirmwareUpdate, Progress, Work},
//!     Piece,
//!     objects::{Device, Server},
//! };
//!
//! struct Image {
//!     path: PathBuf,
//!     file: Option<File>,
//! }
//!
//! impl Image {
//!     fn append(&mut self, piece: &Piece) -> io::Result<()> {
//!         if piece.offset == 0 {
//!             self.file = Some(File::create(&self.path)?);
//!         }
//!         let file = self.file.as_mut().ok_or(io::ErrorKind::NotFound)?;
//!         file.write_all(&piece.bytes)?;
//!         if piece.is_last {
//!             file.sync_all()?;
//!         }
//!         Ok(())
//!     }
//!
//!     fn is_signed(&self) -> bool {
//!         // Check the signature of the file here.
//! #       true
//!     }
//! }
//!
//! impl Firmware for Image {
//!     fn store(&mut self, piece: Piece, _work: Work) -> Progress {
//!         match self.append(&piece) {
//!             Err(error) if error.kind() == io::ErrorKind::StorageFull => {
//!                 Progress::Failed(Failure::NoSpace)
//!             }
//!             Err(_) => Progress::Failed(Failure::UpdateFailed),
//!             Ok(()) if piece.is_last && !self.is_signed() => {
//!                 Progress::Failed(Failure::IntegrityCheckFailed)
//!             }
//!             Ok(()) => Progress::Done,
//!         }
//!     }
//!
//!     fn install(&mut self, _work: Work) -> Progress {
//!         // Tell another task to deregister and to restart into the image.
//!         Progress::Later
//!     }
//!
//!     fn discard(&mut self) {
//!         self.file = None;
//!         let _ = std::fs::remove_file(&self.path);
//!     }
//! }
//!
//! let image = Image { path: "firmware.img".into(), file: None };
//! let objects = (Server::new(1, 300), Device::default(), FirmwareUpdate::new(image));
//! ```

use alloc::{collections::BTreeMap, string::String, vec::Vec};
use core::mem;

use lwm2m_core::{
    arguments::Arguments,
    data::{Value, ValueType},
};

use crate::{
    bootstrap::{Change, view::BOOTSTRAP_SERVER},
    later::{Request, Ticket},
    object::{Contents, Definition, Error, Object, Piece, Resource, Values},
};

const PACKAGE: u16 = 0;
const PACKAGE_URI: u16 = 1;
const UPDATE: u16 = 2;
const STATE: u16 = 3;
const UPDATE_RESULT: u16 = 5;
const NAME: u16 = 6;
const VERSION: u16 = 7;
const PROTOCOLS: u16 = 8;
const DELIVERY_METHOD: u16 = 9;

// All but what the package is called are fixed, so that a bootstrap server begins no update when the application wants that.
const FIRMWARE_UPDATE: Definition<'static> = Definition::new(
    5,
    &[
        Resource::write(PACKAGE, ValueType::Opaque)
            .mandatory()
            .in_pieces()
            .fixed(),
        Resource::read_write(PACKAGE_URI, ValueType::String)
            .mandatory()
            .within(0, 255)
            .fixed(),
        Resource::execute(UPDATE).mandatory(),
        Resource::read(STATE, ValueType::Integer)
            .mandatory()
            .within(0, 3)
            .fixed(),
        Resource::read(UPDATE_RESULT, ValueType::Integer)
            .mandatory()
            .within(0, 9)
            .fixed(),
        Resource::read(NAME, ValueType::String).within(0, 255),
        Resource::read(VERSION, ValueType::String).within(0, 255),
        Resource::read(PROTOCOLS, ValueType::Integer)
            .multiple()
            .within(0, 5)
            .fixed(),
        Resource::read(DELIVERY_METHOD, ValueType::Integer)
            .mandatory()
            .within(0, 2)
            .fixed(),
    ],
)
.configurable();

/// What the device does with its firmware. The [module](self) has an example.
///
/// None of the methods may block for long. Each gets a [`Work`], with which one that needs time says
/// later that it is done. There is one piece of work at a time.
pub trait Firmware {
    /// Stores a piece of the package. One with the offset 0 is of a new package, whatever was
    /// stored before. The others follow each other with no gap.
    ///
    /// Of the last piece it is done when the package is whole and may be installed: when it was
    /// stored safely, and its signature is right. [`Failure::NoSpace`] can be told from the first,
    /// if the server says how large the package is ([`Piece::size`]). Do not take that for true: a
    /// server can send more, or end sooner.
    fn store(&mut self, piece: Piece, work: Work) -> Progress;

    /// Of how many bytes a piece has to be a multiple, such as what the flash can write at once.
    /// Each has such an offset and such a length, but the last can be shorter. The object keeps what
    /// is left of a block for the next, which is less than this. It is 1 unless this says otherwise.
    fn alignment(&self) -> usize {
        1
    }

    /// Gets the package from this URI. It is done when [`store`](Self::store) would be done with the
    /// last piece.
    ///
    /// It is asked only when the object was made [`with_pull`](FirmwareUpdate::with_pull), and for
    /// URIs of those protocols. When the server cancels it, there is a [`discard`](Self::discard).
    fn fetch(&mut self, _uri: &str, _work: Work) -> Progress {
        Progress::Failed(Failure::UnsupportedProtocol)
    }

    /// Installs the package, as the server has executed Update.
    ///
    /// Do not restart in here, as the answer to the server is only sent after this returns. Return
    /// [`Progress::Later`] and have a task deregister first, which waits until all is sent. After the
    /// restart the object is made with the [result](FirmwareUpdate::with_result). What is installed
    /// without a restart is done here.
    fn install(&mut self, work: Work) -> Progress;

    /// Says that the package is not wanted any more, whole or not: the server cancelled the update,
    /// or stopped half-way, or it failed. It must not be installed. It may be deleted now, or when
    /// the next one comes.
    ///
    /// Stop a [`fetch`](Self::fetch) that is under way: [`FirmwareUpdate::finished`] ignores what
    /// comes of it, and another may begin at once. There is no such call while a piece is being
    /// stored, but after that.
    fn discard(&mut self) {}
}

/// How far a [`Firmware`] came with what it was asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress {
    /// It is done.
    Done,
    /// It did not work.
    Failed(Failure),
    /// It has begun, and [`FirmwareUpdate::finished`] will be told when it is over. That has to come
    /// in the end, or nothing more can be stored.
    Later,
}

impl From<Result<(), Failure>> for Progress {
    fn from(result: Result<(), Failure>) -> Self {
        match result {
            Ok(()) => Self::Done,
            Err(failure) => Self::Failed(failure),
        }
    }
}

/// What a [`Firmware`] was asked to do, for [`FirmwareUpdate::finished`].
#[derive(Debug, PartialEq, Eq)]
pub struct Work(u32);

/// The State (3) of the object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Nothing is under way, and there is no package.
    Idle = 0,
    /// A package is on its way.
    Downloading = 1,
    /// There is a package, which a server can have installed.
    Downloaded = 2,
    /// The package is being installed.
    Updating = 3,
}

/// The Update Result (5) of the object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum UpdateResult {
    /// There is none yet (0).
    Initial,
    /// The firmware was updated (1).
    Success,
    /// It was not.
    Failed(Failure),
}

/// Why there is no new firmware, with its number as an Update Result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Failure {
    /// There is not enough flash for the package.
    NoSpace = 2,
    /// The device ran out of memory during the download.
    OutOfMemory = 3,
    /// The connection was lost during the download.
    ConnectionLost = 4,
    /// The package is not as it should be, or its signature is not right.
    IntegrityCheckFailed = 5,
    /// It is a type of package that the device does not take.
    UnsupportedPackage = 6,
    /// The URI is not one, or there is nothing there.
    InvalidUri = 7,
    /// The update failed. It is also for what the others do not say, such as a broken flash.
    UpdateFailed = 8,
    /// The device cannot fetch a package with the protocol of the URI.
    UnsupportedProtocol = 9,
}

/// A protocol that the device can fetch a package with (Firmware Update Protocol Support, 8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Protocol {
    /// `coap`, with block-wise transfers.
    Coap = 0,
    /// `coaps`, with block-wise transfers.
    Coaps = 1,
    /// `http`.
    Http = 2,
    /// `https`.
    Https = 3,
    /// `coap+tcp`. LwM2M 1.0 does not have it.
    CoapTcp = 4,
    /// `coaps+tcp`. LwM2M 1.0 does not have it.
    CoapsTcp = 5,
}

impl Protocol {
    /// That of a URI. `Err` with what is wrong with it when there is none.
    fn of(uri: &str) -> Result<Self, Failure> {
        let (scheme, rest) = uri.split_once("://").ok_or(Failure::InvalidUri)?;
        let is_scheme = scheme.starts_with(|first: char| first.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c));
        // RFC 3986 has no others, and each of these has a host.
        let is_rest = !rest.starts_with('/') && rest.bytes().all(|byte| byte.is_ascii_graphic());
        if !is_scheme || rest.is_empty() || !is_rest {
            return Err(Failure::InvalidUri);
        }
        let protocols = [
            ("coap", Self::Coap),
            ("coaps", Self::Coaps),
            ("http", Self::Http),
            ("https", Self::Https),
            ("coap+tcp", Self::CoapTcp),
            ("coaps+tcp", Self::CoapsTcp),
        ];
        let mut protocols = protocols.into_iter();
        let found = protocols.find(|(name, _)| scheme.eq_ignore_ascii_case(name));
        let (_, protocol) = found.ok_or(Failure::UnsupportedProtocol)?;
        Ok(protocol)
    }
}

/// What a [`Firmware`] is asked to do.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Task {
    Store { is_last: bool },
    Fetch,
    Install,
}

/// Work that is not over.
struct Pending {
    id: u32,
    task: Task,
    /// Of the server that waits for it.
    ticket: Option<Ticket>,
    /// Whether the package is not wanted any more.
    is_stale: bool,
}

/// A package that a server writes.
struct Push {
    server: u16,
    /// Whether it comes in several messages, of which the last ones may not come.
    in_pieces: bool,
    /// How many bytes came.
    received: usize,
    /// The last of them, which are too few to be stored.
    left: Vec<u8>,
}

/// The Firmware Update object (5), with what the application does for it, `F`. See the
/// [module](self).
///
/// ```no_run
/// # use lwm2m_client::firmware::{Firmware, FirmwareUpdate, Protocol, UpdateResult};
/// # fn example(firmware: impl Firmware, was_updated: bool) {
/// let mut object = FirmwareUpdate::new(firmware).with_pull([Protocol::Https]);
/// // What the bootloader says.
/// if was_updated {
///     object = object.with_result(UpdateResult::Success);
/// }
/// # }
/// ```
///
/// A device with several servers has one of these for all of them. They can all write to it.
/// The client of each server knows what its own server does to the object. For the others there is
/// [`Client::values_changed`](crate::Client::values_changed).
pub struct FirmwareUpdate<F> {
    /// What the application does for it.
    pub firmware: F,
    /// The name of the package (PkgName, 6), of up to 255 bytes. The application sets it once it
    /// knows it. It is gone when the package is. A bootstrap server can write it too.
    pub package_name: Option<String>,
    /// The version of the package (PkgVersion, 7), in the same way.
    pub package_version: Option<String>,
    /// Whether a bootstrap server has deleted the instance. No server sees it then, or can update
    /// the firmware, until a bootstrap server writes it, or the application sets this to false.
    ///
    /// Then tell the client that the instances have changed
    /// ([`objects_changed`](crate::Client::objects_changed)). With access rights no server gets to
    /// it while there are none about it.
    pub is_deleted: bool,
    takes_push: bool,
    protocols: Vec<Protocol>,
    state: State,
    result: UpdateResult,
    uri: String,
    push: Option<Push>,
    pending: Option<Pending>,
    next_work: u32,
}

impl<F: Firmware> FirmwareUpdate<F> {
    /// An idle one, that takes the packages that a server writes and fetches none.
    pub fn new(firmware: F) -> Self {
        Self {
            firmware,
            package_name: None,
            package_version: None,
            is_deleted: false,
            takes_push: true,
            protocols: Vec::new(),
            state: State::Idle,
            result: UpdateResult::Initial,
            uri: String::new(),
            push: None,
            pending: None,
            next_work: 0,
        }
    }

    /// The same, but that can also [fetch](Firmware::fetch) packages with these protocols. A URI of
    /// another is a [`Failure::UnsupportedProtocol`].
    pub fn with_pull(mut self, protocols: impl IntoIterator<Item = Protocol>) -> Self {
        self.protocols = protocols.into_iter().collect();
        self
    }

    /// The same, but that refuses the packages that a server writes. It is for a device that can
    /// only [fetch](Self::with_pull) them.
    pub fn without_push(mut self) -> Self {
        self.takes_push = false;
        self
    }

    /// The same, with the result of the update before the device restarted.
    pub fn with_result(mut self, result: UpdateResult) -> Self {
        self.result = result;
        self
    }

    /// The same, but with a package that was there before the device restarted: it is whole and
    /// checked, and can be installed. Such as one whose update failed, together with
    /// [`with_result`](Self::with_result).
    pub fn with_package(mut self) -> Self {
        self.state = State::Downloaded;
        self
    }

    /// What the object is doing.
    pub fn state(&self) -> State {
        self.state
    }

    /// What came of the last update.
    pub fn result(&self) -> UpdateResult {
        self.result
    }

    /// Where the package is from, when a server gave a URI. It is empty otherwise, and when idle.
    pub fn package_uri(&self) -> &str {
        &self.uri
    }

    /// Tells what came of work that a [`Firmware`] said it does [later](Progress::Later).
    ///
    /// When it returns a ticket, the server waits: give both to
    /// [`Client::answer`](crate::Client::answer). When it does not, call
    /// [`Client::values_changed`](crate::Client::values_changed) with `/5/0`, for the servers that
    /// observe the state. With more than one server call that in both cases, as the one that waited
    /// may be gone. Work that the object does not wait for any more changes nothing.
    ///
    /// An install that fails leaves the package where it is, so that the server can try again, and
    /// the result is [`Failure::UpdateFailed`], or [`Failure::IntegrityCheckFailed`] if it is that. The
    /// state is [`State::Downloaded`] again (LwM2M Core 1.1.1, appendix E.6), **so check the package
    /// each time, also one that has failed**. An install that worked without a restart is `Ok`.
    pub fn finished(
        &mut self,
        work: Work,
        result: Result<(), Failure>,
    ) -> Option<(Ticket, Result<(), Error>)> {
        let pending = self.pending.take_if(|pending| pending.id == work.0)?;
        if pending.is_stale {
            self.firmware.discard();
            return Some((pending.ticket?, Err(Error::Incomplete)));
        }
        let answer = self.settle(pending.task, result);
        Some((pending.ticket?, answer))
    }

    /// Has the firmware do something. It is [`Error::Later`] when that takes a while.
    fn start(
        &mut self,
        task: Task,
        ticket: Option<Ticket>,
        action: impl FnOnce(&mut F, Work) -> Progress,
    ) -> Result<(), Error> {
        let id = self.next_work;
        self.next_work = id.wrapping_add(1);
        match action(&mut self.firmware, Work(id)) {
            Progress::Done => self.settle(task, Ok(())),
            Progress::Failed(failure) => self.settle(task, Err(failure)),
            Progress::Later => {
                self.pending = Some(Pending {
                    id,
                    task,
                    ticket,
                    is_stale: false,
                });
                Err(Error::Later)
            }
        }
    }

    /// Goes to the next state (LwM2M Core 1.1, figure E.6.1-1). Returns the answer to a server that
    /// wrote a piece.
    fn settle(&mut self, task: Task, result: Result<(), Failure>) -> Result<(), Error> {
        match (task, result) {
            (Task::Store { is_last: false }, Ok(())) => {}
            (Task::Store { .. } | Task::Fetch, Ok(())) => {
                self.push = None;
                self.state = State::Downloaded;
            }
            (Task::Install, Ok(())) => {
                self.forget_package();
                self.result = UpdateResult::Success;
            }
            // The table of the resources says so, whatever the reason.
            (Task::Install, Err(failure)) => {
                self.state = State::Downloaded;
                self.result = UpdateResult::Failed(match failure {
                    Failure::IntegrityCheckFailed => failure,
                    _ => Failure::UpdateFailed,
                });
            }
            (_, Err(failure)) => {
                self.forget_package();
                self.result = UpdateResult::Failed(failure);
                self.firmware.discard();
                return match (task, failure) {
                    // The server has written all of it. Only the Update Result is to say what is
                    // wrong with it (section E.6.1).
                    (
                        Task::Store { is_last: true },
                        Failure::IntegrityCheckFailed | Failure::UnsupportedPackage,
                    ) => Ok(()),
                    (_, Failure::NoSpace | Failure::OutOfMemory) => Err(Error::TooLarge),
                    (_, Failure::UnsupportedPackage) => Err(Error::BadRequest),
                    _ => Err(Error::Internal),
                };
            }
        }
        Ok(())
    }

    /// Goes to idle.
    fn forget_package(&mut self) {
        self.state = State::Idle;
        self.uri.clear();
        self.package_name = None;
        self.package_version = None;
        self.push = None;
    }

    /// Gives up the package there is, or that is on its way.
    fn abandon(&mut self, result: UpdateResult) {
        let was_idle = self.state == State::Idle;
        self.forget_package();
        self.result = result;
        match &mut self.pending {
            // It is discarded once that is over.
            Some(pending) if matches!(pending.task, Task::Store { .. }) => pending.is_stale = true,
            _ => {
                self.pending = None;
                if !was_idle {
                    self.firmware.discard();
                }
            }
        }
    }

    /// Resets the object, as a server does with an empty Package or Package URI.
    fn cancel(&mut self) -> Result<(), Error> {
        if self.state == State::Updating {
            return Err(Error::NotAllowed);
        }
        self.abandon(UpdateResult::Initial);
        Ok(())
    }

    /// Whether another package may come.
    fn check_idle(&self) -> Result<(), Error> {
        if self.state != State::Idle {
            return Err(Error::NotAllowed);
        }
        match self.pending {
            // A piece of a package that is not wanted any more.
            Some(_) => Err(Error::Unavailable),
            None => Ok(()),
        }
    }

    fn receive(
        &mut self,
        mut piece: Piece,
        in_pieces: bool,
        request: &mut Request,
    ) -> Result<(), Error> {
        let server = request.server();
        if piece.offset == 0 && self.push.is_none() {
            if !self.takes_push {
                return Err(Error::NotAllowed);
            }
            self.check_idle()?;
        }
        // Whether the firmware needs it is known too late. A bootstrap server waits for nothing.
        let ticket = match server {
            BOOTSTRAP_SERVER => None,
            _ => Some(request.later()?),
        };
        if piece.offset == 0 && self.push.is_none() {
            self.state = State::Downloading;
            self.result = UpdateResult::Initial;
            self.uri.clear();
            self.push = Some(Push {
                server,
                in_pieces,
                received: 0,
                left: Vec::new(),
            });
        }
        let push = self.push.as_mut().filter(|push| push.server == server);
        let push = push.filter(|_| self.pending.is_none());
        let Some(push) = push.filter(|push| push.received == piece.offset) else {
            // It was cancelled, or it is not this server's.
            return Err(match piece.offset {
                0 => Error::NotAllowed,
                _ => Error::Incomplete,
            });
        };
        push.received = push.received.saturating_add(piece.bytes.len());
        if !push.left.is_empty() {
            push.left.append(&mut piece.bytes);
            piece.bytes = mem::take(&mut push.left);
        }
        if !piece.is_last {
            let left = piece.bytes.len() % self.firmware.alignment().max(1);
            push.left = piece.bytes.split_off(piece.bytes.len() - left);
        }
        piece.offset = push.received - push.left.len() - piece.bytes.len();
        if piece.bytes.is_empty() && !piece.is_last {
            return Ok(());
        }
        let is_last = piece.is_last;
        self.start(Task::Store { is_last }, ticket, |firmware, work| {
            firmware.store(piece, work)
        })
    }

    fn pull(&mut self, uri: String) -> Result<(), Error> {
        self.check_idle()?;
        self.forget_package();
        self.result = UpdateResult::Initial;
        let is_supported = Protocol::of(&uri).and_then(|protocol| {
            let is_supported = self.protocols.contains(&protocol);
            is_supported
                .then_some(())
                .ok_or(Failure::UnsupportedProtocol)
        });
        // The Write itself works, whatever comes of it. Only the Update Result is to say what is
        // wrong (section E.6.1).
        if let Err(failure) = is_supported {
            self.result = UpdateResult::Failed(failure);
            return Ok(());
        }
        self.state = State::Downloading;
        let _ = self.start(Task::Fetch, None, |firmware, work| {
            firmware.fetch(&uri, work)
        });
        if self.state != State::Idle {
            self.uri = uri;
        }
        Ok(())
    }
}

impl<F: Firmware> Object for FirmwareUpdate<F> {
    fn definition(&self) -> Definition<'_> {
        FIRMWARE_UPDATE
    }

    fn instances(&self) -> Vec<u16> {
        (!self.is_deleted).then_some(0).into_iter().collect()
    }

    fn has(&self, _instance: u16, resource: u16) -> bool {
        match resource {
            NAME => self.package_name.is_some(),
            VERSION => self.package_version.is_some(),
            PROTOCOLS => !self.protocols.is_empty(),
            _ => true,
        }
    }

    fn read(
        &mut self,
        _instance: u16,
        resource: u16,
        _request: &mut Request<Contents>,
    ) -> Result<Contents, Error> {
        let text = |text: &Option<String>| text.clone().map(Contents::from).ok_or(Error::NotFound);
        Ok(match resource {
            PACKAGE_URI => self.uri.clone().into(),
            STATE => (self.state as i64).into(),
            UPDATE_RESULT => match self.result {
                UpdateResult::Initial => 0.into(),
                UpdateResult::Success => 1.into(),
                UpdateResult::Failed(failure) => (failure as i64).into(),
            },
            NAME => text(&self.package_name)?,
            VERSION => text(&self.package_version)?,
            PROTOCOLS => {
                let protocols = self.protocols.iter().map(|protocol| *protocol as i64);
                (0..).zip(protocols).collect()
            }
            DELIVERY_METHOD => match (self.takes_push, self.protocols.is_empty()) {
                (false, _) => 0.into(),
                (true, true) => 1.into(),
                (true, false) => 2.into(),
            },
            _ => return Err(Error::NotFound),
        })
    }

    fn write(
        &mut self,
        _instance: u16,
        mut values: Values,
        request: &mut Request,
    ) -> Result<(), Error> {
        // What two of them would mean together the specification does not say.
        let (Some((resource, contents)), None) = (values.pop_first(), values.pop_first()) else {
            return Err(Error::BadRequest);
        };
        match (resource, contents) {
            // It is to be set to NULL, as the specification says, or it is empty.
            (PACKAGE, Contents::Single(Value::Opaque(bytes)))
                if matches!(bytes.as_slice(), [] | [0]) =>
            {
                self.cancel()
            }
            (PACKAGE, Contents::Single(Value::Opaque(bytes))) => {
                if self.push.is_some() {
                    return Err(Error::NotAllowed);
                }
                let piece = Piece {
                    offset: 0,
                    size: Some(bytes.len()),
                    bytes,
                    is_last: true,
                };
                self.receive(piece, false, request)
            }
            (PACKAGE_URI, Contents::Single(Value::String(uri))) if uri.is_empty() => self.cancel(),
            (PACKAGE_URI, Contents::Single(Value::String(uri))) => self.pull(uri),
            _ => Err(Error::BadRequest),
        }
    }

    fn write_piece(
        &mut self,
        _instance: u16,
        _resource: u16,
        piece: Piece,
        request: &mut Request,
    ) -> Result<(), Error> {
        self.receive(piece, true, request)
    }

    fn write_ended(&mut self, _instance: u16, _resource: u16, server: u16) {
        let is_of = |push: &Push| push.in_pieces && push.server == server;
        if self.push.as_ref().is_some_and(is_of) {
            self.abandon(UpdateResult::Failed(Failure::ConnectionLost));
        }
    }

    fn execute(
        &mut self,
        _instance: u16,
        _resource: u16,
        _arguments: &Arguments,
        _request: &mut Request,
    ) -> Result<(), Error> {
        if self.state != State::Downloaded {
            return Err(Error::NotAllowed);
        }
        self.state = State::Updating;
        self.result = UpdateResult::Initial;
        // Whether it works the Update Result says.
        let _ = self.start(Task::Install, None, F::install);
        Ok(())
    }

    fn accepts(&self, changes: &BTreeMap<u16, Change>) -> bool {
        changes.iter().all(|(instance, change)| {
            *instance == 0
                && match change {
                    Change::Delete => true,
                    Change::Replace(values) | Change::Update(values) => {
                        let mut packages = values.iter().filter(is_package);
                        let package = packages.next();
                        // Nobody would know which of two it is to be.
                        packages.next().is_none()
                            && package.is_none_or(|(resource, _)| {
                                self.state != State::Updating
                                    && (*resource != PACKAGE || self.takes_push)
                            })
                            && values.iter().all(|value| {
                                matches!(
                                    value,
                                    (&PACKAGE, Contents::Single(Value::Opaque(_)))
                                        | (
                                            &(PACKAGE_URI | NAME | VERSION),
                                            Contents::Single(Value::String(_)),
                                        )
                                )
                            })
                    }
                }
        })
    }

    fn configure(&mut self, changes: BTreeMap<u16, Change>) {
        for change in changes.into_values() {
            let is_deleted = change == Change::Delete;
            let (mut values, is_kept) = match change {
                Change::Delete => (Values::new(), false),
                Change::Replace(values) => (values, false),
                Change::Update(values) => {
                    let is_package = |id| values.contains_key(id);
                    let is_kept = ![PACKAGE, PACKAGE_URI].iter().any(is_package);
                    (values, is_kept)
                }
            };
            // What is being installed nobody can take back.
            if self.state != State::Updating && !is_kept {
                self.abandon(UpdateResult::Initial);
            }
            self.is_deleted = is_deleted;
            let names = [values.remove(&NAME), values.remove(&VERSION)];
            if let Some((resource, contents)) = values
                .into_iter()
                .find(|(id, contents)| is_package(&(id, contents)))
            {
                let written = Values::from([(resource, contents)]);
                let mut request = Request::new(BOOTSTRAP_SERVER, None);
                let answer = self.write(0, written, &mut request);
                // The flash may still be at a piece of the package before. Only the result can say so.
                if !matches!(answer, Ok(()) | Err(Error::Later))
                    && self.state == State::Idle
                    && self.result == UpdateResult::Initial
                {
                    self.result = UpdateResult::Failed(Failure::UpdateFailed);
                }
            }
            let [name, version] = names;
            for (is_called, written) in [
                (&mut self.package_name, name),
                (&mut self.package_version, version),
            ] {
                if let Some(Contents::Single(Value::String(text))) = written {
                    *is_called = Some(text);
                }
            }
        }
    }

    /// Only a bootstrap server deletes one, with `configure`.
    fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
        Err(Error::NotAllowed)
    }
}

/// Whether what is written to Package or Package URI is one, and not empty, which cancels an update.
fn is_package(value: &(&u16, &Contents)) -> bool {
    match *value {
        (&PACKAGE, Contents::Single(Value::Opaque(bytes))) => !matches!(bytes.as_slice(), [] | [0]),
        (&PACKAGE_URI, Contents::Single(Value::String(uri))) => !uri.is_empty(),
        _ => false,
    }
}
