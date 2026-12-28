//! Answers that an object does not have yet.

use core::marker::PhantomData;

use crate::object::{Contents, Error};

/// What the client asks an object: who asks, and how to answer later.
///
/// `T` is what the answer is: [`Contents`] of a read, and nothing of the others.
///
/// An object that cannot answer at once takes a [`Ticket`], keeps it with the work it begins, and
/// returns [`Error::Later`]. When the work is done, the application gives the ticket and the
/// result to [`Client::answer`](crate::Client::answer).
///
/// ```
/// use lwm2m_client::{Contents, Definition, Error, Object, Request, Resource, Ticket};
/// use lwm2m_core::arguments::Arguments;
///
/// const VALVE: Definition<'static> = Definition::new(33000, &[Resource::execute(1).mandatory()]);
///
/// /// A valve that takes seconds to open.
/// #[derive(Default)]
/// struct Valve {
///     opening: Option<Ticket>,
/// }
///
/// impl Object for Valve {
///     fn definition(&self) -> Definition<'_> {
///         VALVE
///     }
///
///     fn read(&mut self, _: u16, _: u16, _: &mut Request<Contents>) -> Result<Contents, Error> {
///         Err(Error::NotFound)
///     }
///
///     fn execute(
///         &mut self,
///         _instance: u16,
///         _resource: u16,
///         _arguments: &Arguments,
///         request: &mut Request,
///     ) -> Result<(), Error> {
///         if self.opening.is_some() {
///             return Err(Error::Unavailable);
///         }
///         self.opening = Some(request.later()?);
///         // Start the motor here.
///         Err(Error::Later)
///     }
///
///     // The valve is part of the device.
///     fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
///         Err(Error::NotAllowed)
///     }
/// }
///
/// # use core::time::Duration;
/// # use lwm2m_client::{Client, Config, objects::{Device, Server}};
/// # use lwm2m_core::registration::Register;
/// # let mut objects = (Valve::default(), Server::new(1, 300), Device::default());
/// # let random = |bytes: &mut [u8]| bytes.fill(4);
/// # let now = Duration::ZERO;
/// # let parameters = Register::new("my-device", 300);
/// # let mut client = Client::new(parameters, &mut objects, Config::default(), random)?;
/// // When the motor has stopped:
/// if let Some(ticket) = objects.0.opening.take() {
///     client.answer(ticket, Ok(()), &mut objects, now);
/// }
/// # Ok::<(), lwm2m_client::RegistrationError>(())
/// ```
///
/// The object is not asked again for what it answers later, however long that takes. But a request
/// that takes several reads, such as a Read of an instance, is handled again after each later
/// answer: the resources that were read at once are then read again. See
/// [`Object::read`](crate::Object::read).
///
/// The client stops waiting after 93 seconds by default, when the server gets 5.03, and when the
/// registration or the connection ends. The object is not told, and need not know: the ticket then
/// answers nothing, and never another request. What the work changed stays, and is for the
/// application to undo if it has to. No server is told of it either: when the work may end after
/// the client has stopped waiting, call
/// [`Client::values_changed`](crate::Client::values_changed) too, with what it changed.
///
/// So it is with rights. An instance that an object makes after that has none, so with access control
/// no server gets to it. Of one that it deletes after that the rights stay, and go for the next
/// instance that the application or a bootstrap server makes with that ID. Undo the work, or put the
/// rights right in [`AccessControl`](crate::objects::AccessControl), and then call
/// [`Client::objects_changed`](crate::Client::objects_changed) or that of the
/// [`Endpoint`](crate::endpoint::Endpoint). Not during a bootstrap, which goes by what there was when
/// it began to change something: it waits for the objects until the client has stopped waiting, and no
/// longer.
#[derive(Debug)]
pub struct Request<T = ()> {
    server: u16,
    /// `None` when the client cannot wait, or the ticket is taken.
    id: Option<TicketId>,
    answer: PhantomData<fn(T)>,
}

impl<T> Request<T> {
    pub(crate) fn new(server: u16, id: Option<TicketId>) -> Self {
        Self {
            server,
            id,
            answer: PhantomData,
        }
    }

    /// Which server asks, as the instance of the Server object (1) that is about it:
    /// [`Config::server_instance`](crate::Config::server_instance). It is 65535, which no instance
    /// is, when a [`Bootstrap`](crate::bootstrap::Bootstrap) asks.
    pub fn server(&self) -> u16 {
        self.server
    }

    /// Takes what a later answer needs. Return [`Error::Later`] then: with anything else that is
    /// the answer, and the ticket answers nothing.
    ///
    /// It is [`Error::Unavailable`] when as many requests wait as the client allows
    /// ([`Config::max_waiting_requests`](crate::Config::max_waiting_requests)), so call it before
    /// the work begins, with a `?`. There is one ticket for each request.
    pub fn later(&mut self) -> Result<Ticket<T>, Error> {
        let id = self.id.take().ok_or(Error::Unavailable)?;
        Ok(Ticket {
            id,
            answer: PhantomData,
        })
    }

    pub(crate) fn is_untouched(&self) -> bool {
        self.id.is_some()
    }
}

/// The right to answer one request later. See [`Request`].
#[derive(Debug, PartialEq, Eq)]
#[must_use = "without it the server gets no answer but 5.03"]
pub struct Ticket<T = ()> {
    pub(crate) id: TicketId,
    answer: PhantomData<fn(T)>,
}

/// It is not that of any other request, also of another client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TicketId {
    pub(crate) client: [u8; 8],
    pub(crate) number: u64,
}

/// What a later answer can be: [`Contents`], or nothing.
pub trait Answer: sealed::Answer {}

impl<T: sealed::Answer> Answer for T {}

/// The result of what an object did later.
pub enum Answered {
    Read(Result<Contents, Error>),
    Done(Result<(), Error>),
}

mod sealed {
    use super::{Answered, Contents, Error};

    pub trait Answer: Sized {
        fn answered(result: Result<Self, Error>) -> Answered;
    }

    impl Answer for Contents {
        fn answered(result: Result<Self, Error>) -> Answered {
            Answered::Read(result)
        }
    }

    impl Answer for () {
        fn answered(result: Result<Self, Error>) -> Answered {
            Answered::Done(result)
        }
    }
}
