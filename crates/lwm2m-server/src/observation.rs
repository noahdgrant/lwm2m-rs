use alloc::{
    collections::{BTreeMap, BTreeSet},
    string::String,
    vec::Vec,
};
use core::{fmt, time::Duration};

use lwm2m_core::{data::DataFormat, path::Path, status::StatusCode};

use crate::{RegistrationId, Request, RequestError, RequestId, request::Expected};

/// What to observe: an object, an instance, a resource or a resource instance (LwM2M Core 1.1,
/// section 6.4.1).
///
/// When a device notifies is for its attributes to say: see
/// [`Request::write_attributes`](crate::Request::write_attributes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Observe {
    path: Path,
    format: Option<DataFormat>,
    timeout: Option<Duration>,
}

impl Observe {
    /// Observes what is at a path.
    pub fn new(path: Path) -> Self {
        Self {
            path,
            format: None,
            timeout: None,
        }
    }

    /// The format of the values. Without it the device picks one, as for
    /// [`Request::read`](crate::Request::read). Only the SenML formats can say when a value was
    /// so.
    pub fn with_format(mut self, format: DataFormat) -> Self {
        self.format = Some(format);
        self
    }

    /// How long until it ends with [`RequestError::TimedOut`](crate::RequestError::TimedOut) if
    /// there is no first answer, as [`Request::with_timeout`](crate::Request::with_timeout) says,
    /// also for a device that sleeps. It has this long again each time the device registers and the
    /// observation [starts again](crate::Server#observations).
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    pub(crate) fn path(&self) -> Path {
        self.path
    }

    pub(crate) fn timeout(&self) -> Option<Duration> {
        self.timeout
    }

    /// The same without the Observe option.
    pub(crate) fn as_read(&self) -> Request {
        let mut request = Request::read(self.path);
        if let Some(format) = self.format {
            request = request.with_format(format);
        }
        if let Some(timeout) = self.timeout {
            request = request.with_timeout(timeout);
        }
        request
    }

    fn is_same_target(&self, other: &Self) -> bool {
        (self.path, self.format) == (other.path, other.format)
    }
}

impl From<Path> for Observe {
    fn from(path: Path) -> Self {
        Self::new(path)
    }
}

/// What the server calls an observation. No other of any device of the server has it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ObservationId(pub(crate) RequestId);

/// Why an observation has ended.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum ObservationEnd {
    /// The registration has ended. When the device only registers again, the observation goes on:
    /// see [Observations](crate::Server#observations).
    NotRegistered,
    /// The device registered again, and does not list the object or the instance any more.
    NotListed,
    /// The device registered again, but the observation could not be started again. This says why,
    /// such as [`RequestError::TimedOut`]. When the device refuses, it is
    /// [`Refused`](Self::Refused).
    ///
    /// The registration stands, so no [`Event::Registered`](crate::Event::Registered) follows:
    /// observe again if it is still wanted.
    NotRestarted(RequestError),
    /// The device sent an error in place of a value, such as 4.04 when what was observed is gone.
    #[non_exhaustive]
    Refused {
        /// The status code.
        code: StatusCode,
        /// What the device says to a person, which is often nothing.
        diagnostic: String,
    },
    /// The device sent a value and did not say that more follow. A device that does not observe
    /// does so with the first. Also when what it sent last, a value or an error, was large and
    /// could not be had whole.
    Stopped,
}

impl fmt::Display for ObservationEnd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRegistered => f.write_str("the device is not registered any more"),
            Self::NotListed => f.write_str("the device does not have it any more"),
            Self::NotRestarted(error) => write!(f, "it could not be started again: {error}"),
            Self::Refused { code, diagnostic } if diagnostic.is_empty() => {
                write!(f, "the device ended it with {code}")
            }
            Self::Refused { code, diagnostic } => {
                write!(f, "the device ended it with {code}: {diagnostic}")
            }
            Self::Stopped => f.write_str("the device does not notify any more"),
        }
    }
}

impl ObservationEnd {
    /// Why one ends that was to be started again.
    pub(crate) fn not_restarted(error: RequestError) -> Self {
        match error {
            RequestError::NotRegistered => Self::NotRegistered,
            error => Self::NotRestarted(error),
        }
    }
}

/// An observation, from when it is asked for until it ends.
pub(crate) struct Observation {
    pub device: RegistrationId,
    pub what: Observe,
    /// It is new with each registration, so that no notification of an earlier one counts.
    pub token: Vec<u8>,
    pub expected: Expected,
    /// Whether the application has had the first values.
    pub begun: bool,
    /// When those have to be there, if the application says.
    pub first_until: Option<Duration>,
}

/// The observations of all devices.
#[derive(Default)]
pub(crate) struct Observations {
    all: BTreeMap<ObservationId, Observation>,
    by_token: BTreeMap<Vec<u8>, ObservationId>,
    by_device: BTreeMap<RegistrationId, BTreeSet<ObservationId>>,
}

impl Observations {
    pub fn add(&mut self, id: ObservationId, observation: Observation) {
        self.by_token.insert(observation.token.clone(), id);
        let device = self.by_device.entry(observation.device).or_default();
        device.insert(id);
        self.all.insert(id, observation);
    }

    pub fn remove(&mut self, id: ObservationId) -> Option<Observation> {
        let observation = self.all.remove(&id)?;
        self.by_token.remove(&observation.token);
        if let Some(ids) = self.by_device.get_mut(&observation.device) {
            ids.remove(&id);
            if ids.is_empty() {
                self.by_device.remove(&observation.device);
            }
        }
        Some(observation)
    }

    /// Notes that the application has the first values.
    pub fn begin(&mut self, id: ObservationId) {
        if let Some(observation) = self.all.get_mut(&id) {
            observation.begun = true;
        }
    }

    pub fn len(&self) -> usize {
        self.all.len()
    }

    pub fn count(&self, device: &RegistrationId) -> usize {
        self.by_device.get(device).map_or(0, BTreeSet::len)
    }

    pub fn of(&self, device: &RegistrationId) -> Vec<ObservationId> {
        let ids = self.by_device.get(device).into_iter().flatten();
        ids.copied().collect()
    }

    pub fn by_token(&self, token: &[u8]) -> Option<(ObservationId, &Observation)> {
        let id = self.by_token.get(token)?;
        Some((*id, self.all.get(id)?))
    }

    /// The one of a device for the same as this.
    pub fn same(&self, device: &RegistrationId, what: &Observe) -> Option<ObservationId> {
        let mut ids = self.by_device.get(device)?.iter();
        let same = |id: &&_| {
            let observation = self.all.get(*id);
            observation.is_some_and(|observation| observation.what.is_same_target(what))
        };
        ids.find(same).copied()
    }

    pub fn get(&self, id: ObservationId) -> Option<&Observation> {
        self.all.get(&id)
    }
}
