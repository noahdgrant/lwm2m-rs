//! The parameters of a registration, as the Uri-Query options of a Register and of an Update
//! carry them (LwM2M Transport 1.1, section 6.4.3).
//!
//! Parameters with an unknown name are skipped: other implementations send their own.
//! A known one that is repeated or malformed is an error.

use alloc::{
    borrow::{Cow, ToOwned},
    format,
    string::{String, ToString},
};
use core::{fmt, str::FromStr};

use coap_lite::{CoapOption, Packet};

/// The Uri-Path a client registers at.
pub const REGISTER_PATH: &str = "rd";

/// The longest a Uri-Query option may be (RFC 7252, section 5.10).
const MAX_QUERY: usize = 255;

pub(crate) const ENDPOINT: &str = "ep";
const LIFETIME: &str = "lt";
const VERSION: &str = "lwm2m";
const BINDINGS: &str = "b";
const QUEUE_MODE: &str = "Q";
const SMS_NUMBER: &str = "sms";

/// The version of LwM2M a client speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum ProtocolVersion {
    /// LwM2M 1.0.
    V1_0,
    /// LwM2M 1.1.
    V1_1,
}

/// The transports a client can be reached over.
///
/// Start from [`Bindings::UDP`], and set the fields that differ. At least one has to be set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Bindings {
    /// `U`
    pub udp: bool,
    /// `T`, from LwM2M 1.1 on.
    pub tcp: bool,
    /// `S`
    pub sms: bool,
    /// `N`, such as 3GPP CIoT and LoRaWAN, from LwM2M 1.1 on.
    pub non_ip: bool,
}

/// The parameters of a Register.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Register {
    /// The client's name, unique on the server. LwM2M 1.0 requires it. From 1.1 on it may be
    /// left out when the server knows the client by its credentials.
    pub endpoint: Option<String>,
    /// For how many seconds the registration lasts without an Update. With 0 it does not end:
    /// LwM2M 1.2 says so, and the versions before it do not say what 0 means.
    pub lifetime: u32,
    /// The version of LwM2M the client speaks. One that says a later 1.x is read as LwM2M 1.1.
    pub version: ProtocolVersion,
    /// The transports the client can be reached over.
    pub bindings: Bindings,
    /// Whether the client sleeps, and the server has to keep its requests until it is awake.
    pub queue_mode: bool,
    /// Where the client can be reached over SMS: an MSISDN, or from LwM2M 1.1 on an external
    /// identifier. One with a `+` before the number cannot be sent (LwM2M Transport 1.1, section
    /// 6.4.3). A server takes it as it comes: some clients send it so.
    pub sms_number: Option<String>,
}

/// The parameters of an Update: those that changed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Update {
    /// The new [`Register::lifetime`].
    pub lifetime: Option<u32>,
    /// The new [`Register::bindings`]. LwM2M 1.0 has one parameter for this and
    /// [`queue_mode`](Self::queue_mode), so there neither is set without the other.
    pub bindings: Option<Bindings>,
    /// The new [`Register::queue_mode`]. From LwM2M 1.1 on it is a flag, which can say that
    /// Queue Mode is on but not that it is off: that takes a new Register.
    pub queue_mode: Option<bool>,
    /// The new [`Register::sms_number`].
    pub sms_number: Option<String>,
}

/// The parameters are not what they should be. The name in a variant is the parameter's in the
/// query.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParameterError {
    /// A required one is not there. A server answers with 4.00.
    Missing(&'static str),
    /// It is there more than once. A server answers with 4.00.
    Repeated(&'static str),
    /// Its value is malformed, too long, or not one the LwM2M version has. A server answers
    /// with 4.00.
    Invalid(&'static str),
    /// The client's LwM2M version is not 1.0, 1.1 or a later 1.x. A server answers with 4.12.
    UnsupportedVersion,
    /// The format a client prefers to be bootstrapped in is not one that it may be. A server
    /// answers with 4.15.
    UnsupportedFormat,
}

impl fmt::Display for ParameterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing(name) => write!(f, "the parameter {name} is missing"),
            Self::Repeated(name) => write!(f, "the parameter {name} is repeated"),
            Self::Invalid(name) => write!(f, "the parameter {name} is invalid"),
            Self::UnsupportedVersion => f.write_str("the LwM2M version is not supported"),
            Self::UnsupportedFormat => f.write_str("the preferred format is not supported"),
        }
    }
}

impl core::error::Error for ParameterError {}

impl fmt::Display for ProtocolVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::V1_0 => "1.0",
            Self::V1_1 => "1.1",
        })
    }
}

impl FromStr for ProtocolVersion {
    type Err = ParameterError;

    /// A later 1.x is LwM2M 1.1 here. Those with the same major number work together (LwM2M Core 1.1,
    /// section 5.2.1), so that is what to speak with such a client.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let minor = text.strip_prefix("1.").unwrap_or_default();
        let is_number = !minor.is_empty() && minor.bytes().all(|byte| byte.is_ascii_digit());
        match minor {
            "0" => Ok(Self::V1_0),
            _ if is_number && !minor.starts_with('0') => Ok(Self::V1_1),
            _ => Err(ParameterError::UnsupportedVersion),
        }
    }
}

impl Bindings {
    /// UDP alone, which a client that does not say has.
    pub const UDP: Self = Self {
        udp: true,
        ..Self::NONE
    };

    const NONE: Self = Self {
        udp: false,
        tcp: false,
        sms: false,
        non_ip: false,
    };

    /// The value of `b`. It is an error when the version has none for these. LwM2M 1.0 has Queue
    /// Mode in it (LwM2M 1.0, section 5.3.1.1), and later versions do not (LwM2M Core 1.1, section
    /// 6.2.1.2).
    pub fn write(
        self,
        version: ProtocolVersion,
        queue_mode: bool,
    ) -> Result<String, ParameterError> {
        const INVALID: ParameterError = ParameterError::Invalid(BINDINGS);
        if self == Self::NONE {
            return Err(INVALID);
        }
        if version == ProtocolVersion::V1_0 {
            let text = match (self.udp, self.sms, queue_mode) {
                _ if self.tcp || self.non_ip => return Err(INVALID),
                (true, false, false) => "U",
                (true, false, true) => "UQ",
                (true, true, false) => "US",
                (true, true, true) => "UQS",
                (false, _, false) => "S",
                (false, _, true) => "SQ",
            };
            return Ok(text.to_owned());
        }
        let letters = [
            (self.udp, 'U'),
            (self.tcp, 'T'),
            (self.sms, 'S'),
            (self.non_ip, 'N'),
        ];
        Ok(letters
            .iter()
            .filter(|(set, _)| *set)
            .map(|(_, letter)| letter)
            .collect())
    }

    /// The bindings in a value of `b`, or of the Binding of the Server object (`/1/x/7`), and
    /// whether Queue Mode is in it, which only LwM2M 1.0 has there.
    pub fn read(text: &str, version: ProtocolVersion) -> Result<(Self, bool), ParameterError> {
        const INVALID: ParameterError = ParameterError::Invalid(BINDINGS);
        let mut bindings = Self::NONE;
        let mut queue_mode = false;
        for letter in text.chars() {
            let set = match letter {
                'U' => &mut bindings.udp,
                'T' => &mut bindings.tcp,
                'S' => &mut bindings.sms,
                'N' => &mut bindings.non_ip,
                'Q' if version == ProtocolVersion::V1_0 => &mut queue_mode,
                _ => return Err(INVALID),
            };
            if core::mem::replace(set, true) {
                return Err(INVALID);
            }
        }
        // LwM2M 1.0 lists the values it has. Later versions allow the letters in any order.
        if version == ProtocolVersion::V1_0 && bindings.write(version, queue_mode)? != text {
            return Err(INVALID);
        }
        Ok((bindings, queue_mode))
    }
}

impl Default for Bindings {
    fn default() -> Self {
        Self::UDP
    }
}

impl Register {
    /// The parameters of a client that speaks LwM2M 1.1 over UDP and does not sleep.
    pub fn new(endpoint: impl Into<String>, lifetime: u32) -> Self {
        Self {
            endpoint: Some(endpoint.into()),
            lifetime,
            version: ProtocolVersion::V1_1,
            bindings: Bindings::UDP,
            queue_mode: false,
            sms_number: None,
        }
    }

    /// Adds the parameters to a Register.
    pub fn write(&self, request: &mut Packet) -> Result<(), ParameterError> {
        match &self.endpoint {
            Some(endpoint) => add(request, ENDPOINT, endpoint)?,
            None if self.version == ProtocolVersion::V1_0 => {
                return Err(ParameterError::Missing(ENDPOINT));
            }
            None => {}
        }
        add(request, LIFETIME, &self.lifetime.to_string())?;
        add(request, VERSION, &self.version.to_string())?;
        let bindings = self.bindings.write(self.version, self.queue_mode)?;
        add(request, BINDINGS, &bindings)?;
        if self.queue_mode && self.version != ProtocolVersion::V1_0 {
            add_queue_mode(request);
        }
        if let Some(number) = &self.sms_number {
            add_sms_number(request, number)?;
        }
        Ok(())
    }

    /// Reads the parameters of a Register.
    pub fn read(request: &Packet) -> Result<Self, ParameterError> {
        let version = find(request, VERSION)?
            .ok_or(ParameterError::Missing(VERSION))?
            .parse()?;
        let endpoint = find(request, ENDPOINT)?.map(str::to_owned);
        if endpoint.is_none() && version == ProtocolVersion::V1_0 {
            return Err(ParameterError::Missing(ENDPOINT));
        }
        let Update {
            lifetime,
            bindings,
            queue_mode,
            sms_number,
        } = Update::read(request, version)?;
        Ok(Self {
            endpoint,
            lifetime: lifetime.ok_or(ParameterError::Missing(LIFETIME))?,
            version,
            bindings: bindings.unwrap_or_default(),
            queue_mode: queue_mode.unwrap_or_default(),
            sms_number,
        })
    }

    /// The registration after `update`.
    pub fn apply(&mut self, update: &Update) {
        let Update {
            lifetime,
            bindings,
            queue_mode,
            sms_number,
        } = update.clone();
        self.lifetime = lifetime.unwrap_or(self.lifetime);
        self.bindings = bindings.unwrap_or(self.bindings);
        self.queue_mode = queue_mode.unwrap_or(self.queue_mode);
        self.sms_number = sms_number.or(self.sms_number.take());
    }

    /// The Update that turns this registration into `new`, with only what changed. `None` when
    /// an Update cannot say it and the client has to register again: the endpoint name or the
    /// version changed, the SMS number is gone, or Queue Mode is off and it is not LwM2M 1.0.
    pub fn update_to(&self, new: &Self) -> Option<Update> {
        let mut update = Update {
            lifetime: (new.lifetime != self.lifetime).then_some(new.lifetime),
            bindings: (new.bindings != self.bindings).then_some(new.bindings),
            queue_mode: (new.queue_mode != self.queue_mode).then_some(new.queue_mode),
            sms_number: (new.sms_number != self.sms_number)
                .then(|| new.sms_number.clone())
                .flatten(),
        };
        if new.version == ProtocolVersion::V1_0 {
            if update.bindings.is_some() || update.queue_mode.is_some() {
                update.bindings = Some(new.bindings);
                update.queue_mode = Some(new.queue_mode);
            }
        } else if update.queue_mode == Some(false) {
            return None;
        }
        let mut updated = self.clone();
        updated.apply(&update);
        (updated == *new).then_some(update)
    }
}

impl Update {
    /// Adds the parameters to an Update of a registration with this version.
    pub fn write(
        &self,
        request: &mut Packet,
        version: ProtocolVersion,
    ) -> Result<(), ParameterError> {
        if let Some(lifetime) = self.lifetime {
            add(request, LIFETIME, &lifetime.to_string())?;
        }
        if version == ProtocolVersion::V1_0 {
            match (self.bindings, self.queue_mode) {
                (Some(bindings), Some(queue_mode)) => {
                    add(request, BINDINGS, &bindings.write(version, queue_mode)?)?;
                }
                (None, None) => {}
                _ => return Err(ParameterError::Invalid(BINDINGS)),
            }
        } else {
            if let Some(bindings) = self.bindings {
                add(request, BINDINGS, &bindings.write(version, false)?)?;
            }
            match self.queue_mode {
                Some(true) => add_queue_mode(request),
                Some(false) => return Err(ParameterError::Invalid(QUEUE_MODE)),
                None => {}
            }
        }
        if let Some(number) = &self.sms_number {
            add_sms_number(request, number)?;
        }
        Ok(())
    }

    /// Reads the parameters of an Update of a registration with this version.
    pub fn read(request: &Packet, version: ProtocolVersion) -> Result<Self, ParameterError> {
        let mut update = Self::default();
        if let Some(lifetime) = find(request, LIFETIME)? {
            // The parser of numbers takes a sign.
            let valid = lifetime.bytes().all(|byte| byte.is_ascii_digit());
            let lifetime = valid.then(|| lifetime.parse().ok()).flatten();
            update.lifetime = Some(lifetime.ok_or(ParameterError::Invalid(LIFETIME))?);
        }
        if let Some(text) = find(request, BINDINGS)? {
            let mut text = Cow::Borrowed(text);
            // MQTT and HTTP, which a client of LwM2M 1.2 may have next to those that are known here.
            if version != ProtocolVersion::V1_0 && text.contains(['M', 'H']) {
                text = text.replace(['M', 'H'], "").into();
                if text.is_empty() {
                    return Err(ParameterError::Invalid(BINDINGS));
                }
            }
            let (bindings, queue_mode) = Bindings::read(&text, version)?;
            update.bindings = Some(bindings);
            if version == ProtocolVersion::V1_0 {
                update.queue_mode = Some(queue_mode);
            }
        }
        if version != ProtocolVersion::V1_0 && find_queue_mode(request)? {
            update.queue_mode = Some(true);
        }
        update.sms_number = find(request, SMS_NUMBER)?.map(str::to_owned);
        Ok(update)
    }
}

pub(crate) fn add(
    request: &mut Packet,
    name: &'static str,
    value: &str,
) -> Result<(), ParameterError> {
    let query = format!("{name}={value}");
    if value.is_empty() || query.len() > MAX_QUERY {
        return Err(ParameterError::Invalid(name));
    }
    request.add_option(CoapOption::UriQuery, query.into_bytes());
    Ok(())
}

/// An MSISDN has no `+` before the country code (LwM2M Transport 1.1, section 6.4.3). An external
/// identifier, which has an `@`, may begin with anything.
fn add_sms_number(request: &mut Packet, number: &str) -> Result<(), ParameterError> {
    if number.starts_with('+') && !number.contains('@') {
        return Err(ParameterError::Invalid(SMS_NUMBER));
    }
    add(request, SMS_NUMBER, number)
}

fn add_queue_mode(request: &mut Packet) {
    request.add_option(CoapOption::UriQuery, QUEUE_MODE.as_bytes().to_owned());
}

/// What follows the name of each occurrence of a parameter: nothing, or `=` and the value.
fn occurrences<'a>(request: &'a Packet, name: &'static str) -> impl Iterator<Item = &'a [u8]> {
    request
        .get_option(CoapOption::UriQuery)
        .into_iter()
        .flatten()
        .filter_map(|query| query.strip_prefix(name.as_bytes()))
        .filter(|rest| matches!(rest.first(), None | Some(b'=')))
}

/// The value of a parameter that has to have one.
pub(crate) fn find<'a>(
    request: &'a Packet,
    name: &'static str,
) -> Result<Option<&'a str>, ParameterError> {
    let mut found = occurrences(request, name);
    let Some(rest) = found.next() else {
        return Ok(None);
    };
    if found.next().is_some() {
        return Err(ParameterError::Repeated(name));
    }
    rest.strip_prefix(b"=")
        .filter(|value| !value.is_empty() && name.len() + rest.len() <= MAX_QUERY)
        .and_then(|value| core::str::from_utf8(value).ok())
        .map(Some)
        .ok_or(ParameterError::Invalid(name))
}

/// Whether the flag, which has no value, is there.
fn find_queue_mode(request: &Packet) -> Result<bool, ParameterError> {
    let mut found = occurrences(request, QUEUE_MODE);
    match (found.next(), found.next()) {
        (None, _) => Ok(false),
        (Some([]), None) => Ok(true),
        (Some(_), None) => Err(ParameterError::Invalid(QUEUE_MODE)),
        (Some(_), Some(_)) => Err(ParameterError::Repeated(QUEUE_MODE)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ParameterError::*;
    use ProtocolVersion::*;
    use alloc::vec::Vec;

    fn request(queries: &[&str]) -> Packet {
        let mut packet = Packet::new();
        for query in queries {
            packet.add_option(CoapOption::UriQuery, query.as_bytes().to_vec());
        }
        packet
    }

    fn queries(packet: &Packet) -> Vec<&str> {
        let options = packet.get_option(CoapOption::UriQuery).into_iter();
        options
            .flatten()
            .map(|query| core::str::from_utf8(query).unwrap())
            .collect()
    }

    fn written(register: &Register) -> Result<Packet, ParameterError> {
        let mut packet = Packet::new();
        register.write(&mut packet).map(|()| packet)
    }

    fn bindings(letters: &str) -> Bindings {
        Bindings {
            udp: letters.contains('U'),
            tcp: letters.contains('T'),
            sms: letters.contains('S'),
            non_ip: letters.contains('N'),
        }
    }

    #[test]
    fn what_leshan_registers_with_is_read() {
        // From the datagram Leshan 2.0.0-M18's demo client sends with `-q -aa foo=bar`.
        let request = request(&["lt=20", "Q", "b=UT", "ep=dev-1", "lwm2m=1.1", "foo=bar"]);
        let mut expected = Register::new("dev-1", 20);
        expected.bindings.tcp = true;
        expected.queue_mode = true;
        assert_eq!(Register::read(&request), Ok(expected));
    }

    #[test]
    fn a_register_is_written_as_each_version_has_it() {
        let mut register = Register::new("dev", 300);
        register.queue_mode = true;
        register.sms_number = Some("15550100".to_owned());
        let packet = written(&register).unwrap();
        assert_eq!(
            queries(&packet),
            ["ep=dev", "lt=300", "lwm2m=1.1", "b=U", "Q", "sms=15550100"]
        );
        assert_eq!(Register::read(&packet), Ok(register.clone()));

        register.version = V1_0;
        let packet = written(&register).unwrap();
        assert_eq!(
            queries(&packet),
            ["ep=dev", "lt=300", "lwm2m=1.0", "b=UQ", "sms=15550100"]
        );
        assert_eq!(Register::read(&packet), Ok(register));
    }

    #[test]
    fn a_client_that_says_no_binding_has_udp() {
        let read = Register::read(&request(&["ep=a", "lt=1", "lwm2m=1.0"])).unwrap();
        assert_eq!((read.bindings, read.queue_mode), (Bindings::UDP, false));
        let read = Register::read(&request(&["ep=a", "lt=1", "lwm2m=1.1", "Q"])).unwrap();
        assert_eq!((read.bindings, read.queue_mode), (Bindings::UDP, true));
    }

    #[test]
    fn each_version_has_its_bindings() {
        for (text, letters, queue_mode) in [
            ("U", "U", false),
            ("UQ", "U", true),
            ("S", "S", false),
            ("SQ", "S", true),
            ("US", "US", false),
            ("UQS", "US", true),
        ] {
            let expected = (bindings(letters), queue_mode);
            assert_eq!(Bindings::read(text, V1_0), Ok(expected));
            assert_eq!(expected.0.write(V1_0, queue_mode).unwrap(), text);
        }
        for text in ["Q", "QU", "SU", "USQ", "UQSQ", "T", "N", "UU", "u"] {
            assert_eq!(Bindings::read(text, V1_0), Err(Invalid("b")), "{text}");
        }

        for text in ["U", "T", "S", "N", "UT", "UTSN"] {
            assert_eq!(Bindings::read(text, V1_1), Ok((bindings(text), false)));
            assert_eq!(bindings(text).write(V1_1, true).unwrap(), text);
        }
        assert_eq!(Bindings::read("SU", V1_1), Ok((bindings("US"), false)));
        for text in ["UQ", "UU", "X", "U T"] {
            assert_eq!(Bindings::read(text, V1_1), Err(Invalid("b")), "{text}");
        }

        for (letters, version) in [("", V1_0), ("", V1_1), ("UT", V1_0), ("N", V1_0)] {
            let written = bindings(letters).write(version, false);
            assert_eq!(written, Err(Invalid("b")));
        }
    }

    #[test]
    fn only_lwm2m_1_0_requires_the_endpoint_name() {
        let mut register = Register::new("", 1);
        assert_eq!(written(&register), Err(Invalid("ep")));
        register.endpoint = None;
        assert_eq!(
            Register::read(&written(&register).unwrap()),
            Ok(register.clone())
        );
        register.version = V1_0;
        assert_eq!(written(&register), Err(Missing("ep")));
        let read = Register::read(&request(&["lt=1", "lwm2m=1.0"]));
        assert_eq!(read, Err(Missing("ep")));
    }

    #[test]
    fn a_client_of_a_later_1_x_is_read_as_one_of_1_1() {
        for version in ["1.2", "1.3", "1.10", "1.99999999999999999999"] {
            let version = format!("lwm2m={version}");
            let read = Register::read(&request(&["ep=a", "lt=1", &version, "b=UMH", "Q", "pid=1"]));
            let mut expected = Register::new("a", 1);
            expected.queue_mode = true;
            assert_eq!(read, Ok(expected), "{version}");
        }
        let update = Update::read(&request(&["b=HT"]), V1_1).unwrap();
        assert_eq!(update.bindings, Some(bindings("T")));
        // With none that is known here it cannot be reached.
        let read = Update::read(&request(&["b=M"]), V1_1);
        assert_eq!(read, Err(Invalid("b")));
        assert_eq!(Update::read(&request(&["b=UM"]), V1_0), Err(Invalid("b")));
    }

    #[test]
    fn a_wrong_parameter_is_an_error() {
        const REQUIRED: [&str; 3] = ["ep=a", "lt=1", "lwm2m=1.1"];
        for (query, error) in [
            ("ep=b", Repeated("ep")),
            ("lt=1", Repeated("lt")),
            ("lwm2m=1.1", Repeated("lwm2m")),
            ("b", Invalid("b")),
            ("b=", Invalid("b")),
            ("sms", Invalid("sms")),
            ("sms=", Invalid("sms")),
            ("Q=", Invalid("Q")),
            ("Q=1", Invalid("Q")),
        ] {
            let queries = [&REQUIRED[..], &[query]].concat();
            assert_eq!(Register::read(&request(&queries)), Err(error), "{query}");
        }
        for lifetime in ["", "-1", "+1", "1.5", " 1", "4294967296"] {
            let lifetime = format!("lt={lifetime}");
            let read = Register::read(&request(&["ep=a", "lwm2m=1.1", &lifetime]));
            assert_eq!(read, Err(Invalid("lt")), "{lifetime}");
        }
        for version in [
            "1", "1.", "1.x", "1.-2", "1.02", "1.00", "1.2.3", "2.0", "0.9", "1.1 ",
        ] {
            let version = format!("lwm2m={version}");
            // The version is told before what depends on it.
            let read = Register::read(&request(&["b=X", &version]));
            assert_eq!(read, Err(UnsupportedVersion), "{version}");
        }
        let without = |name| {
            let left = REQUIRED.iter().copied();
            let left: Vec<_> = left.filter(|query| !query.starts_with(name)).collect();
            Register::read(&request(&left))
        };
        assert_eq!(without("lt"), Err(Missing("lt")));
        assert_eq!(without("lwm2m"), Err(Missing("lwm2m")));
    }

    #[test]
    fn a_number_for_sms_is_sent_without_a_plus_and_received_as_it_comes() {
        for (number, is_sent) in [
            ("15550100", true),
            ("+15550100", false),
            ("+", false),
            ("dev@example.com", true),
            ("+dev@example.com", true),
        ] {
            let mut register = Register::new("dev", 300);
            register.sms_number = Some(number.to_owned());
            let update = Update {
                sms_number: register.sms_number.clone(),
                ..Update::default()
            };
            for version in [V1_0, V1_1] {
                register.version = version;
                let updated = update.write(&mut Packet::new(), version);
                let expected = is_sent.then_some(()).ok_or(Invalid("sms"));
                assert_eq!(written(&register).map(|_| ()), expected, "{number}");
                assert_eq!(updated, expected, "{number}");
                let query = format!("sms={number}");
                let version = format!("lwm2m={version}");
                let read = Register::read(&request(&["ep=dev", "lt=300", &version, &query]));
                assert_eq!(read, Ok(register.clone()), "{number}");
            }
        }
    }

    #[test]
    fn what_is_not_text_is_an_error_only_in_a_known_parameter() {
        let mut packet = request(&["ep=a", "lt=1", "lwm2m=1.1", "Qx", "bb=1", "", "="]);
        packet.add_option(CoapOption::UriQuery, b"x=\xFF".to_vec());
        assert_eq!(Register::read(&packet), Ok(Register::new("a", 1)));
        packet.add_option(CoapOption::UriQuery, b"sms=\xFF".to_vec());
        assert_eq!(Register::read(&packet), Err(Invalid("sms")));

        // LwM2M Core 1.1.1, section 6.2.2.
        let mut packet = request(&["lt=2", "Qx", "ep=b", "", "="]);
        packet.add_option(CoapOption::UriQuery, b"x=\xFF".to_vec());
        let expected = Update {
            lifetime: Some(2),
            ..Update::default()
        };
        assert_eq!(Update::read(&packet, V1_1), Ok(expected));
        packet.add_option(CoapOption::UriQuery, b"b=\xFF".to_vec());
        assert_eq!(Update::read(&packet, V1_1), Err(Invalid("b")));
    }

    #[test]
    fn a_parameter_fits_in_an_option() {
        let longest = Register::new("a".repeat(252), 1);
        let mut packet = written(&longest).unwrap();
        assert_eq!(Register::read(&packet), Ok(longest));
        let too_long = "a".repeat(253);
        assert_eq!(written(&Register::new(&*too_long, 1)), Err(Invalid("ep")));
        packet = request(&["lt=1", "lwm2m=1.1", &format!("ep={too_long}")]);
        assert_eq!(Register::read(&packet), Err(Invalid("ep")));
    }

    #[test]
    fn an_update_has_only_what_changed() {
        let change = |version, from: (&str, bool), to: (&str, bool)| {
            let mut old = Register::new("dev", 300);
            old.version = version;
            (old.bindings, old.queue_mode) = (bindings(from.0), from.1);
            let mut new = old.clone();
            (new.bindings, new.queue_mode) = (bindings(to.0), to.1);
            let update = old.update_to(&new)?;
            let mut packet = Packet::new();
            update.write(&mut packet, version).unwrap();
            assert_eq!(Update::read(&packet, version), Ok(update.clone()));
            old.apply(&update);
            assert_eq!(old, new);
            Some(queries(&packet).join("&"))
        };
        let expect = |text: &str| Some(text.to_owned());
        assert_eq!(change(V1_1, ("U", true), ("U", true)), expect(""));
        assert_eq!(change(V1_1, ("U", true), ("UT", true)), expect("b=UT"));
        assert_eq!(change(V1_1, ("U", false), ("U", true)), expect("Q"));
        assert_eq!(change(V1_1, ("U", true), ("U", false)), None);
        assert_eq!(change(V1_0, ("U", true), ("US", true)), expect("b=UQS"));
        assert_eq!(change(V1_0, ("U", false), ("U", true)), expect("b=UQ"));
        assert_eq!(change(V1_0, ("U", true), ("U", false)), expect("b=U"));

        let old = Register::new("dev", 300);
        let mut new = Register::new("dev", 60);
        new.sms_number = Some("15550100".to_owned());
        let mut packet = Packet::new();
        let update = old.update_to(&new).unwrap();
        update.write(&mut packet, V1_1).unwrap();
        assert_eq!(queries(&packet), ["lt=60", "sms=15550100"]);
        // An Update has no way to say these.
        assert_eq!(new.update_to(&old), None);
        assert_eq!(old.update_to(&Register::new("other", 300)), None);
    }

    #[test]
    fn an_update_that_cannot_be_said_is_not_written() {
        let write = |update: Update, version| update.write(&mut Packet::new(), version);
        let off = Update {
            queue_mode: Some(false),
            ..Update::default()
        };
        assert_eq!(write(off.clone(), V1_1), Err(Invalid("Q")));
        assert_eq!(write(off, V1_0), Err(Invalid("b")));
    }
}
