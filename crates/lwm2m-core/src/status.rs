//! What the answer to a request says of how it went.

use core::{fmt, time::Duration};

use crate::coap::{CoapOption, MessageClass, Packet, ResponseType, option_value::OptionValueU32};

/// How long a response is good without a Max-Age option (RFC 7252, section 5.10.5).
const DEFAULT_MAX_AGE: Duration = Duration::from_secs(60);

/// The code of an answer (RFC 7252, section 12.1.2), such as 4.04. LwM2M Transport 1.1, section
/// 6.7, says what each means for an operation.
///
/// ```
/// use lwm2m_core::status::StatusCode;
///
/// let code = StatusCode::NOT_FOUND;
/// assert_eq!(code.to_string(), "4.04");
/// // The class is in the upper 3 bits, and the detail in the lower 5.
/// assert_eq!(u8::from(code), 4 << 5 | 4);
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StatusCode(u8);

impl StatusCode {
    /// 2.01
    pub const CREATED: Self = Self::new(2, 1);
    /// 2.02
    pub const DELETED: Self = Self::new(2, 2);
    /// 2.04
    pub const CHANGED: Self = Self::new(2, 4);
    /// 2.05
    pub const CONTENT: Self = Self::new(2, 5);
    /// 4.00
    pub const BAD_REQUEST: Self = Self::new(4, 0);
    /// 4.01
    pub const UNAUTHORIZED: Self = Self::new(4, 1);
    /// 4.02
    pub const BAD_OPTION: Self = Self::new(4, 2);
    /// 4.03
    pub const FORBIDDEN: Self = Self::new(4, 3);
    /// 4.04
    pub const NOT_FOUND: Self = Self::new(4, 4);
    /// 4.05
    pub const METHOD_NOT_ALLOWED: Self = Self::new(4, 5);
    /// 4.06
    pub const NOT_ACCEPTABLE: Self = Self::new(4, 6);
    /// 4.08
    pub const REQUEST_ENTITY_INCOMPLETE: Self = Self::new(4, 8);
    /// 4.09
    pub const CONFLICT: Self = Self::new(4, 9);
    /// 4.12
    pub const PRECONDITION_FAILED: Self = Self::new(4, 12);
    /// 4.13
    pub const REQUEST_ENTITY_TOO_LARGE: Self = Self::new(4, 13);
    /// 4.15
    pub const UNSUPPORTED_CONTENT_FORMAT: Self = Self::new(4, 15);
    /// 4.29 Too Many Requests (RFC 8516, section 3).
    pub const TOO_MANY_REQUESTS: Self = Self::new(4, 29);
    /// 5.00
    pub const INTERNAL_SERVER_ERROR: Self = Self::new(5, 0);
    /// 5.03
    pub const SERVICE_UNAVAILABLE: Self = Self::new(5, 3);

    const fn new(class: u8, detail: u8) -> Self {
        Self(class << 5 | detail)
    }

    /// Whether CoAP has this code, or an extension of it that this crate knows.
    pub fn is_known(self) -> bool {
        matches!(MessageClass::from(self.0), MessageClass::Response(_))
    }

    /// Whether this says as much as `expected` does. A code that is not
    /// [known](Self::is_known) counts as the generic one of its class: 4.00 or 5.00. There is none
    /// for success, so one of class 2 says that the request was successful, whichever `expected` is
    /// of these, and nothing more (RFC 7252, section 5.2).
    ///
    /// ```
    /// use lwm2m_core::status::StatusCode;
    ///
    /// let unknown = StatusCode::from(4 << 5 | 30);
    /// assert!(unknown.counts_as(StatusCode::BAD_REQUEST));
    /// assert!(!unknown.counts_as(StatusCode::NOT_FOUND));
    /// assert!(StatusCode::from(2 << 5 | 30).counts_as(StatusCode::CHANGED));
    /// assert!(!StatusCode::CONTENT.counts_as(StatusCode::CHANGED));
    /// ```
    pub fn counts_as(self, expected: Self) -> bool {
        const SUCCESS: u8 = 2;
        let class = self.0 >> 5;
        self == expected
            || !self.is_known()
                && match class {
                    SUCCESS => expected.0 >> 5 == SUCCESS,
                    _ => expected == Self::new(class, 0),
                }
    }
}

/// How long a response is good (RFC 7252, section 5.10.5).
#[doc(hidden)]
pub fn max_age(response: &Packet) -> Duration {
    let seconds = response.get_first_option_as::<OptionValueU32>(CoapOption::MaxAge);
    let seconds = seconds.and_then(Result::ok);
    seconds.map_or(DEFAULT_MAX_AGE, |seconds| {
        Duration::from_secs(seconds.0.into())
    })
}

/// How long to wait before the next attempt, if the response is 5.03 (RFC 7252, section 5.9.3.4).
#[doc(hidden)]
pub fn retry_after(response: &Packet) -> Option<Duration> {
    let is_busy = response.header.code == MessageClass::Response(ResponseType::ServiceUnavailable);
    is_busy.then(|| max_age(response))
}

impl From<u8> for StatusCode {
    /// From the byte that a CoAP message has.
    fn from(code: u8) -> Self {
        Self(code)
    }
}

impl From<StatusCode> for u8 {
    fn from(code: StatusCode) -> Self {
        code.0
    }
}

impl fmt::Display for StatusCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{:02}", self.0 >> 5, self.0 & 0x1F)
    }
}

impl fmt::Debug for StatusCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "StatusCode({self})")
    }
}

#[cfg(test)]
mod tests {
    use alloc::{format, string::ToString};

    use super::*;

    #[test]
    fn a_code_is_shown_as_its_class_and_detail() {
        for (code, text) in [
            (StatusCode::CREATED, "2.01"),
            (StatusCode::UNSUPPORTED_CONTENT_FORMAT, "4.15"),
            (StatusCode::SERVICE_UNAVAILABLE, "5.03"),
            (StatusCode::from(0), "0.00"),
            (StatusCode::from(0xFF), "7.31"),
        ] {
            assert_eq!(code.to_string(), text);
        }
        assert_eq!(format!("{:?}", StatusCode::NOT_FOUND), "StatusCode(4.04)");
    }

    #[test]
    fn a_code_is_the_byte_of_the_message() {
        for byte in 0..=0xFF {
            assert_eq!(u8::from(StatusCode::from(byte)), byte);
        }
        assert_eq!(u8::from(StatusCode::CONTENT), 0x45);
    }
}
