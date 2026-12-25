use lwm2m_core::data::ValueType;

/// The types of the resources of the objects LwM2M itself defines, 0 to 7: Security, Server,
/// Access Control, Device, Connectivity Monitoring, Firmware Update, Location and Connectivity
/// Statistics (LwM2M Core 1.1, appendix E).
///
/// `None` for any other, and for a resource that is executed and so has no value.
pub fn well_known_type(object: u16, resource: u16) -> Option<ValueType> {
    use ValueType::{Boolean, Float, Integer, ObjectLink, Opaque, String, Time, Unsigned};
    Some(match (object, resource) {
        (0, 0 | 9 | 14) => String,
        (0, 1) => Boolean,
        (0, 2 | 6 | 10..=12) => Integer,
        (0, 3..=5 | 7 | 8) => Opaque,
        (0, 13 | 15 | 16) => Unsigned,
        (0, 17) => ObjectLink,

        (1, 0..=3 | 5) => Integer,
        (1, 6 | 15 | 16 | 21 | 23) => Boolean,
        (1, 7 | 22) => String,
        (1, 10) => ObjectLink,
        (1, 11 | 13 | 14 | 17..=20) => Unsigned,
        (1, 12) => Time,

        (2, 0..=3) => Integer,

        (3, 0..=3 | 14..=19) => String,
        (3, 6..=11 | 20 | 21) => Integer,
        (3, 13) => Time,
        (3, 22) => ObjectLink,

        (4, 0..=3 | 6 | 8..=12) => Integer,
        (4, 4 | 5 | 7) => String,

        (5, 0) => Opaque,
        (5, 1 | 6 | 7) => String,
        (5, 3 | 5 | 8 | 9) => Integer,

        (6, 0..=3 | 6) => Float,
        (6, 4) => Opaque,
        (6, 5) => Time,

        (7, 0..=5 | 8) => Integer,

        _ => return None,
    })
}
