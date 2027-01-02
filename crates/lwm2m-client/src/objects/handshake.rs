//! The resources 13 to 16 of the Security object.

use super::{
    CertificateUsage, Contents, HandshakeOptions, MAX_CIPHER_SUITES, MAX_SERVER_NAME, Matching,
    Value, Values,
};

/// Takes them from the values of an account. `None` when one is not one that it can have, as a
/// server that is checked in another way than was said may be another server.
pub fn read(values: &mut Values) -> Option<HandshakeOptions> {
    let mut options = HandshakeOptions::default();
    if let Some(Contents::Single(Value::Unsigned(number))) = values.remove(&13) {
        options.matching = Matching::from_number(number)?;
    }
    if let Some(Contents::Single(Value::String(name))) = values.remove(&14) {
        if name.len() > MAX_SERVER_NAME {
            return None;
        }
        // Whether it can be asked for only matters with credentials.
        options.server_name = Some(name).filter(|name| !name.is_empty());
    }
    if let Some(Contents::Single(Value::Unsigned(number))) = values.remove(&15) {
        options.usage = CertificateUsage::from_number(number)?;
    }
    if let Some(Contents::Multiple(suites)) = values.remove(&16) {
        if suites.len() > MAX_CIPHER_SUITES {
            return None;
        }
        let number = |suite| match suite {
            Value::Unsigned(number) => u16::try_from(number).ok(),
            _ => None,
        };
        options.cipher_suites = suites.into_values().map(number).collect::<Option<_>>()?;
    }
    Some(options)
}

/// What [`read`] reads. What is as the default is not there.
pub fn values(options: &HandshakeOptions) -> [(u16, Option<Contents>); 4] {
    let default = HandshakeOptions::default();
    let unsigned = |number| Contents::Single(Value::Unsigned(number));
    let suites = (0..).zip(options.cipher_suites.iter().copied());
    let suites = suites.map(|(id, suite)| (id, Value::Unsigned(suite.into())));
    [
        (
            13,
            (options.matching != default.matching).then(|| unsigned(options.matching.number())),
        ),
        (14, options.server_name.clone().map(Into::into)),
        (
            15,
            (options.usage != default.usage).then(|| unsigned(options.usage.number())),
        ),
        (
            16,
            (!options.cipher_suites.is_empty()).then(|| suites.collect()),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use alloc::{string::String, vec, vec::Vec};

    use super::*;

    fn read_one(resource: u16, contents: Contents) -> Option<HandshakeOptions> {
        read(&mut Values::from([(resource, contents)]))
    }

    fn unsigned(number: u64) -> Contents {
        Contents::Single(Value::Unsigned(number))
    }

    fn suites(numbers: impl IntoIterator<Item = u64>) -> Contents {
        let numbers = numbers.into_iter().map(Value::Unsigned);
        (0..).zip(numbers).collect()
    }

    #[test]
    fn an_account_says_how_its_server_is_checked() {
        let mut options = HandshakeOptions::default();
        let written = |options: &HandshakeOptions| -> Values {
            let values = values(options).into_iter();
            values
                .filter_map(|(id, contents)| Some((id, contents?)))
                .collect()
        };
        assert!(written(&options).is_empty());
        assert_eq!(read(&mut Values::new()), Some(options.clone()));
        options.matching = Matching::Sha512;
        options.server_name = Some("example.com".into());
        options.usage = CertificateUsage::CaConstraint;
        options.cipher_suites = vec![0xC0AE, 0xC0A8];
        let mut values = written(&options);
        assert!(values.keys().copied().eq(13..=16));
        assert_eq!(read(&mut values), Some(options));
        assert!(values.is_empty());
    }

    #[test]
    fn an_account_with_what_nobody_knows_is_refused() {
        // To go on without it would be to check less than was said.
        for (resource, contents) in [
            (13, unsigned(4)),
            (15, unsigned(4)),
            (15, unsigned(256 + 3)),
            (14, String::from_iter(['a'; 255]).into()),
            // This is no number of a cipher suite.
            (16, suites([0xC0A8, 0x1_C0A8])),
            (16, suites((0..33).collect::<Vec<_>>())),
        ] {
            assert_eq!(read_one(resource, contents), None);
        }
        assert!(read_one(14, String::from_iter(['a'; 254]).into()).is_some());
        assert!(read_one(16, suites(0..32)).is_some());
        // As if there were none.
        let empty = read_one(14, String::new().into()).unwrap();
        assert_eq!(empty, HandshakeOptions::default());
    }
}
