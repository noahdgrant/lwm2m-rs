//! What a bootstrap server does to our objects that have one instance (LwM2M Core 1.1, sections
//! 6.1.7.5 and 6.1.7.6).

use alloc::{collections::BTreeMap, string::String};
use core::ops::RangeInclusive;

use lwm2m_core::data::Value;

use super::{Device, UDP};
use crate::{bootstrap::Change, object::Contents};

/// The longest text that a bootstrap server can write to a resource, in bytes.
const MAX_WRITTEN: usize = 255;

/// An object that only has instance 0, which holds what a bootstrap server writes.
///
/// A device that does not bootstrap has this in its flash too, so it is without generic code, and
/// copies no object.
pub(super) trait Configure {
    /// Whether the instance is deleted. `None` when it cannot be.
    fn is_deleted(&mut self) -> Option<&mut bool>;

    /// Takes away what a server configures, for a Bootstrap-Write of the instance that leaves it out. What
    /// the device says of itself stays.
    fn clear(&mut self);

    /// Has a resource hold this, unless it cannot. Whether it can does not depend on what the object
    /// holds.
    fn set(&mut self, resource: u16, contents: &Contents) -> Option<()>;
}

/// Does the changes to an object, up to the first that it cannot have.
pub(super) fn configure(object: &mut dyn Configure, changes: &BTreeMap<u16, Change>) -> Option<()> {
    for (instance, change) in changes {
        if *instance != 0 {
            return None;
        }
        let values = match change {
            Change::Delete => {
                *object.is_deleted()? = true;
                continue;
            }
            Change::Replace(values) => {
                object.clear();
                if let Some(is_deleted) = object.is_deleted() {
                    *is_deleted = false;
                }
                values
            }
            // The application may have deleted it since the bootstrap server wrote this.
            Change::Update(_) if object.is_deleted().is_some_and(|deleted| *deleted) => {
                return None;
            }
            Change::Update(values) => values,
        };
        for (resource, contents) in values {
            object.set(*resource, contents)?;
        }
    }
    Some(())
}

/// A number in this range.
pub(super) fn number(contents: &Contents, allowed: RangeInclusive<i64>) -> Option<i64> {
    match contents {
        Contents::Single(value) => integer(value).filter(|number| allowed.contains(number)),
        Contents::Multiple(_) => None,
    }
}

/// A number that is not negative.
pub(super) fn count(contents: &Contents) -> Option<u32> {
    number(contents, 0..=u32::MAX.into())?.try_into().ok()
}

fn text(contents: &Contents, max: usize) -> Option<String> {
    match contents {
        Contents::Single(value) => text_of(value).filter(|text| text.len() <= max),
        Contents::Multiple(_) => None,
    }
}

pub(super) fn text_of(value: &Value) -> Option<String> {
    match value {
        Value::String(text) if text.len() <= MAX_WRITTEN => Some(text.clone()),
        _ => None,
    }
}

/// What the instances of a resource hold, by their IDs.
pub(super) fn each(contents: &Contents) -> Option<&BTreeMap<u16, Value>> {
    match contents {
        Contents::Multiple(values) => Some(values),
        Contents::Single(_) => None,
    }
}

pub(super) fn integer(value: &Value) -> Option<i64> {
    match value {
        Value::Integer(number) => Some(*number),
        _ => None,
    }
}

impl Configure for Device {
    fn is_deleted(&mut self) -> Option<&mut bool> {
        None
    }

    fn clear(&mut self) {
        // The others are what the device says of itself, which nobody could give back.
        self.utc_offset = None;
        self.timezone = None;
    }

    fn set(&mut self, resource: u16, contents: &Contents) -> Option<()> {
        let of_text = match resource {
            0 => Some(&mut self.manufacturer),
            1 => Some(&mut self.model_number),
            2 => Some(&mut self.serial_number),
            3 => Some(&mut self.firmware_version),
            17 => Some(&mut self.device_type),
            18 => Some(&mut self.hardware_version),
            19 => Some(&mut self.software_version),
            _ => None,
        };
        if let Some(field) = of_text {
            *field = Some(text(contents, MAX_WRITTEN)?);
            return Some(());
        }
        if let 14 | 15 = resource {
            let text = text(contents, MAX_WRITTEN)?;
            let text = Some(text).filter(|text| self.takes(resource, text))?;
            match resource {
                14 => self.utc_offset = Some(text),
                _ => self.timezone = Some(text),
            }
            return Some(());
        }
        if let (13, Contents::Single(Value::Time(time))) = (resource, contents) {
            // The rest is done whether the application takes the time or not.
            let _ = self.set_time(Some(*time));
            return Some(());
        }
        let small = |max| number(contents, 0..=max)?.try_into().ok();
        match resource {
            6..=8 => {
                let mut numbers = BTreeMap::new();
                for (id, value) in each(contents)? {
                    let number = integer(value)?;
                    if resource == 6 && !(0..=7).contains(&number) {
                        return None;
                    }
                    numbers.insert(*id, number);
                }
                match resource {
                    6 => self.power_sources = numbers,
                    7 => self.power_source_voltages = numbers,
                    _ => self.power_source_currents = numbers,
                }
            }
            9 => self.battery_level = Some(small(100)?),
            10 => self.memory_free = Some(count(contents)?),
            11 => {
                let mut errors = BTreeMap::new();
                for (id, value) in each(contents)? {
                    match integer(value)? {
                        // It is no error.
                        0 => {}
                        error @ 1..=8 => {
                            errors.insert(*id, error as u8);
                        }
                        _ => return None,
                    }
                }
                self.errors = errors;
            }
            16 => {
                let binding = text(contents, MAX_WRITTEN)?;
                // What it is only the client says, so there is nothing to keep.
                let fits = match &self.binding {
                    Some(own) => {
                        own.len() == binding.len() && own.chars().all(|it| binding.contains(it))
                    }
                    // The letters of LwM2M 1.0 and 1.1. This device needs the first.
                    None => binding.contains(UDP) && binding.chars().all(|it| "UTSNQ".contains(it)),
                };
                return fits.then_some(());
            }
            20 => self.battery_status = Some(small(6)?),
            21 => self.memory_total = Some(count(contents)?),
            _ => return None,
        }
        Some(())
    }
}
