//! Lists that a peer fills.

use alloc::vec::Vec;

/// Adds an item to a list that may have `max`, or gives `None` when it is full.
///
/// [`Vec::push`] doubles the capacity, so that the list could take up to twice the memory of what
/// it may have. This one never has room for more than `max`.
pub(crate) fn push<T>(list: &mut Vec<T>, item: T, max: usize) -> Option<()> {
    let length = list.len();
    let left = max.checked_sub(length).filter(|left| *left > 0)?;
    if length == list.capacity() {
        list.reserve_exact(length.max(4).min(left));
    }
    list.push(item);
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_never_has_room_for_more_than_its_limit() {
        for max in [0, 1, 3, 4, 5, 33, 100] {
            let mut list = Vec::new();
            for item in 0..max {
                assert_eq!(push(&mut list, item, max), Some(()));
                assert!(list.capacity() <= max, "{} of {max}", list.capacity());
            }
            assert_eq!(push(&mut list, 0, max), None);
            assert_eq!(list.len(), max);
        }
    }
}
