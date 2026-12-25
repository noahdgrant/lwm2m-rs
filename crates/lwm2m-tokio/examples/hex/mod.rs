//! Keys as text.

pub fn decode(text: &str) -> Result<Vec<u8>, &'static str> {
    let digits: Option<Vec<u32>> = text.chars().map(|digit| digit.to_digit(16)).collect();
    match digits {
        Some(digits) if digits.len().is_multiple_of(2) => Ok(digits
            .as_chunks()
            .0
            .iter()
            .map(|[high, low]| (high * 16 + low) as u8)
            .collect()),
        _ => Err("the key has to be in hex"),
    }
}
