//! One case: its randomness, and what it did.

use std::{collections::BTreeMap, fmt};

use crate::{MEMORY, rng::Rng};

/// What a target does with one seed.
pub struct Case {
    pub rng: Rng,
    /// Whether to print what is in it.
    verbose: bool,
    /// How often something happened.
    counts: BTreeMap<String, u64>,
    /// The most there was of something.
    peaks: BTreeMap<String, u64>,
}

impl Case {
    pub fn new(seed: u64, verbose: bool) -> Self {
        Self {
            rng: Rng::new(seed),
            verbose,
            counts: BTreeMap::new(),
            peaks: BTreeMap::new(),
        }
    }

    /// Prints it when the case is run by itself.
    pub fn note(&self, what: impl FnOnce() -> String) {
        if self.verbose {
            println!("{}", what());
        }
    }

    /// Notes that something happened.
    pub fn count(&mut self, what: &str) {
        self.add_line("count", what, 1);
    }

    pub fn counted(&self, what: &str) -> u64 {
        self.counts.get(what).copied().unwrap_or(0)
    }

    /// Checks memory in use against a limit.
    pub fn check_memory(&mut self, what: &str, used: usize, limit: usize) {
        assert!(used <= limit, "{what}: {used} bytes, and not {limit}");
        self.add_line("peak", what, (used * 100 / limit) as u64);
    }

    /// Does something, and checks the most memory it had in use.
    pub fn within<T>(&mut self, what: &str, limit: usize, act: impl FnOnce() -> T) -> T {
        MEMORY.reset_peak_usage();
        let before = MEMORY.current_usage();
        let result = act();
        self.check_memory(what, MEMORY.peak_usage() - before, limit);
        result
    }

    /// Adds up what another case did.
    pub fn add(&mut self, other: &Self) {
        self.count("cases");
        for (name, count) in &other.counts {
            self.add_line("count", name, *count);
        }
        for (name, peak) in &other.peaks {
            self.add_line("peak", name, *peak);
        }
    }

    /// Adds a line of [`print`](Self::print).
    pub fn add_line(&mut self, kind: &str, name: &str, number: u64) {
        let (map, add): (_, fn(u64, u64) -> u64) = match kind {
            "peak" => (&mut self.peaks, u64::max),
            _ => (&mut self.counts, |a, b| a + b),
        };
        match map.get_mut(name) {
            Some(known) => *known = add(*known, number),
            None => {
                map.insert(name.to_owned(), number);
            }
        }
    }

    /// Prints what it did, for the process that adds it up.
    pub fn print(&self, target: &str) {
        for (kind, map) in [("count", &self.counts), ("peak", &self.peaks)] {
            for (name, number) in map {
                println!("{kind} {target} {number} {name}");
            }
        }
    }
}

impl fmt::Display for Case {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} cases", self.counted("cases"))?;
        for (name, count) in self.counts.iter().filter(|(name, _)| *name != "cases") {
            write!(f, ", {name} {count}")?;
        }
        for (name, peak) in &self.peaks {
            write!(f, ", {name} at most {peak}% of its limit")?;
        }
        Ok(())
    }
}

/// The memory in use now.
pub fn memory() -> usize {
    MEMORY.current_usage()
}
