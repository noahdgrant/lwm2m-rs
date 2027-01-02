//! Gives random input to everything that reads what comes from the network, and checks that it
//! does not panic, hang, or use memory without a limit, and that what it reads can be written and
//! read again.
//!
//! `scripts/fuzz.sh` runs it. A case is what one target does with one seed, and is the same each
//! time.
//!
//! - `data`, `links`, `discover`, `attributes`, `arguments` and `registration` write something
//!   valid, change it a little or repeat its shortest entry thousands of times, and read that. The
//!   memory that takes has a limit, from how long it is and how many values there may be.
//! - `transfers` has two peers send each other requests, answers and notifications, large ones
//!   too. Over a link that loses, repeats and reorders datagrams each body has to arrive as it was
//!   sent, and notifications in order. Over one that also changes them it has to go on working.
//! - `client` has a client with a few objects, and a server that asks it anything.
//! - `server` has a server and several devices, some in Queue Mode, and an application that sends
//!   these requests and observes them.
//! - `bootstrap` has a bootstrap server and a device, whose objects change only when all is done. It
//!   may be without any rights then only if a message asked for that and no rights were refused. With
//!   the protections nothing is done with its firmware, and without them a package can be stored or
//!   fetched, and never installed.
//! - `endpoint` has a device with several servers and a bootstrap server, that take it, refuse it or
//!   say nothing. It may not register or bootstrap again before its time, nor bootstrap too often in
//!   ten days, and always has a next time to do something, unless it is to have none.
//! - `calls` has a device with several accounts, whose caller does everything in any order and late.
//!   No more requests may be outstanding to a server than the configuration says, and no old Register
//!   may leave. In the end each server has a registration, as soon as none from before counts.
//! - `directory` has certificates with constraints on directory names, which the library that
//!   follows certificates checks. A model says which names an authority may sign for.
//!
//! In the five before the last two nothing may be due in the past once it was done, the memory in use has
//! a limit, and whatever came before, everything ends and the next exchange works.
//!
//! It is plain Rust and not libFuzzer, which needs a nightly compiler and C++, and so could be
//! neither in the workspace nor in a check that everybody runs. What that would add is to look for
//! input that reaches new code. This begins from what is valid instead, and fails when no case
//! gets to what a target names in [`Target::reaches`].
//!
//! The cases run in processes of their own, with one thread each. So the memory that is counted is
//! that of the case, and the case is known also when it hangs or overflows the stack.

mod bootstrap;
mod calls;
mod case;
mod client;
mod data;
mod directory;
mod endpoint;
mod generate;
mod link;
mod rng;
mod server;
mod text;
mod transfers;

use std::{
    collections::BTreeMap,
    env,
    io::{BufRead, BufReader, Write},
    process::{Command, ExitCode, Stdio},
    str::FromStr,
    sync::mpsc,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use case::Case;

#[global_allocator]
static MEMORY: peak_alloc::PeakAlloc = peak_alloc::PeakAlloc;

const USAGE: &str = "\
Usage: scripts/fuzz.sh [TARGET...] [--cases N | --minutes N] [--jobs N]
       scripts/fuzz.sh TARGET --seed N

Without TARGET it runs all of them. Without --cases and --minutes it runs what CI does.
Targets: data, links, discover, attributes, arguments, registration, transfers, client, server,
         bootstrap, endpoint, calls, directory
  --cases N    this many cases of each target, always the same ones
  --minutes N  as many cases as there is time for, other ones each time
  --jobs N     this many processes (default: one for each core)
  --seed N     one case, and prints what is in it";

/// How long a case may take. The longest take about a second.
const PATIENCE: Duration = Duration::from_secs(60);

/// From how many cases on a target has to have reached all it should.
const ENOUGH: u64 = 1000;

struct Target {
    name: &'static str,
    run: fn(&mut Case),
    /// How many cases there are unless the caller says: each target takes seconds, and
    /// the state machines the most.
    cases: u64,
    /// What some of the cases have to do. If none does, the input does not get far enough to
    /// find anything there.
    reaches: &'static [&'static str],
}

const TARGETS: &[Target] = &[
    data::TARGET,
    text::LINKS,
    text::DISCOVER,
    text::ATTRIBUTES,
    text::ARGUMENTS,
    text::REGISTRATION,
    transfers::TARGET,
    client::TARGET,
    server::TARGET,
    bootstrap::TARGET,
    endpoint::TARGET,
    calls::TARGET,
    directory::TARGET,
];

fn main() -> ExitCode {
    let arguments: Vec<String> = env::args().skip(1).collect();
    let options = match Options::read(&arguments) {
        Ok(options) => options,
        Err(problem) => {
            eprintln!("{problem}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    if let Some(seed) = options.seed {
        for target in &options.targets {
            println!("{} {seed}", target.name);
            let mut case = Case::new(seed, true);
            (target.run)(&mut case);
            case.print(target.name);
        }
        return ExitCode::SUCCESS;
    }
    if let Some(worker) = options.worker {
        work(&options, worker);
        return ExitCode::SUCCESS;
    }
    supervise(&arguments, &options)
}

struct Options {
    targets: Vec<&'static Target>,
    cases: Option<u64>,
    minutes: Option<u64>,
    jobs: u64,
    seed: Option<u64>,
    /// Which of the processes this is. Only [`supervise`] gives it.
    worker: Option<u64>,
    /// The first seed. Only [`supervise`] gives it.
    first: u64,
}

impl Options {
    fn read(arguments: &[String]) -> Result<Self, String> {
        let mut options = Self {
            targets: Vec::new(),
            cases: None,
            minutes: None,
            jobs: thread::available_parallelism().map_or(1, |cores| cores.get() as u64),
            seed: None,
            worker: None,
            first: 0,
        };
        let mut arguments = arguments.iter();
        while let Some(argument) = arguments.next() {
            if argument == "--help" {
                return Err(String::new());
            }
            let mut number = || {
                let text = arguments.next().map_or("", String::as_str);
                u64::from_str(text).map_err(|_| format!("{argument} needs a number"))
            };
            match argument.as_str() {
                "--cases" => options.cases = Some(number()?),
                "--minutes" => options.minutes = Some(number()?),
                "--jobs" => options.jobs = number()?.max(1),
                "--seed" => options.seed = Some(number()?),
                "--worker" => options.worker = Some(number()?),
                "--first" => options.first = number()?,
                name => {
                    let target = TARGETS.iter().find(|target| target.name == name);
                    options.targets.push(target.ok_or_else(|| {
                        let names: Vec<_> = TARGETS.iter().map(|target| target.name).collect();
                        format!("no target {name:?}: there are {}", names.join(", "))
                    })?);
                }
            }
        }
        if options.targets.is_empty() {
            options.targets = TARGETS.iter().collect();
        }
        Ok(options)
    }
}

/// Runs its share of the cases, and prints each before it begins.
fn work(options: &Options, worker: u64) {
    let started = Instant::now();
    let mut totals: Vec<_> = options
        .targets
        .iter()
        .map(|_| Case::new(0, false))
        .collect();
    let mut seeds: Vec<_> = options
        .targets
        .iter()
        .map(|_| (options.first + worker..).step_by(options.jobs as usize))
        .collect();
    let mut run = |index: usize, seed: u64| {
        let target = options.targets[index];
        println!("case {} {seed}", target.name);
        let mut case = Case::new(seed, false);
        (target.run)(&mut case);
        totals[index].add(&case);
    };
    if let Some(minutes) = options.minutes {
        let end = Duration::from_secs(minutes * 60);
        while started.elapsed() < end {
            for (index, seeds) in seeds.iter_mut().enumerate() {
                // The targets take turns, so that each gets as much time.
                let turn = Instant::now();
                for seed in seeds {
                    run(index, seed);
                    if turn.elapsed() > Duration::from_secs(1) {
                        break;
                    }
                }
            }
        }
    } else {
        for (index, seeds) in seeds.iter_mut().enumerate() {
            let cases = options.cases.unwrap_or(options.targets[index].cases);
            for seed in seeds.take_while(|seed| *seed < options.first + cases) {
                run(index, seed);
            }
        }
    }
    for (target, total) in options.targets.iter().zip(&totals) {
        total.print(target.name);
    }
    println!("done");
}

/// Runs the processes, says which case one failed at, and adds up what they did.
fn supervise(arguments: &[String], options: &Options) -> ExitCode {
    let first = match options.minutes {
        Some(_) => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_micros() as u64),
        None => 0,
    };
    let workers: Vec<_> = (0..options.jobs)
        .map(|worker| {
            let mut command = Command::new(env::current_exe().expect("a path"));
            command.args(arguments);
            command.args(["--jobs", &options.jobs.to_string()]);
            command.args(["--worker", &worker.to_string()]);
            command.args(["--first", &first.to_string()]);
            thread::spawn(move || watch(command))
        })
        .collect();
    let mut failed = false;
    let mut totals = BTreeMap::<String, Case>::new();
    for worker in workers {
        let Watched { lines, last, whole } = worker.join().expect("no panic");
        for line in lines {
            if let [kind, target, count, name] = line.splitn(4, ' ').collect::<Vec<_>>()[..] {
                let total = totals
                    .entry(target.to_owned())
                    .or_insert_with(|| Case::new(0, false));
                total.add_line(kind, name, count.parse().unwrap_or(0));
            }
        }
        if !whole {
            failed = true;
            println!("FAILED: scripts/fuzz.sh {last}");
        }
    }
    for target in &options.targets {
        let Some(total) = totals.get(target.name) else {
            continue;
        };
        println!("{}: {total}", target.name);
        for name in target.reaches {
            if total.counted("cases") >= ENOUGH && total.counted(name) == 0 {
                failed = true;
                println!("FAILED: no case of {} got to: {name}", target.name);
            }
        }
    }
    if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

/// What a process printed.
struct Watched {
    /// What it counted.
    lines: Vec<String>,
    /// The arguments for the case it was at.
    last: String,
    /// Whether it got to the end.
    whole: bool,
}

/// Runs a process, and ends it when a case takes too long.
fn watch(mut command: Command) -> Watched {
    let mut child = command.stdout(Stdio::piped()).spawn().expect("a process");
    let output = BufReader::new(child.stdout.take().expect("piped"));
    let (sender, lines) = mpsc::sync_channel(1024);
    thread::spawn(move || {
        for line in output.lines().map_while(Result::ok) {
            if sender.send(line).is_err() {
                break;
            }
        }
    });
    let mut watched = Watched {
        lines: Vec::new(),
        last: String::new(),
        whole: false,
    };
    loop {
        match lines.recv_timeout(PATIENCE) {
            Ok(line) if line == "done" => watched.whole = true,
            Ok(line) => match line.strip_prefix("case ") {
                Some(case) => watched.last = case.replace(' ', " --seed "),
                None => watched.lines.push(line),
            },
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let _ = writeln!(std::io::stderr(), "a case takes too long");
                let _ = child.kill();
                break;
            }
        }
    }
    let ended = child.wait().is_ok_and(|status| status.success());
    watched.whole &= ended;
    watched
}
