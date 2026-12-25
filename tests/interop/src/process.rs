use std::{
    fs,
    path::PathBuf,
    process::Stdio,
    sync::atomic::{AtomicU32, Ordering},
};

use nix::{
    sys::signal::{Signal, kill},
    unistd::Pid,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWriteExt, BufReader},
    process::{Child, ChildStdin, Command},
    sync::mpsc::{self, UnboundedReceiver, UnboundedSender},
};

use crate::soon;

/// A demo that runs. It is killed when this is dropped.
pub struct Demo {
    name: &'static str,
    child: Child,
    // The client's demo ends with its input.
    input: ChildStdin,
    log: UnboundedReceiver<String>,
}

impl Demo {
    pub fn start(name: &'static str, args: &[&str]) -> Self {
        let jars = std::env::var_os("LESHAN_JARS").expect("no LESHAN_JARS: run scripts/interop.sh");
        let mut child = Command::new("java")
            // It starts faster so, and many can run at once.
            .args(["-XX:TieredStopAtLevel=1", "-XX:+UseSerialGC", "-jar"])
            .arg(PathBuf::from(jars).join(format!("{name}.jar")))
            .args(args)
            .current_dir(new_directory())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("java runs");
        let (lines, log) = mpsc::unbounded_channel();
        let output = child.stdout.take().expect("it is piped");
        let errors = child.stderr.take().expect("it is piped");
        tokio::spawn(read_log(name, output, lines.clone()));
        tokio::spawn(read_log(name, errors, lines));
        let input = child.stdin.take().expect("it is piped");
        Self {
            name,
            child,
            input,
            log,
        }
    }

    pub async fn wait_for_log(&mut self, text: &str) -> String {
        let what = format!("the {} to log {text:?}", self.name);
        soon(&what, async {
            loop {
                match self.log.recv().await {
                    Some(line) if line.contains(text) => return line,
                    Some(_) => {}
                    None => panic!("the {} ended before it logged {text:?}", self.name),
                }
            }
        })
        .await
    }

    pub async fn type_line(&mut self, line: &str) {
        let line = format!("{line}\n");
        (self.input.write_all(line.as_bytes()).await).expect("the demo reads its input");
    }

    /// Asks it to end, and waits until it has. Returns the rest of its log.
    pub async fn stop(mut self) -> Vec<String> {
        let id = self.child.id().expect("it has not been waited for");
        let id = Pid::from_raw(id.try_into().expect("a process ID is an i32"));
        kill(id, Signal::SIGTERM).expect("it is ours");
        soon("the demo to end", async {
            self.child.wait().await.expect("it is ours");
            let mut rest = Vec::new();
            while let Some(line) = self.log.recv().await {
                rest.push(line);
            }
            rest
        })
        .await
    }

    /// Ends it at once, and waits until it has ended.
    pub async fn kill(mut self) {
        soon("the demo to end", self.child.kill())
            .await
            .expect("it is ours");
    }
}

async fn read_log(name: &str, output: impl AsyncRead + Unpin, log: UnboundedSender<String>) {
    let mut lines = BufReader::new(output).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        println!("{name}: {line}");
        // It fails when the test is done with the demo.
        let _ = log.send(line);
    }
}

/// Californium writes its settings in the directory it runs in, so each demo has its own.
/// scripts/interop.sh removes them.
fn new_directory() -> PathBuf {
    static COUNT: AtomicU32 = AtomicU32::new(0);
    let count = COUNT.fetch_add(1, Ordering::Relaxed);
    let directory = std::env::temp_dir().join(format!("demo-{count}"));
    fs::create_dir(&directory).expect("a new directory: run scripts/interop.sh");
    directory
}
