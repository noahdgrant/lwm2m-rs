use crate::{Network, process::Demo};

/// Leshan's client demo. It is killed when this is dropped.
pub struct LeshanClient(Demo);

impl LeshanClient {
    /// Starts it, to register at a URL such as `coap://127.0.0.1`. `args` are more of the demo's
    /// options, such as `["-l", "60"]`.
    pub fn start(_: &Network, url: &str, endpoint: &str, args: &[&str]) -> Self {
        let args = [&["-u", url, "-n", endpoint], args].concat();
        Self(Demo::start("client", &args))
    }

    /// Waits for a line that has `text` in it, and returns it. The lines before it are gone.
    pub async fn wait_for_log(&mut self, text: &str) -> String {
        self.0.wait_for_log(text).await
    }

    /// Types a command in its console, such as `update`. `help` lists them.
    pub async fn command(&mut self, command: &str) {
        self.0.type_line(command).await;
    }

    /// Asks it to end, which makes it deregister, and waits until it has ended.
    /// Returns the rest of its log.
    pub async fn stop(self) -> Vec<String> {
        self.0.stop().await
    }

    /// Ends it at once, as if its battery ran out, and waits until it has ended.
    pub async fn kill(self) {
        self.0.kill().await;
    }
}
