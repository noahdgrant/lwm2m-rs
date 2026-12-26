use std::{
    fs,
    sync::atomic::{AtomicU32, Ordering},
};

/// Writes a file for the options of a demo, such as a key, and returns its path.
/// scripts/interop.sh removes it.
pub fn file(contents: &[u8]) -> String {
    static COUNT: AtomicU32 = AtomicU32::new(0);
    let count = COUNT.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("file-{count}"));
    fs::write(&path, contents).expect("a new file: run scripts/interop.sh");
    path.into_os_string()
        .into_string()
        .expect("the path is text")
}
