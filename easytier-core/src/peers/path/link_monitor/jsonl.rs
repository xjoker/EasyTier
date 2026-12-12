//! Optional JSONL log with size-based rotation (`<file>` -> `<file>.1`).

#[cfg(not(target_family = "wasm"))]
mod imp {
    use std::{
        fs::{File, OpenOptions},
        io::Write as _,
        path::PathBuf,
    };

    #[derive(Debug)]
    pub struct JsonlLog {
        path: PathBuf,
        max_bytes: u64,
        file: Option<File>,
        size: u64,
        failed: bool,
    }

    impl JsonlLog {
        pub fn new(path: impl Into<PathBuf>, max_bytes: u64) -> Self {
            Self {
                path: path.into(),
                max_bytes,
                file: None,
                size: 0,
                failed: false,
            }
        }

        fn rotated_path(&self) -> PathBuf {
            let mut p = self.path.clone().into_os_string();
            p.push(".1");
            p.into()
        }

        fn open(&mut self) -> std::io::Result<()> {
            let file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)?;
            self.size = file.metadata()?.len();
            self.file = Some(file);
            Ok(())
        }

        fn try_append(&mut self, line: &str) -> std::io::Result<()> {
            if self.file.is_none() {
                self.open()?;
            }
            let len = line.len() as u64 + 1;
            if self.size > 0 && self.size + len > self.max_bytes {
                self.file = None;
                std::fs::rename(&self.path, self.rotated_path())?;
                self.open()?;
            }
            let file = self.file.as_mut().expect("opened above");
            file.write_all(line.as_bytes())?;
            file.write_all(b"\n")?;
            self.size += len;
            Ok(())
        }

        /// Appends one line; the first I/O error is logged and disables the log.
        pub fn append(&mut self, line: &str) {
            if self.failed {
                return;
            }
            if let Err(error) = self.try_append(line) {
                tracing::warn!(?error, path = ?self.path, "link_monitor log disabled");
                self.failed = true;
                self.file = None;
            }
        }
    }
}

#[cfg(target_family = "wasm")]
mod imp {
    #[derive(Debug)]
    pub struct JsonlLog;

    impl JsonlLog {
        pub fn new(_path: impl Into<std::path::PathBuf>, _max_bytes: u64) -> Self {
            Self
        }

        pub fn append(&mut self, _line: &str) {}
    }
}

pub use imp::JsonlLog;

#[cfg(all(test, not(target_family = "wasm")))]
mod tests {
    use super::*;

    #[test]
    fn rotates_when_size_limit_is_reached() {
        let dir = std::env::temp_dir().join(format!("et-lm-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("lm.jsonl");
        let mut log = JsonlLog::new(&path, 100);
        for i in 0..10 {
            log.append(&format!("{{\"i\":{i},\"pad\":\"xxxxxxxxxxxxxxxxxxxx\"}}"));
        }
        let cur = std::fs::read_to_string(&path).unwrap();
        let old = std::fs::read_to_string(dir.join("lm.jsonl.1")).unwrap();
        assert!(cur.len() <= 100 && old.len() <= 100);
        assert!(cur.lines().last().unwrap().contains("\"i\":9"));
        for line in cur.lines().chain(old.lines()) {
            serde_json::from_str::<serde_json::Value>(line).unwrap();
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}
