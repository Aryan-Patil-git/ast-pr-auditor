//! Clean Rust reference implementation: no unsafe code, safe locking, direct process spawning.
use std::collections::HashMap;
use std::process::Command;
use std::sync::Mutex;

#[derive(Debug, Default)]
pub struct Store {
    rows: Mutex<HashMap<i64, String>>,
}

impl Store {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&self, id: i64, value: String) {
        let mut guard = self.rows.lock().expect("lock poisoned");
        guard.insert(id, value);
    }

    pub fn find(&self, pool: &sqlx::SqlitePool, name: &str) {
        let _ = sqlx::query("SELECT value FROM rows WHERE name = ?1")
            .bind(name)
            .fetch_all(pool);
    }
}

pub fn read_raw(pointer: &u8) -> u8 {
    *pointer
}

pub fn run_diagnostics(check: &str) -> std::process::Output {
    Command::new("echo")
        .arg(format!("checking {}", check))
        .output()
        .expect("failed to run diagnostic")
}

pub fn git_status() -> bool {
    Command::new("git")
        .arg("status")
        .arg("--short")
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}
