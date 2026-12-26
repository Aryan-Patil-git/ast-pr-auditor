//! Deliberately vulnerable Rust code used by the ast-auditor demo (RS001-RS003).

use std::process::Command;
use std::sync::Mutex;

pub struct Store {
    rows: Mutex<Vec<String>>,
}

impl Store {
    pub fn new() -> Self {
        Self {
            rows: Mutex::new(Vec::new()),
        }
    }

    pub fn push(&self, _id: i64, value: String) {
        let mut guard = self.rows.lock().expect("lock poisoned");
        guard.push(value);
    }

    pub fn find(&self, pool: &sqlx::SqlitePool, name: &str) {
        let query = format!("SELECT value FROM rows WHERE name = '{}'", name);
        let _ = sqlx::query(&query).fetch_all(pool); // RS002 (dynamic variable)
        let _ = sqlx::query(&format!("SELECT value FROM rows WHERE name = '{}'", name)).fetch_all(pool); // RS002 (direct)
        let _ = sqlx::query("SELECT value FROM rows WHERE name = ?1")
            .bind(name)
            .fetch_all(pool); // safe: bound parameter
    }
}

pub fn read_raw(pointer: *const u8) -> u8 {
    unsafe { *pointer } // RS001: unsafe block
}

pub fn run_diagnostics(check: &str) -> std::process::Output {
    Command::new("sh") // RS003: shell invocation
        .arg("-c")
        .arg(format!("echo checking {}", check))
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
