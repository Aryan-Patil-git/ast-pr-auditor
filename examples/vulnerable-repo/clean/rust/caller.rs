//! Unchanged caller file for the Rust demo.
//! Identical in both demo commits, so `lookup` and `main` show up as callers in the index.

use crate::store::{run_diagnostics, Store};

pub fn lookup(pool: &sqlx::SqlitePool, store: &Store, name: &str) {
    store.push(name.len() as i64, name.to_string());
    store.find(pool, name);
}

pub fn main() {
    let store = Store::new();
    let args: Vec<String> = std::env::args().collect();
    let text = args.get(1).cloned().unwrap_or_else(|| "hello".to_string());
    lookup(&sqlx::SqlitePool::connect_lazy("sqlite::memory:").unwrap(), &store, &text);
    let output = run_diagnostics(&text);
    println!("diagnostics ok: {}", output.status.success());
}
