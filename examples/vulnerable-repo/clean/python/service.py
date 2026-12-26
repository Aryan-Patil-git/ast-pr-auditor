"""Clean reference service used as the safe baseline for the demo repository.

Every method below is implemented safely and should produce zero findings.
"""
from __future__ import annotations

import ast
import json
import os
import sqlite3
import subprocess
import sys
from threading import Lock

import yaml

_ALLOWED_DIAGNOSTICS = {
    "git": ["git", "--version"],
    "python": [sys.executable, "--version"],
}


class UserService:
    def __init__(self, db_path: str, admin_password: str | None = None) -> None:
        self.db_path = db_path
        self.admin_password = admin_password or os.environ.get("ADMIN_PASSWORD", "")
        self.lock = Lock()

    def find_user(self, connection: sqlite3.Connection, name: str) -> list[tuple]:
        rows = connection.execute(
            "SELECT id, name, role FROM users WHERE name = ?",
            (name,),
        ).fetchall()
        return [tuple(row) for row in rows]

    def search(self, connection: sqlite3.Connection, term: str) -> list[tuple]:
        return connection.execute(
            "SELECT id FROM users WHERE name = ?",
            (term,),
        ).fetchall()

    def by_role(self, connection: sqlite3.Connection, role: str) -> list[tuple]:
        return connection.execute(
            "SELECT id FROM users WHERE role = ?",
            (role,),
        ).fetchall()

    def by_email(self, connection: sqlite3.Connection, email: str) -> list[tuple]:
        return connection.execute(
            "SELECT id FROM users WHERE email = ?",
            (email,),
        ).fetchall()

    def run_diagnostics(self, command: str = "git") -> int:
        argv = _ALLOWED_DIAGNOSTICS.get(command)
        if argv is None:
            raise ValueError(f"unsupported diagnostic tool: {command!r}")
        with self.lock:
            completed = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                check=False,
            )
        return completed.returncode

    def load_profile(self, blob: bytes) -> dict:
        data = json.loads(blob.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("profile payload must be a JSON object")
        return data

    def load_settings(self, raw: str) -> dict:
        data = yaml.safe_load(raw)
        return data if isinstance(data, dict) else {}

    def calculate(self, expression: str) -> float:
        value = ast.literal_eval(expression)
        return float(value)
