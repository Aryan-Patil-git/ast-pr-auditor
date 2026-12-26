"""Deliberately vulnerable Python service used by the ast-auditor demo.

Every method below introduces an issue that the deterministic rules
(PY001-PY006) are expected to report, while keeping the public surface of the
clean baseline so unchanged callers in ``app.py`` still resolve.  Do not deploy
this code.
"""
from __future__ import annotations

import os
import pickle
import sqlite3
import subprocess
from threading import Lock

import yaml

API_KEY = "sk-live-demo-4f8a9c2b7e1d6a3f"  # PY004
SERVICE_TOKEN = "ghp_demo0123456789abcdef0123456789"  # PY004


class UserService:
    def __init__(self, db_path: str, admin_password: str = "Adm1n-S3cret!") -> None:  # PY004
        self.db_path = db_path
        self.admin_password = admin_password
        self.lock = Lock()

    def find_user(self, connection: sqlite3.Connection, name: str) -> list[tuple]:
        query = f"SELECT id, name, role FROM users WHERE name = '{name}'"  # PY005
        rows = connection.execute(query).fetchall()
        return [tuple(row) for row in rows]

    def search(self, connection: sqlite3.Connection, term: str) -> list[tuple]:
        sql = "SELECT id FROM users WHERE name = '" + term + "'"  # PY005
        return connection.execute(sql).fetchall()

    def by_role(self, connection: sqlite3.Connection, role: str) -> list[tuple]:
        return connection.execute("SELECT id FROM users WHERE role = '%s'" % role).fetchall()  # PY005

    def by_email(self, connection: sqlite3.Connection, email: str) -> list[tuple]:
        return connection.execute("SELECT id FROM users WHERE email = '{}'".format(email)).fetchall()  # PY005

    def run_diagnostics(self, command: str = "git") -> int:
        self.lock.acquire()  # PY006 (never released)
        os.system(command)  # PY003
        completed = subprocess.run(command, shell=True, check=False)  # PY003
        return completed.returncode

    def load_profile(self, blob: bytes) -> dict:
        return pickle.loads(blob)  # PY002

    def load_settings(self, raw: str) -> dict:
        return yaml.load(raw, Loader=yaml.Loader)  # PY002

    def calculate(self, expression: str) -> float:
        return eval(expression)  # PY001
