"""CLI entry point that wires the service together.

This file is identical in both demo commits, so it is *not* part of the diff.
The auditor still finds it in the SQLite call graph and reports ``main`` as a
caller of every changed ``UserService`` method.
"""
from __future__ import annotations

import os
import sqlite3
import sys

from service import UserService


def main(argv: list[str]) -> int:
    service = UserService("app.db", admin_password=os.environ.get("ADMIN_PASSWORD"))
    connection = sqlite3.connect(service.db_path)
    try:
        for name in argv[1:]:
            print("find:", service.find_user(connection, name))
            print("search:", service.search(connection, name))
            print("by role:", service.by_role(connection, "member"))
            print("by email:", service.by_email(connection, "user@example.com"))
        print("diagnostics exit:", service.run_diagnostics("git"))
        print("profile keys:", sorted(service.load_profile(b'{"name": "demo"}').keys()))
        print("settings keys:", sorted(service.load_settings("mode: safe\n").keys()))
        print("calculation:", service.calculate("42"))
    finally:
        connection.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
