#!/usr/bin/env python3
"""Convenience entry point: ``python main.py <command> ...``.

The real implementation lives in ``src/ast_auditor/main.py``.  This wrapper also
works from a source checkout where the package has not been installed: it adds
``src/`` to ``sys.path`` when ``ast_auditor`` cannot be imported.
"""
from __future__ import annotations

import sys
from pathlib import Path

try:
    from ast_auditor.main import main
except ModuleNotFoundError:  # running from a fresh checkout without `pip install -e .`
    _SRC = Path(__file__).resolve().parent / "src"
    if str(_SRC) not in sys.path:
        sys.path.insert(0, str(_SRC))
    from ast_auditor.main import main

if __name__ == "__main__":
    raise SystemExit(main())
