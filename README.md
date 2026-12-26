# AST-Aware AI Pull Request & Security Auditor (`ast-pr-auditor`)

[![CI](https://github.com/Aryan-Patil-git/ast-pr-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/Aryan-Patil-git/ast-pr-auditor/actions/workflows/ci.yml)
[![AST Audit](https://github.com/Aryan-Patil-git/ast-pr-auditor/actions/workflows/ast-audit.yml/badge.svg)](https://github.com/Aryan-Patil-git/ast-pr-auditor/actions/workflows/ast-audit.yml)

An automated static + local-LLM code review engine that parses repositories with **Tree-sitter** into a cross-file **SQLite symbol & call-graph index**, maps `git diff` hunks to enclosing AST nodes, runs deterministic security/concurrency/memory rules, and optionally invokes a local quantized LLM (`llama.cpp` / ONNX / OpenAI-compatible local server) for structured JSON findings.

## Features

- **Multi-language Tree-sitter Parsing**: Python, C, C++, and Rust grammars with `.scm` S-expression queries (`src/ast_auditor/parser/queries/`).
- **Cross-File SQLite Symbol Index**: Stores `symbols` and `references_edge` tables (`src/ast_auditor/index/sqlite_store.py`) so changed functions automatically pull in relevant callers and callees.
- **Diff-to-AST Context Mapping**: Maps changed line ranges from `git diff` to enclosing AST symbols (`src/ast_auditor/diff/git_diff.py`).
- **Deterministic Rules (`PY001–PY006`, `C001–C005`, `RS001–RS003`)**: Detects code injection (`eval`/`exec`), insecure deserialization, shell command injection, hardcoded secrets (with automatic value redaction), SQL injection, unreleased locks, unsafe C buffer/allocation patterns, and Rust `unsafe`/FFI hazards.
- **CI/CD & Git Hook Integration**: Includes `.github/workflows/ast-audit.yml` and `scripts/install_hooks.py`.

## Quickstart

```bash
pip install -e ".[dev]"
pytest
ast-auditor --help
```

## Project Layout

```text
ast-pr-auditor/
├── src/ast_auditor/
│   ├── parser/        # Tree-sitter parser & .scm queries
│   ├── index/         # SQLite symbol & call-graph store
│   ├── diff/          # Git diff to AST node mapper
│   ├── analyzer/      # Deterministic rules + local LLM runner
│   └── main.py        # CLI entrypoint
├── scripts/           # Git pre-commit / pre-push hook installer
├── examples/          # Clean & vulnerable demo fixtures
├── tests/             # Unit and integration tests
└── .github/workflows/ast-audit.yml
```

## Architecture

```mermaid
flowchart LR
    Diff["git diff Hunks"] --> Mapper["Diff-to-AST\nContext Mapper"]
    Repo["Source Files\n(Python / C / C++ / Rust)"] --> TS["Tree-sitter Parser\n& .scm Queries"]
    TS --> DB["SQLite Symbol &\nCall-Graph Index"]
    DB --> Mapper
    Mapper --> Rules["Deterministic Rules\n(PY001-PY006, C001-C005, RS001-RS003)"]
    Rules --> LLM["Optional Local LLM\nStructured Review"]
    LLM --> Out["Text / SARIF / JSON /\nGitHub Annotations"]
```

## Reproducible Audit Output (Bundled Vulnerable Fixture)

Reproduce locally:
```bash
python -m ast_auditor audit --repo examples/vulnerable-repo/vulnerable --all --format text
```

Observed output (deterministic rules only, LLM disabled):
```text
AST-Aware PR & Security Auditor v1.0.0
Index      : 4 files, 33 symbols, 66 call edges, 25 risky nodes (c: 1, cpp: 1, python: 1, rust: 1)
Changed    : 4 changed file(s), 29 changed callable(s), 4 file(s) audited
Threshold  : high
Findings   : 30 (critical: 2, high: 24, medium: 4, low: 0)

[critical] C001 (buffer-overflow) c/buffer.c:23:5       # gets(name)
[critical] PY001 (code-injection) python/service.py:56  # eval(expression)
[high]     C002 (command-injection) c/buffer.c:32:10    # system(command)
[high]     C003 (memory-leak) c/buffer.c:41:22          # unfreed malloc()
[high]     RS002 (sql-injection) rust/store.rs:24:17    # format! SQL in sqlx::query()
[medium]   RS001 (memory-safety) rust/store.rs:33:5     # unsafe raw pointer deref
Result     : FAILED - findings meet or exceed threshold 'high'
```

- **Test Suite:** `142 passed` via `pytest` (verified on Python 3.10 & 3.12 in CI).

## Known Limitations & Future Improvements

- **Intra-procedural vs. full dataflow:** Deterministic rules (`PY001`–`PY006`, `C001`–`C005`, `RS001`–`RS003`) are AST- and call-graph-aware, not full inter-procedural taint analysis; complex aliasing or cross-module sanitization can still produce false positives/negatives.
- **Language coverage:** Currently supports Python, C, C++, and Rust grammars.
- **Future work:** Add TypeScript/Go Tree-sitter grammars, inter-procedural taint tracking, and inline PR review comments via the GitHub API.
