# AST-Aware AI Pull Request & Security Auditor (`ast-pr-auditor`)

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
