"""Positive and negative tests for the Python rules PY001-PY006."""
from __future__ import annotations

import textwrap

import pytest

from ast_auditor.analyzer import all_rules, rule_by_id, run_rules
from ast_auditor.parser import parse_source


def findings(code: str, path: str = "sample.py"):
    # Dedent lazily so individual test snippets can be indented for readability.
    code = code.strip("\n")
    lines = code.splitlines()
    if lines and all((not line.strip()) or line.startswith("    ") for line in lines):
        code = textwrap.dedent(code)
    return run_rules(parse_source(path, code))


def ids(code: str) -> list[str]:
    return [f.rule_id for f in findings(code)]


def rule_findings(code: str, rule_id: str):
    return [f for f in findings(code) if f.rule_id == rule_id]


# ---------------------------------------------------------------------------
# Rule registry
# ---------------------------------------------------------------------------

EXPECTED_RULE_IDS = [
    "PY001",
    "PY002",
    "PY003",
    "PY004",
    "PY005",
    "PY006",
    "C001",
    "C002",
    "C005",
    "C003",
    "C004",
    "RS001",
    "RS002",
    "RS003",
]


def test_rule_registry_metadata() -> None:
    infos = all_rules()
    assert [i.rule_id for i in infos] == EXPECTED_RULE_IDS
    for info in infos:
        assert info.title and info.description and info.category
        assert info.severity in ("critical", "high", "medium", "low")
        assert info.languages
        assert info.source == "rule"
        assert info.to_dict()["rule_id"] == info.rule_id
        assert info.to_dict()["languages"] == list(info.languages)
    assert rule_by_id("PY001").severity == "critical"
    assert rule_by_id("PY001").category == "code-injection"
    assert rule_by_id("NOPE") is None


def test_findings_have_required_fields() -> None:
    found = findings(
        """
        import subprocess

        def run(cmd):
            return subprocess.run(cmd, shell=True)
        """
    )
    assert len(found) == 1
    f = found[0]
    data = f.to_dict()
    for key in (
        "rule_id",
        "severity",
        "category",
        "file",
        "line",
        "enclosing_symbol",
        "explanation",
        "suggested_fix",
    ):
        assert key in data and data[key] not in (None, "")
    assert f.rule_id == "PY003" and f.severity == "high" and f.category == "command-injection"
    assert f.file == "sample.py"
    assert f.line == 4
    assert f.enclosing_symbol == "run"
    assert f.source == "rule"
    assert "CWE-78" in f.explanation
    assert f.suggested_fix


def test_rule_severities_match_design() -> None:
    expected = {
        "PY001": "critical",
        "PY002": "high",
        "PY003": "high",
        "PY004": "high",
        "PY005": "high",
        "PY006": "medium",
        "C001": "high",
        "C002": "high",
        "C003": "high",
        "C004": "medium",
        "C005": "high",
        "RS001": "medium",
        "RS002": "high",
        "RS003": "high",
    }
    assert {i.rule_id: i.severity for i in all_rules()} == expected


# ---------------------------------------------------------------------------
# PY001 - eval / exec
# ---------------------------------------------------------------------------


def test_py001_positive_eval_and_exec() -> None:
    code = """
        def calc(expression, user_code):
            first = eval(expression)
            exec(user_code, {})
            return first
    """
    found = rule_findings(code, "PY001")
    assert [(f.line, f.severity, f.category) for f in found] == [
        (2, "critical", "code-injection"),
        (3, "critical", "code-injection"),
    ]
    assert all(f.enclosing_symbol == "calc" for f in found)
    assert all("CWE-95" in f.explanation for f in found)
    assert "literal_eval" in found[0].suggested_fix
    assert "dispatch" in found[1].suggested_fix


def test_py001_negative_safer_alternatives_and_substrings() -> None:
    code = """
        import ast
        import json

        # eval(user_input) only appears in this comment
        DOC = "exec(user_input) in a docstring"

        def safe(expression, raw):
            node = ast.literal_eval(expression)
            data = json.loads(raw)
            model.eval()
            evaluate(expression)
            return node, data

        def evaluate(value):
            return eval_model.predict(value)

        class Model:
            def eval(self):
                return 1

        eval_model = Model()
        model = Model()
    """
    assert rule_findings(code, "PY001") == []


# ---------------------------------------------------------------------------
# PY002 - unsafe deserialization
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "expression",
    [
        "pickle.loads(blob)",
        "pickle.load(stream)",
        "pickle.Unpickler(stream).load()",
        "marshal.loads(blob)",
        "dill.loads(blob)",
        "yaml.load(raw)",
        "yaml.load(raw, Loader=yaml.Loader)",
        "yaml.load(raw, Loader=yaml.UnsafeLoader)",
        "yaml.load_all(raw)",
        "yaml.unsafe_load(raw)",
        "jsonpickle.decode(raw)",
    ],
)
def test_py002_positive(expression: str) -> None:
    code = f"""
        import pickle, marshal, dill, yaml, jsonpickle

        def load(blob, stream=None, raw=None):
            return {expression}
    """
    found = rule_findings(code, "PY002")
    assert len(found) == 1
    assert found[0].severity == "high"
    assert found[0].category == "insecure-deserialization"
    assert found[0].enclosing_symbol == "load"
    assert "CWE-502" in found[0].explanation
    assert "safe_load" in found[0].suggested_fix


@pytest.mark.parametrize(
    "expression",
    [
        "json.loads(raw)",
        "yaml.safe_load(raw)",
        "yaml.load(raw, Loader=yaml.SafeLoader)",
        "yaml.load(raw, Loader=yaml.CSafeLoader)",
        "yaml.load(raw, Loader=yaml.BaseLoader)",
        "pickle.dumps(blob)",
        "yaml.dump(raw)",
        "my_pickle.loads(blob)",
        "pickle_load(blob)",
    ],
)
def test_py002_negative(expression: str) -> None:
    code = f"""
        import json, yaml, pickle

        def load(raw, blob, stream=None):
            return {expression}
    """
    assert rule_findings(code, "PY002") == []


# ---------------------------------------------------------------------------
# PY003 - shell command injection
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "statement",
    [
        "os.system(command)",
        "os.popen(command)",
        "subprocess.run(command, shell=True, check=False)",
        "subprocess.call(command, shell=True)",
        "subprocess.check_call(command, shell=True)",
        "subprocess.check_output(command, shell=True)",
        "subprocess.Popen(command, shell=True)",
        "subprocess.Popen(command, shell=False, env={'A': '1'}) if False else subprocess.Popen(command, shell=True)",
        "run(command, shell=True)",
        "asyncio.create_subprocess_shell(command)",
        "subprocess.run(command, shell=1)",
    ],
)
def test_py003_positive(statement: str) -> None:
    code = f"""
        import os, subprocess, asyncio
        from subprocess import run

        def execute(command):
            {statement}
    """
    found = rule_findings(code, "PY003")
    assert len(found) == 1
    assert found[0].severity == "high"
    assert found[0].category == "command-injection"
    assert found[0].enclosing_symbol == "execute"
    assert "CWE-78" in found[0].explanation
    assert "shell=False" in found[0].suggested_fix or "argument list" in found[0].suggested_fix


@pytest.mark.parametrize(
    "statement",
    [
        "subprocess.run(['git', 'status'], capture_output=True, check=True)",
        "subprocess.run(['git', 'status'], shell=False)",
        "subprocess.Popen(['ls', '-l'], shell=False)",
        "subprocess.check_output(['pytest', '-q'])",
        "subprocess.call(['make'])",
        "os.spawnv(os.P_WAIT, '/usr/bin/env', ['env'])",
        "subprocess.run(command, shell=False)",
        "run(['git', 'status'])",
    ],
)
def test_py003_negative(statement: str) -> None:
    code = f"""
        import os, subprocess
        from subprocess import run

        def execute(command):
            # os.system(command) would be bad, but this is a comment
            return {statement}
    """
    assert rule_findings(code, "PY003") == []


def test_py003_bare_popen_without_shell_is_not_flagged() -> None:
    code = """
        def execute(command):
            return Popen(command)
    """
    # Bare Popen(...) has no shell=True keyword, so the command-injection rule stays quiet.
    assert rule_findings(code, "PY003") == []


# ---------------------------------------------------------------------------
# PY004 - hardcoded secrets
# ---------------------------------------------------------------------------


def test_py004_positive_assignment_forms() -> None:
    code = """
        import requests

        API_KEY = "sk-live-9f8a7b6c5d4e3f2a1b"
        db_password: str = "Sup3rS3cret!2024"

        def connect(password="AdminPassw0rd!", session_token="tok_9f8e7d6c5b4a"):
            client = requests.get("https://example.invalid/api", headers={"X-Api-Key": "k-1234567890abcdef"})
            headers = {"Authorization": "Bearer 9f8e7d6c5b4a3210"}
            config = {}
            config["client_secret"] = "cs_9f8e7d6c5b4a3210"
            settings = SimpleNamespace()
            settings.secret_key = "s3cr3t-k3y-value"
            return client, headers, config, settings, password, session_token
    """
    found = rule_findings(code, "PY004")
    # API_KEY, db_password, password default, session_token default, X-Api-Key header,
    # Authorization pair, config["client_secret"], settings.secret_key
    assert len(found) == 8, [(f.line, f.snippet) for f in found]
    assert {f.severity for f in found} == {"high"}
    assert {f.category for f in found} == {"hardcoded-secret"}
    assert all("CWE-798" in f.explanation for f in found)
    assert all(f.snippet and f.snippet.startswith("<redacted") for f in found)
    # The secret literal itself must never leak into the report.
    for f in found:
        assert "Sup3rS3cret" not in f.explanation + (f.snippet or "") + f.suggested_fix
        assert "sk-live" not in f.explanation + (f.snippet or "")
    locations = [(f.line, f.column) for f in found]
    assert len(locations) == len(set(locations))


def test_py004_negative_non_literals_placeholders_and_names() -> None:
    code = """
        import os

        password = os.environ["DB_PASSWORD"]
        api_key = get_secret("api")
        token = None
        secret = ""
        db_password = "changeme"
        client_secret = "your-client-secret-here"
        auth_token = "REPLACE_ME_WITH_REAL_TOKEN"
        API_KEY = "xxxxxxxxxxxxxxxx"
        service_token = "example-token-123456"
        private_key = "short"  # too short to be judged a secret
        password_hash = "5f4dcc3b5aa765d61d8327deb882cf99"
        password_length = "twelve-chars"
        token_url = "https://auth.example.invalid/token"
        secret_env = "APP_SECRET"
        api_key_header = "X-Api-Key"
        username = "admin-user-name"
        PASSWORD_PROMPT = "Enter your password: "
        token = f"{prefix}-hardcoded-looking"
        password = "pass word with spaces"
        secret = "TODO_ask_security_team"
        key = "abcdef123456"

        def configure(password="", api_key=None, token="${API_TOKEN}", secret="<your-secret>"):
            settings = {"password_field": "plain", "token_type": "bearer", "secret_name": "primary"}
            connect(password=os.environ["PW"], api_key=os.environ.get("KEY"), token=None)
            return settings, password, api_key, token, secret

        connect = lambda **kw: kw
        prefix = "pre"
    """
    assert rule_findings(code, "PY004") == []


def test_py004_detects_plain_default_parameter_and_pair_values() -> None:
    code = """
        def client(password="hunter2secret"):
            return {"api_key": "abc123def456ghi", "password_name": "not-a-secret-value"}

        config = {"secret": "abcdef123456"}
    """
    found = rule_findings(code, "PY004")
    assert len(found) == 3
    assert {f.line for f in found} == {1, 2, 4}


def test_py004_does_not_flag_other_languages_or_strings_without_assignment() -> None:
    code = """
        MESSAGE = "Never hardcode password = 'hunter2' in source code"
        EXAMPLE = '''
        API_KEY = "sk-live-1234567890"
        '''
    """
    assert rule_findings(code, "PY004") == []


# ---------------------------------------------------------------------------
# PY005 - SQL injection
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        "cursor.execute('SELECT * FROM users WHERE name = ' + name)",
        "cursor.execute(f'SELECT * FROM users WHERE name = {name}')",
        "cursor.execute('SELECT * FROM users WHERE name = %s' % name)",
        "cursor.execute('SELECT * FROM users WHERE name = {}'.format(name))",
        "cursor.execute('SELECT * FROM users WHERE name = %(name)s' % {'name': name})",
        "query = f'SELECT * FROM users WHERE name = {name}'\ncursor.execute(query)",
        "query = 'SELECT * FROM users WHERE name = ' + name\ncursor.execute(query)",
        "query = 'SELECT * FROM users WHERE name = {}'\nquery = query.format(name)\ncursor.execute(query)",
        "query = 'SELECT * FROM users WHERE name = '\nquery += name\ncursor.execute(query)",
        "cursor.executemany('DELETE FROM users WHERE name = ' + name, [])",
        "connection.execute(text('SELECT * FROM users WHERE name = ' + name))",
        "cursor.execute('SELECT * FROM users WHERE name = ' + name + ' AND active = 1')",
    ],
)
def test_py005_positive(body: str) -> None:
    code = "def find(cursor, connection, name):\n" + textwrap.indent(textwrap.dedent(body), "    ") + "\n"
    found = rule_findings(code, "PY005")
    assert len(found) >= 1, code
    assert found[0].severity == "high"
    assert found[0].category == "sql-injection"
    assert found[0].enclosing_symbol == "find"
    assert "CWE-89" in found[0].explanation
    assert "parameterized" in found[0].suggested_fix.lower()


@pytest.mark.parametrize(
    "body",
    [
        "cursor.execute('SELECT * FROM users WHERE name = ?', (name,))",
        "cursor.execute('SELECT * FROM users WHERE name = :name', {'name': name})",
        "cursor.execute('SELECT * FROM users')",
        "cursor.execute('SELECT * FROM users WHERE id = %s', [user_id])",
        "cursor.execute(sql.SQL('SELECT * FROM users WHERE name = {}').format(sql.Identifier(name)))",
        "query = 'SELECT * FROM users WHERE name = ?'\ncursor.execute(query, (name,))",
        "cursor.executemany('INSERT INTO users(name) VALUES (?)', rows)",
        "connection.execute(text('SELECT * FROM users WHERE name = :name'), {'name': name})",
        "cursor.execute(get_query())",
        "cursor.execute(build_query(name))",
    ],
)
def test_py005_negative_parameterized_queries(body: str) -> None:
    code = "def find(cursor, connection, name, rows, user_id, sql):\n" + textwrap.indent(textwrap.dedent(body), "    ") + "\n"
    assert rule_findings(code, "PY005") == [], code


def test_py005_dynamic_variable_is_function_scoped() -> None:
    code = """
        def dangerous(cursor, name):
            query = f"SELECT * FROM users WHERE name = '{name}'"
            return query

        def safe(cursor, name):
            query = "SELECT * FROM users WHERE name = ?"
            cursor.execute(query, (name,))
            other = "SELECT 1"
            cursor.execute(other)
    """
    found = rule_findings(code, "PY005")
    assert found == []


def test_py005_non_sql_execute_is_ignored() -> None:
    code = """
        def build(executor, command):
            executor.execute(command)
            executor.execute("RUN " + command)

        class Runner:
            def execute(self, command):
                return command
    """
    # `executor.execute(...)` IS captured as a SQL-like call (unknown receiver), which is the
    # heuristic documented in the README; make sure the clean parameterized form stays quiet.
    assert rule_findings('def run(executor):\n    executor.execute("RUN ?", (1,))\n', "PY005") == []
    assert len(rule_findings(code, "PY005")) == 1


# ---------------------------------------------------------------------------
# PY006 - lock acquired without release
# ---------------------------------------------------------------------------


def test_py006_positive_acquire_without_release() -> None:
    code = """
        from threading import Lock, RLock

        class Cache:
            def __init__(self):
                self.lock = Lock()
                self.rlock = RLock()

            def put(self, value):
                self.lock.acquire()
                self.value = value

            def acquire_with_timeout(self):
                return self.rlock.acquire(timeout=1)

            def release_other_lock(self):
                self.lock.acquire()
                try:
                    return 1
                finally:
                    self.rlock.release()
    """
    found = rule_findings(code, "PY006")
    assert [(f.line, f.severity, f.category, f.enclosing_symbol) for f in found] == [
        (9, "medium", "concurrency", "Cache.put"),
        (13, "medium", "concurrency", "Cache.acquire_with_timeout"),
        (16, "medium", "concurrency", "Cache.release_other_lock"),
    ]
    assert all("CWE-667" in f.explanation for f in found)
    assert all("with lock" in f.suggested_fix for f in found)


def test_py006_negative_balanced_context_manager_and_other_functions() -> None:
    code = """
        import threading
        from threading import Lock

        class Cache:
            def __init__(self):
                self.lock = Lock()

            def balanced(self, value):
                self.lock.acquire()
                try:
                    self.value = value
                finally:
                    self.lock.release()

            def context_manager(self):
                with self.lock:
                    return 1

            def decorated(self):
                with self.lock:
                    with self.lock:
                        return 1

        plain = threading.Lock()

        def plain_lock():
            plain.acquire()
            try:
                return 1
            finally:
                plain.unlock()

        def acquire_somewhere():
            return 1

        def release_elsewhere():
            plain.release()
    """
    assert rule_findings(code, "PY006") == []


def test_py006_release_in_a_different_function_does_not_count() -> None:
    code = """
        from threading import Lock

        lock = Lock()

        def acquire_only():
            lock.acquire()
            return "acquired"

        def release_only():
            lock.release()
            return "released"
    """
    found = rule_findings(code, "PY006")
    assert [(f.line, f.enclosing_symbol) for f in found] == [(6, "acquire_only")]


def test_unknown_language_has_no_rules() -> None:
    # A .txt file is not parsed as source at all; ensure registry lookup by language works.
    from ast_auditor.analyzer.rules import rules_for_language

    assert [r.info.rule_id for r in rules_for_language("python")] == [
        "PY001",
        "PY002",
        "PY003",
        "PY004",
        "PY005",
        "PY006",
    ]
    assert [r.info.rule_id for r in rules_for_language("c")] == ["C001", "C002", "C005", "C003", "C004"]
    assert [r.info.rule_id for r in rules_for_language("cpp")] == ["C001", "C002", "C005", "C003", "C004"]
    assert [r.info.rule_id for r in rules_for_language("rust")] == ["RS001", "RS002", "RS003"]
    assert rules_for_language("ruby") == []
