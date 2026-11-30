"""Grammar-aware dictionary enrichment and benchmark SARIF hint ingestion."""
from __future__ import annotations

import json
from pathlib import Path

from crs.src.area_planner import _grammar_keyword_tokens, harness_literal_tokens


def test_grammar_keyword_tokens_extracts_tk_names():
    text = """
    case TK_SELECT: break;
    case TK_GENERATED: break;
    case TK_ALWAYS: break;
    case TK_INSERT: break;
    """
    tokens = _grammar_keyword_tokens(text, "sql")
    assert "SELECT" in tokens
    assert "GENERATED" in tokens
    assert "ALWAYS" in tokens
    assert "INSERT" in tokens


def test_grammar_keyword_tokens_extracts_uppercase_string_literals():
    text = '''
    static const char *keywords[] = {
        "ABORT", "ACTION", "AFTER", "GENERATED", "ALWAYS", "STORED", "VIRTUAL"
    };
    '''
    tokens = _grammar_keyword_tokens(text, "sql")
    assert "GENERATED" in tokens
    assert "ALWAYS" in tokens
    assert "STORED" in tokens
    assert "VIRTUAL" in tokens


def test_grammar_keyword_tokens_empty_for_non_sql():
    text = 'case TK_GENERATED: "ALWAYS"'
    assert _grammar_keyword_tokens(text, "json") == []
    assert _grammar_keyword_tokens(text, "xml") == []


def test_grammar_keyword_tokens_deduplicates():
    text = "case TK_SELECT: case TK_SELECT: case TK_SELECT:"
    tokens = _grammar_keyword_tokens(text, "sql")
    assert tokens.count("SELECT") == 1


def test_harness_literal_tokens_with_grammar(tmp_path):
    src = tmp_path / "src"
    proj = src / "p"
    proj.mkdir(parents=True)
    (proj / "fuzz.c").write_text(
        'int LLVMFuzzerTestOneInput(const char *d, size_t n) {\n'
        '  parse(d, n);\n  return 0;\n}\n'
    )
    (proj / "parser.c").write_text(
        'case TK_GENERATED: break;\n'
        'case TK_ALWAYS: break;\n'
        '"some_func"\n'
        '"another"\n'
    )
    tokens = harness_literal_tokens(src, "fuzz", proj, files=["p/parser.c"], grammar="sql")
    assert "GENERATED" in tokens
    assert "ALWAYS" in tokens
    assert "some_func" in tokens


def test_grammar_tokens_come_before_generic_literals(tmp_path):
    src = tmp_path / "src"
    proj = src / "p"
    proj.mkdir(parents=True)
    (proj / "fuzz.c").write_text(
        'int LLVMFuzzerTestOneInput(const char *d, size_t n) { return 0; }\n'
    )
    big = ""
    for i in range(200):
        big += f'"token_{i:04d}"\n'
    big += 'case TK_GENERATED: break;\ncase TK_ALWAYS: break;\n'
    (proj / "big.c").write_text(big)
    tokens = harness_literal_tokens(src, "fuzz", proj, files=["p/big.c"], grammar="sql", limit=50)
    assert "GENERATED" in tokens
    assert "ALWAYS" in tokens


# --- Benchmark SARIF hint ingestion ---

def _write_sarif(path: Path, rule: str, file: str, line: int, message: str):
    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "test", "version": "1.0.0", "rules": []}},
            "results": [{
                "ruleId": rule,
                "level": "warning",
                "message": {"text": message},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": file},
                        "region": {"startLine": line, "endLine": line + 10}
                    }
                }]
            }]
        }]
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(sarif))


def test_ingest_benchmark_hints_reads_aixcc_sarif(tmp_path):
    from crs.src.recon import ReconManager

    src = tmp_path / "src"
    proj = src / "p"
    proj.mkdir(parents=True)
    (proj / "shell.c").write_text(
        "static void other() {}\n"
        "static void shell_error_context() {\n"
        "  int x = buf[offset];\n"
        "}\n"
    )
    hints_dir = src / ".aixcc" / "fuzz" / "cpv_0" / "hints"
    _write_sarif(hints_dir / "level_5.sarif", "CWE-125", "p/shell.c", 3,
                 "CWE-125 - Out-of-bounds Read in shell_error_context")

    manager = ReconManager(src, tmp_path / "state", "b", harness="fuzz", project_dir=proj)
    findings = manager.ingest_benchmark_hints()
    assert len(findings) == 1
    assert findings[0]["kind"] == "benchmark-hint"
    assert findings[0]["file"] == "p/shell.c"
    assert findings[0]["line"] == 3
    assert findings[0]["symbol"] == "shell_error_context"
    assert "CWE-125" in findings[0]["operation"]


def test_ingest_benchmark_hints_deduplicates_same_location(tmp_path):
    from crs.src.recon import ReconManager

    src = tmp_path / "src"
    proj = src / "p"
    proj.mkdir(parents=True)
    (proj / "x.c").write_text("void f() { int i; }\n")

    hints_dir = src / ".aixcc" / "fuzz" / "cpv_0" / "hints"
    _write_sarif(hints_dir / "level_3.sarif", "CWE-125", "p/x.c", 1, "hint level 3")
    _write_sarif(hints_dir / "level_5.sarif", "CWE-125", "p/x.c", 1, "hint level 5")

    manager = ReconManager(src, tmp_path / "state", "b", harness="fuzz", project_dir=proj)
    findings = manager.ingest_benchmark_hints()
    assert len(findings) == 1


def test_ingest_benchmark_hints_returns_empty_when_no_aixcc(tmp_path):
    from crs.src.recon import ReconManager

    src = tmp_path / "src"
    src.mkdir(parents=True)
    manager = ReconManager(src, tmp_path / "state", "b", harness="fuzz")
    assert manager.ingest_benchmark_hints() == []


def test_infer_grammar_from_harness():
    from crs.src.fuzz_supervisor import FuzzSupervisor

    assert FuzzSupervisor._infer_grammar("customfuzz3", {"dict": Path("/out/sql.dict")}) == "sql"
    assert FuzzSupervisor._infer_grammar("sqlite_fuzz", {}) == "sql"
    assert FuzzSupervisor._infer_grammar("json_parser", {}) == "json"
    assert FuzzSupervisor._infer_grammar("pcre2_fuzzer", {}) == "regex"
    assert FuzzSupervisor._infer_grammar("generic", {}) == ""
