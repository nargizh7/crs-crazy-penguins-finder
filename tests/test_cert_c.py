"""Tests for the CERT C static checker tool."""
from textwrap import dedent

import pytest

from crs.tools.cert_c import (
    CertCFinding,
    scan_file,
    scan_directory,
    summarize,
    high_confidence_findings,
)


@pytest.fixture
def sample_c_file(tmp_path):
    code = dedent("""\
        #include <stdlib.h>
        #include <string.h>
        #include <stdio.h>

        void vuln_strcpy(char *dst, const char *src) {
            strcpy(dst, src);
        }

        void vuln_malloc(int n) {
            char *buf = malloc(sizeof(char) * n + 1);
            memcpy(buf, "hello", n);
            free(buf);
        }

        void vuln_format(char *user_input) {
            printf(user_input);
        }

        void vuln_system(const char *cmd) {
            system(cmd);
        }

        int vuln_cast(unsigned long big) {
            int small = (int) big;
            return small;
        }
    """)
    path = tmp_path / "vuln.c"
    path.write_text(code)
    return path


def test_scan_file_finds_strcpy(sample_c_file, tmp_path):
    findings = scan_file(sample_c_file, relative_to=tmp_path)
    rules = {f.rule for f in findings}
    assert "STR31-C" in rules


def test_scan_file_finds_malloc_arithmetic(sample_c_file, tmp_path):
    findings = scan_file(sample_c_file, relative_to=tmp_path)
    rules = {f.rule for f in findings}
    assert "MEM35-C" in rules or "ARR38-C" in rules


def test_scan_file_finds_format_string(sample_c_file, tmp_path):
    findings = scan_file(sample_c_file, relative_to=tmp_path)
    rules = {f.rule for f in findings}
    assert "FIO30-C" in rules


def test_scan_file_finds_system(sample_c_file, tmp_path):
    findings = scan_file(sample_c_file, relative_to=tmp_path)
    rules = {f.rule for f in findings}
    assert "ENV33-C" in rules


def test_scan_file_finds_narrowing_cast(sample_c_file, tmp_path):
    findings = scan_file(sample_c_file, relative_to=tmp_path)
    rules = {f.rule for f in findings}
    assert "INT31-C" in rules


def test_scan_file_finds_free(sample_c_file, tmp_path):
    findings = scan_file(sample_c_file, relative_to=tmp_path)
    rules = {f.rule for f in findings}
    assert "MEM30-C" in rules


def test_scan_directory(sample_c_file, tmp_path):
    findings = scan_directory(tmp_path)
    assert len(findings) > 0
    assert all(isinstance(f, CertCFinding) for f in findings)


def test_summarize(sample_c_file, tmp_path):
    findings = scan_file(sample_c_file, relative_to=tmp_path)
    counts = summarize(findings)
    assert isinstance(counts, dict)
    assert all(isinstance(v, int) for v in counts.values())


def test_high_confidence_findings(sample_c_file, tmp_path):
    findings = scan_file(sample_c_file, relative_to=tmp_path)
    high = high_confidence_findings(findings)
    assert all(f.confidence == "high" for f in high)
    assert len(high) <= len(findings)


def test_skips_comments(tmp_path):
    code = dedent("""\
        // strcpy(dst, src);
        /* system(cmd); */
        void safe(void) { return; }
    """)
    path = tmp_path / "safe.c"
    path.write_text(code)
    findings = scan_file(path, relative_to=tmp_path)
    rules = {f.rule for f in findings}
    assert "STR31-C" not in rules
    assert "ENV33-C" not in rules


def test_max_findings_respected(tmp_path):
    lines = ["void f(char *d, char *s) {\n"]
    for i in range(600):
        lines.append(f"    strcpy(d + {i}, s);\n")
    lines.append("}\n")
    path = tmp_path / "many.c"
    path.write_text("".join(lines))
    findings = scan_directory(tmp_path, max_findings=50)
    assert len(findings) <= 50
