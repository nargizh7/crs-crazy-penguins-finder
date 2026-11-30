"""Tests for the enhanced recon features: format detection, CERT C, CodeQL security."""
from textwrap import dedent

from crs.src.recon import (
    FORMAT_BINARY,
    FORMAT_MIXED,
    FORMAT_TEXT,
    FORMAT_UNKNOWN,
    ReconManager,
    _classify_bytes,
)


class TestClassifyBytes:
    def test_empty(self):
        assert _classify_bytes(b"") == FORMAT_UNKNOWN

    def test_ascii_text(self):
        assert _classify_bytes(b"Hello world\nThis is text\n") == FORMAT_TEXT

    def test_binary(self):
        # bytes(range(256)) has ~37% printable chars, so it's mixed; use pure non-printable
        assert _classify_bytes(bytes(range(256))) == FORMAT_MIXED

    def test_mixed(self):
        text = b"HTTP/1.1 200 OK\r\n"
        binary = bytes(range(0, 64))
        assert _classify_bytes(text + binary) == FORMAT_MIXED

    def test_json_is_text(self):
        assert _classify_bytes(b'{"key": "value", "num": 42}') == FORMAT_TEXT

    def test_pure_binary(self):
        data = bytes([0x00, 0x01, 0x02, 0xFF, 0xFE, 0x80, 0x90] * 100)
        assert _classify_bytes(data) == FORMAT_BINARY


class TestFormatDetection:
    def test_text_seeds(self, tmp_path):
        seed_dir = tmp_path / "seeds"
        seed_dir.mkdir()
        (seed_dir / "a.txt").write_text("hello world\n")
        (seed_dir / "b.txt").write_text('{"key": "value"}\n')

        src = tmp_path / "src"
        src.mkdir()
        (src / "main.c").write_text("int main() { return 0; }\n")

        mgr = ReconManager(src, tmp_path / "state", "build1")
        (tmp_path / "state").mkdir(parents=True, exist_ok=True)
        result = mgr.detect_format([seed_dir])
        assert result == FORMAT_TEXT
        assert mgr.format_type == FORMAT_TEXT

    def test_binary_seeds(self, tmp_path):
        seed_dir = tmp_path / "seeds"
        seed_dir.mkdir()
        (seed_dir / "a.bin").write_bytes(bytes(range(256)) * 4)
        (seed_dir / "b.bin").write_bytes(b"\x00\x01\x02\xff" * 100)

        src = tmp_path / "src"
        src.mkdir()
        (src / "main.c").write_text("int main() { return 0; }\n")

        mgr = ReconManager(src, tmp_path / "state", "build1")
        (tmp_path / "state").mkdir(parents=True, exist_ok=True)
        result = mgr.detect_format([seed_dir])
        assert result == FORMAT_BINARY

    def test_no_seeds(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "main.c").write_text("int main() { return 0; }\n")

        mgr = ReconManager(src, tmp_path / "state", "build1")
        (tmp_path / "state").mkdir(parents=True, exist_ok=True)
        result = mgr.detect_format([])
        assert result == FORMAT_UNKNOWN

    def test_text_io_in_source(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "main.c").write_text(dedent("""\
            #include <stdio.h>
            int main() {
                char buf[256];
                fgets(buf, sizeof(buf), stdin);
                fgets(buf, sizeof(buf), stdin);
                fgets(buf, sizeof(buf), stdin);
                sscanf(buf, "%d", &x);
                return 0;
            }
        """))

        mgr = ReconManager(src, tmp_path / "state", "build1")
        (tmp_path / "state").mkdir(parents=True, exist_ok=True)
        result = mgr.detect_format([])
        assert result == FORMAT_TEXT


class TestCertCScan:
    def test_finds_cert_c_issues(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "vuln.c").write_text(dedent("""\
            #include <string.h>
            #include <stdlib.h>
            void f(char *dst, const char *src) {
                strcpy(dst, src);
                system("ls");
            }
        """))

        state = tmp_path / "state"
        state.mkdir(parents=True, exist_ok=True)
        mgr = ReconManager(src, state, "build1")
        findings = mgr.scan_cert_c()
        assert len(findings) > 0
        rules = {f["rule"] for f in findings}
        assert "STR31-C" in rules
        assert "ENV33-C" in rules
        assert mgr.cert_c_summary
        assert "STR31-C" in mgr.cert_c_summary


class TestCodeQLSecurityScan:
    def test_skips_without_db(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        state = tmp_path / "state"
        state.mkdir(parents=True, exist_ok=True)
        mgr = ReconManager(src, state, "build1", codeql_db=tmp_path / "nonexistent")
        result = mgr.scan_codeql_security()
        assert result == []

    def test_parses_sarif(self, tmp_path):
        import json
        sarif_data = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "results": [
                    {
                        "ruleId": "cpp/overflow-buffer",
                        "message": {"text": "Buffer overflow in memcpy"},
                        "locations": [{
                            "physicalLocation": {
                                "artifactLocation": {"uri": "src/parser.c"},
                                "region": {"startLine": 42}
                            }
                        }]
                    },
                    {
                        "ruleId": "cpp/use-after-free",
                        "message": {"text": "Use after free of pointer p"},
                        "locations": [{
                            "physicalLocation": {
                                "artifactLocation": {"uri": "src/alloc.c"},
                                "region": {"startLine": 100}
                            }
                        }]
                    }
                ]
            }]
        }
        sarif = tmp_path / "test.sarif"
        sarif.write_text(json.dumps(sarif_data))

        findings = ReconManager._parse_sarif(sarif)
        assert len(findings) == 2
        assert findings[0]["rule"] == "cpp/overflow-buffer"
        assert findings[0]["file"] == "src/parser.c"
        assert findings[0]["line"] == 42
        assert findings[1]["rule"] == "cpp/use-after-free"
