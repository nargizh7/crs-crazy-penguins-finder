"""Unit tests for _is_toolchain_file() static method.

Covers all three detection tiers: directory prefixes, basename prefixes,
and exact stem matching. Focuses on edge cases and false-positive prevention.
"""

import pytest

from crs.src.discovery_state import DiscoveryState


f = DiscoveryState._is_toolchain_file


class TestDirectoryPrefixes:
    @pytest.mark.parametrize("path", [
        "aflplusplus/afl-fuzz-init.c",
        "afl/afl-fuzz.c",
        "afl++/instrumentation.c",
        "compiler-rt/asan_interceptors.c",
        "src/aflplusplus/something.c",
        "deep/path/to/compiler-rt/file.c",
        "a/b/c/afl/something.c",
    ])
    def test_detected(self, path):
        assert f(path)

    @pytest.mark.parametrize("path", [
        "src/aflutter/main.c",
        "src/wafl/parser.c",
        "compilation-rt/file.c",
        "aflame/metrics.c",
    ])
    def test_not_detected(self, path):
        assert not f(path)


class TestBasenamePrefixes:
    @pytest.mark.parametrize("path", [
        "afl-showmap.c",
        "afl-compiler-rt.o.c",
        "afl-fuzz-init.c",
        "afl_custom_mutator.c",
        "src/afl-as.c",
        "deep/path/afl-tmin.c",
        "afl-gotcpu.c",
        "afl-analyze.c",
        "afl_driver.cpp",
    ])
    def test_detected(self, path):
        assert f(path)


class TestExactStems:
    @pytest.mark.parametrize("path", [
        "libradamsa.c",
        "dlmalloc.c",
        "xxhash.h",
        "path/to/libradamsa.c",
        "path/to/dlmalloc.c",
        "path/to/xxhash.h",
        "xxhash.c",
    ])
    def test_detected(self, path):
        assert f(path)

    @pytest.mark.parametrize("path", [
        "dlmalloc_hooks.c",
        "xxhash_wrapper.c",
        "libradamsa_test.c",
        "my_xxhash_util.c",
        "libradamsa2.c",
    ])
    def test_not_detected(self, path):
        assert not f(path)


class TestEdgeCases:
    def test_empty_string(self):
        assert not f("")

    def test_windows_backslash(self):
        assert f("aflplusplus\\afl-fuzz.c")
        assert f("compiler-rt\\asan_globals.c")

    def test_leading_dot_slash(self):
        assert f("./aflplusplus/afl-fuzz.c")
        assert f("./compiler-rt/file.c")
        assert not f("./src/parser.c")

    def test_multiple_leading_dots(self):
        assert f("././aflplusplus/file.c")

    def test_target_files_never_match(self):
        target_files = [
            "sqlite3.c", "pcre2_compile.c", "pcre2_match.c",
            "cJSON.c", "mongoose.c", "shadowsocks.c",
            "src/parser.c", "src/validator.c", "src/main.c",
            "test/fuzz_target.c", "harness/entry.c",
        ]
        for path in target_files:
            assert not f(path), f"False positive on target file: {path}"

    def test_no_extension(self):
        assert f("dlmalloc")
        assert f("xxhash")
        assert f("libradamsa")
        assert not f("parser")
        assert not f("sqlite3")
