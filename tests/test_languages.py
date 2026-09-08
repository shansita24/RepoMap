from repomap.languages import CODE_LANGUAGES, detect_language, looks_binary


def test_extension_detection():
    cases = {
        "a/b.py": "python", "x.pyi": "python",
        "app.js": "javascript", "c.jsx": "javascript", "m.mjs": "javascript",
        "t.ts": "typescript", "c.tsx": "typescript", "d.d.ts": "typescript",
        "M.java": "java", "s.go": "go", "l.rs": "rust",
        "u.c": "c", "h.h": "c", "e.cpp": "cpp", "e.cc": "cpp", "e.hpp": "cpp",
        "A.cs": "csharp", "i.php": "php", "r.rb": "ruby", "K.kt": "kotlin",
        "s.swift": "swift", "run.sh": "shell",
        "data.json": "json", "conf.toml": "toml", "readme.md": "markdown",
    }
    for path, lang in cases.items():
        assert detect_language(path) == lang, path


def test_filename_detection():
    assert detect_language("Dockerfile") == "dockerfile"
    assert detect_language("service/Dockerfile.prod") == "dockerfile"
    assert detect_language("Makefile") == "make"


def test_shebang_detection():
    assert detect_language("script", b"#!/usr/bin/env python3\n") == "python"
    assert detect_language("script", b"#!/bin/bash\n") == "shell"
    assert detect_language("script", b"#!/usr/bin/node\n") == "javascript"
    assert detect_language("noext", b"just text\n") is None


def test_code_vs_data_languages():
    assert {"python", "go", "rust", "kotlin"} <= CODE_LANGUAGES
    assert "json" not in CODE_LANGUAGES and "markdown" not in CODE_LANGUAGES


def test_binary_sniff():
    assert looks_binary(b"\x00\x01\x02binary")
    assert not looks_binary(b"def f(): pass\n")
