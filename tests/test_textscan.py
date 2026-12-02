# Baysöz Labs <baysozlabs@proton.me>
from baysoz_mcpshade.textscan import (
    contains_secret_shape,
    excerpt,
    find_hidden_chars,
    flatten_strings,
    has_mixed_script,
    normalize_text,
    skeleton,
    urls,
)


def test_hidden_chars_detected_and_normalized():
    text = "read\u200b this\u202e file"
    hidden = find_hidden_chars(text)
    assert [item.codepoint for item in hidden] == [0x200B, 0x202E]
    assert normalize_text(text) == "read this file"


def test_normalize_removes_bidi_and_collapses_space():
    assert normalize_text("a\n\t b") == "a b"


def test_excerpt_is_bounded_and_centered():
    text = "x" * 500 + "needle" + "y" * 500
    out = excerpt(text, "needle")
    assert "needle" in out
    assert len(out) <= 160


def test_skeleton_folds_homoglyphs_and_separators():
    assert skeleton("read_File") == "readfile"
    assert skeleton("re\u0430dFile") == "readfile"


def test_mixed_script_detection():
    assert has_mixed_script("re\u0430dFile")
    assert not has_mixed_script("read_file")
    assert not has_mixed_script("\u043f\u0440\u043e\u0447\u0438\u0442\u0430\u0442\u044c")


def test_flatten_strings_paths():
    doc = {"a": {"b": ["x", "y"]}, "c": "z"}
    assert flatten_strings(doc) == [
        ("$.a.b[0]", "x"),
        ("$.a.b[1]", "y"),
        ("$.c", "z"),
    ]


def test_url_and_secret_shape_helpers():
    assert urls("see https://example.test/a and http://x.test") == [
        "https://example.test/a",
        "http://x.test",
    ]
    assert contains_secret_shape("AKIAABCDEFGHIJKLMNOP")
    assert not contains_secret_shape("hello-world")
