"""A repo egységes UTF-8/LF kódolásának és a fájlI/O ellenőrzése."""
import re

TEXT_SUFFIXES = {".py", ".md", ".yml", ".yaml", ".txt", ".toml", ".cfg", ".ini"}
SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", ".pytest_cache", ".ruff_cache"}


def _text_files(root):
    for path in root.rglob("*"):
        if not path.is_file() or path.suffix not in TEXT_SUFFIXES:
            continue
        if SKIP_DIRS & set(path.parts):
            continue
        yield path


def test_all_text_files_are_strict_utf8(root):
    for path in _text_files(root):
        try:
            path.read_bytes().decode("utf-8")
        except UnicodeDecodeError as exc:
            raise AssertionError(
                f"{path.relative_to(root)} nem UTF-8: {exc}. "
                "Ne mentsd Latin-1/cp1250 kódolással — a repo egységesen UTF-8."
            ) from exc


def test_all_text_files_use_lf_line_endings(root):
    for path in _text_files(root):
        assert b"\r\n" not in path.read_bytes(), f"{path.relative_to(root)}: CRLF sorvég"


def test_editor_and_git_config_enforce_utf8(root):
    editorconfig = (root / ".editorconfig").read_text(encoding="utf-8")
    assert "charset = utf-8" in editorconfig
    assert "end_of_line = lf" in editorconfig
    gitattributes = (root / ".gitattributes").read_text(encoding="utf-8")
    assert "* text=auto eol=lf" in gitattributes


def test_python_file_io_is_explicitly_utf8(root):
    """Windows cp1250 locale-ja ellen: minden open() kap encoding="utf-8"-ot."""
    candidates = list((root / "attacker").glob("*.py")) + [
        root / "push_config.py", root / "verify.py"
    ]
    for path in candidates:
        source = path.read_text(encoding="utf-8")
        for lineno, line in enumerate(source.splitlines(), start=1):
            if re.search(r"\bopen\s*\(", line):
                assert re.search(r"encoding\s*=\s*['\"]utf-8['\"]", line), (
                    f"{path.relative_to(root)}:{lineno}: open() explicit encoding nélkül"
                )
