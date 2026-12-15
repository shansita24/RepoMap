"""The guard that keeps repository- and organisation-specific names out of RepoMap (repomap/banned_names.py)."""
import re
from pathlib import Path

from repomap import banned_names as BN

ROOT = Path(__file__).resolve().parents[1]


def test_the_repository_contains_no_banned_name():
    hits = BN.scan_tree(ROOT)
    assert hits == [], "\n".join(map(str, hits))


def test_the_builtin_list_is_digests_only():
    assert BN.BUILTIN_DIGESTS and all(re.fullmatch(r"[0-9a-f]{64}", d) for d in BN.BUILTIN_DIGESTS)


def test_a_name_is_found_in_every_identifier_style():
    digests = BN.load_digests(("Acme Widgets",), env={})
    for line in ("ACME_WIDGETS_URL = x", "acmeWidgetsClient()", "see acme-widgets/README", "AcmeWidgets", "acme.widgets.internal"):
        hits = BN.scan_text(line, digests)
        assert len(hits) == 1 and hits[0].masked == "a*********s", line
    assert BN.scan_text("acme tools and widgets", digests) == []         # the words must be adjacent


def test_a_three_word_table_prefix_is_found_and_short_words_are_ignored():
    digests = BN.load_digests(("orders ledger row",), env={})
    assert BN.scan_text('SELECT * FROM "ORDERS_LEDGER_ROW_42"', digests)
    assert BN.scan_text("x = 1", BN.load_digests(("x",), env={})) == []  # under MIN_LENGTH: too common to ban


def test_names_can_come_from_the_environment_or_an_untracked_file(tmp_path):
    names = tmp_path / "names.txt"
    names.write_text("Initech\n\n", "utf-8")
    digests = BN.load_digests(names_file=names, env={"REPOMAP_BANNED_NAMES": "Globex Corp, Hooli"})
    for line in ("INITECH_TOKEN", "globex_corp", "hooliMail"):
        assert BN.scan_text(line, digests), line


def test_the_cli_fails_on_a_hit_and_never_prints_the_name(tmp_path, capsys, monkeypatch):
    import subprocess
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / "rules.py").write_text("# tuned for Globex Corp\nPATTERN = 1\n", "utf-8")
    subprocess.run(["git", "-C", str(tmp_path), "add", "."], check=True)
    monkeypatch.setenv("REPOMAP_BANNED_NAMES", "Globex Corp")
    assert BN.main(["--root", str(tmp_path)]) == 1
    out = capsys.readouterr().out
    assert "rules.py:1:" in out and "globex" not in out.lower()
    monkeypatch.delenv("REPOMAP_BANNED_NAMES")
    assert BN.main(["--root", str(tmp_path)]) == 0


def test_hash_prints_the_digest_to_add():
    assert BN.digest("Acme-Widgets") == BN.digest("acme widgets") == BN.digest("ACME_WIDGETS")
