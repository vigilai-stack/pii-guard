# Sangeeta Sinha | VigilAI Solutions LLC
from pii_guard import scanner, synth
from conftest import git


def test_scan_tree_finds_planted_values(tmp_path):
    r = synth.rng(1)
    a, g = synth.aadhaar(r), synth.gstin(r)
    (tmp_path / "a.py").write_text('AADHAAR = "%s"\nGSTIN = "%s"\n' % (a, g))
    found = [c for c in scanner.scan_tree(str(tmp_path)) if c["valid"]]
    assert sorted(c["kind"] for c in found) == ["aadhaar", "gstin"]
    assert all(c["line"] in (1, 2) for c in found)


def test_scan_tree_skips_binary_and_skip_dirs(tmp_path):
    a = synth.aadhaar(synth.rng(2))
    (tmp_path / "blob.bin").write_bytes(b"\x00\x01" + a.encode() * 3)
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text('var a="%s";' % a)
    assert scanner.scan_tree(str(tmp_path)) == []


def test_scan_paths_and_staged(git_repo):
    a = synth.aadhaar(synth.rng(3))
    (git_repo / "clean.txt").write_text("nothing here\n")
    git(git_repo, "add", "clean.txt")
    git(git_repo, "commit", "-q", "-m", "init")
    (git_repo / "leak.py").write_text('AADHAAR = "%s"\n' % a)
    (git_repo / "unstaged.py").write_text('AADHAAR = "%s"\n' % a)
    git(git_repo, "add", "leak.py")
    staged = scanner.staged_files(str(git_repo))
    assert staged == ["leak.py"]
    found = scanner.scan_paths(str(git_repo), staged)
    assert [c["file"] for c in found if c["valid"]] == ["leak.py"]


def test_history_scan_finds_removed_value(git_repo):
    a = synth.aadhaar(synth.rng(4))
    (git_repo / "cfg.py").write_text('AADHAAR = "%s"\n' % a)
    git(git_repo, "add", "cfg.py")
    git(git_repo, "commit", "-q", "-m", "add")
    (git_repo / "cfg.py").write_text('AADHAAR = ""\n')
    git(git_repo, "commit", "-qam", "remove")
    assert not [c for c in scanner.scan_tree(str(git_repo)) if c["valid"]]
    hist = [c for c in scanner.scan_git_history(str(git_repo)) if c["valid"]]
    assert hist and hist[0]["origin"] == "history" and hist[0]["kind"] == "aadhaar"
