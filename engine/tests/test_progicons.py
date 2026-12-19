"""Program icons: batching, parsing PowerShell's answer, caching, and keeping paths out of code."""

import json

from networktools import progicons


def setup_function(_):
    progicons._cache.clear()


def test_parse_handles_nulls_short_and_bad_output():
    assert progicons.parse('["QUJD",null]', 2) == ["QUJD", None]
    assert progicons.parse('"QUJD"', 2) == ["QUJD", None]      # a lone value, padded
    assert progicons.parse("not json", 1) == [None]
    assert progicons.parse("", 0) == []


def test_paths_sit_inside_a_single_quoted_here_string():
    s = progicons.script_for(["C:\\Program Files\\A $(calc).exe", "C:\\x'@.exe"])
    start = s.index("@'\n") + 3
    end = s.index("\n'@", start)
    assert json.loads(s[start:end]) == ["C:\\Program Files\\A $(calc).exe", "C:\\x'@.exe"]


def test_icons_batches_and_caches():
    calls = []

    def run(script):
        start = script.index("@'\n") + 3
        paths = json.loads(script[start:script.index("\n'@", start)])
        calls.append(paths)
        return json.dumps([None if "none" in p else "UE5H" for p in paths])

    paths = [f"C:\\p{i}.exe" for i in range(45)] + ["C:\\none.exe", "C:\\p0.exe", ""]
    out = progicons.icons(paths, runner=run)
    assert [len(c) for c in calls] == [40, 6]
    assert out["C:\\p3.exe"] == "data:image/png;base64,UE5H"
    assert out["C:\\none.exe"] is None
    assert "" not in out
    progicons.icons(["C:\\p3.exe"], runner=run)
    assert len(calls) == 2  # cached


def test_off_windows_answers_none_without_running_anything(monkeypatch):
    monkeypatch.setattr(progicons.config, "IS_WINDOWS", False)
    assert progicons.icons(["/usr/bin/python3"]) == {"/usr/bin/python3": None}
