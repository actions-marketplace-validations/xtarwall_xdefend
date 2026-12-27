"""XD042: the decoy-path canonical form, replayed from ../conformance/decoy-path-cases.json (one shared file, generated
from client.js by scripts/gen-decoy-path-cases.mjs): every case must give the same decoyId (or None) as JavaScript."""
import json
import os

from xdefend import create_decoy_guard
from xdefend.decoys import canonical_decoy_path

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
CASES = json.load(open(os.path.join(REPO, "conformance", "decoy-path-cases.json"), encoding="utf-8"))


def test_decoy_path_cases_all_agree():
    g = create_decoy_guard(routes=CASES["routes"])
    bad = []
    for url, want in CASES["cases"]:
        hit = g.inspect({"method": "GET", "url": url, "headers": {}})
        got = hit["decoyId"] if hit else None
        if got != want:
            bad.append((url, want, got))
    assert not bad, bad[:20]
    assert len(CASES["cases"]) > 5000


def test_canonical_form_never_decodes_structure():
    assert canonical_decoy_path("//wp-backup/;x") == "/wp-backup/"
    assert canonical_decoy_path("/x/%2e%2e/../a") == "/a"
    assert canonical_decoy_path("/a%2Fb%5Cc\\d%3Be") == "/a%2Fb%5Cc\\d%3Be"
    assert canonical_decoy_path("/%2561") == "/%2561"


def test_decoy_route_checks_agree():
    """XD042B: a route that is not already canonical is refused at config time, exactly as client.js decides."""
    import pytest
    assert len(CASES["routeChecks"]) >= 40
    for path, refused in CASES["routeChecks"]:
        if refused:
            with pytest.raises(ValueError) as e:
                create_decoy_guard(routes=[{"decoyId": "d-check", "path": path}])
            assert str(e.value).startswith("decoy guard: route " + json.dumps(path, ensure_ascii=False) + " "), path
        else:
            create_decoy_guard(routes=[{"decoyId": "d-check", "path": path}])
