"""Package hygiene: no network code, Python 3.9 syntax, the bundled rules.json is the repo's, the options API."""
import ast
import io
import os
import re
import sys

import pytest

import xdefend
from xdefend import create_decoy_guard, create_guard, guard as guard_mod

from conftest import REPO

PKG = os.path.dirname(os.path.abspath(xdefend.__file__))
SOURCES = sorted(os.path.join(PKG, f) for f in os.listdir(PKG) if f.endswith(".py"))
NETWORK = re.compile(r"^\s*(?:import|from)\s+(?:socket|ssl|http|urllib|urllib3|requests|httpx|aiohttp|ftplib|smtplib|poplib|imaplib|telnetlib|xmlrpc|asyncio|selectors|subprocess|multiprocessing)\b|__import__\s*\(|\bimportlib\b", re.M)


def test_no_network_code_in_the_package():
    assert SOURCES
    # the console plug-in is a separate distribution: the core never imports it (the app passes a reporter in)
    for p in SOURCES:
        assert re.search(r"^\s*(?:import|from)\s+xdefend_console\b", open(p, encoding="utf-8").read(), re.M) is None, p
    # contain.py's ASGI tarpit sleeps on the asyncio the HOST server already loaded (sys.modules), never importing it;
    # that lookup is allowed there only, and only for asyncio
    for p in SOURCES:
        src = open(p, encoding="utf-8").read()
        if "asyncio" in re.findall(r"sys\.modules\.get\(([^)]*)\)", src.replace('"', "")):
            assert os.path.basename(p) == "contain.py", p
    for p in SOURCES:
        src = open(p, encoding="utf-8").read()
        hit = NETWORK.search(src)
        assert hit is None, "%s: %s" % (p, hit and hit.group(0))
        # imports are the standard library's pure modules and the package's own files only
        for node in ast.walk(ast.parse(src)):
            if isinstance(node, ast.Import):
                for a in node.names:
                    assert a.name in {"base64", "html", "quopri", "tempfile", "codecs", "hashlib", "hmac", "heapq", "io", "json", "math", "os", "re", "sys", "threading", "zlib", "time", "unicodedata", "weakref"}, (p, a.name)
            if isinstance(node, ast.ImportFrom) and node.level == 0:
                assert node.module in {"decimal", "django.conf", "django.http", "django.core.exceptions"}, (p, node.module)


def test_python_3_9_syntax():
    for p in SOURCES:
        ast.parse(open(p, encoding="utf-8").read(), filename=p, feature_version=(3, 9))


def test_bundled_rules_json_is_the_repos():
    repo = os.path.join(REPO, "rules", "rules.json")
    if not os.path.exists(repo):
        pytest.skip("not in the repo")
    assert open(repo, "rb").read() == open(os.path.join(PKG, "rules.json"), "rb").read(), "run: node scripts/export-rules.mjs"


def test_options():
    # the console settings belong to the separate xdefend-console plug-in: on the guard they are refused, never dropped
    with pytest.raises(ValueError, match="belong to the console plug-in"):
        create_guard(console_url="https://console.invalid")
    with pytest.raises(ValueError, match="reporter must be"):
        create_guard(reporter=object())
    with pytest.raises(TypeError, match="unknown option"):
        create_guard(mood="block")
    with pytest.raises(ValueError, match="belong to the console plug-in"):
        create_decoy_guard(report_url="https://console.invalid")
    with pytest.raises(ValueError, match="reporter must be"):
        create_decoy_guard(reporter=object())
    g = create_guard()
    assert g.mode() == "observe" and g.local is True
    assert create_guard(mode="block", allow_block=False).mode() == "observe"
    assert create_guard(mode="block").decide({"method": "GET", "url": "/.env", "headers": {}, "ip": "203.0.113.7"})["respond"]["status"] == 403
    errors = []
    g = create_guard(mode="block", on_error=errors.append, decoys=type("D", (), {"inspect": lambda self, i: 1 / 0})())
    assert g.decide({"method": "GET", "url": "/", "headers": {}, "ip": "203.0.113.7"}) == {"respond": None, "rule": None}
    assert len(errors) == 1


def test_decide_never_raises_on_odd_input():
    g = create_guard(mode="block", hints=False)
    for info in [{}, {"url": None}, {"url": 5, "headers": None}, {"url": "/x", "headers": {"authorization": ["Bearer a", "b"]}}, {"url": "/x", "body": b"\x00\xff"},
                 {"url": "/x", "body": {"a": float("nan"), "b": [1e21, -0.0, 1e-7]}}, {"url": "/" + "\ud800" * 3}]:
        d = g.decide(info)
        assert set(d) == {"respond", "rule"}


def test_hint_once_per_process(capsys):
    guard_mod._reset_hint_for_tests()
    g = create_guard()
    g.decide({"method": "GET", "url": "/", "headers": {}, "ip": "203.0.113.5"})
    assert capsys.readouterr().err == ""
    g.decide({"method": "GET", "url": "/.env?q=<script>", "headers": {"user-agent": "evil"}, "ip": "192.0.2.77"})
    create_guard(mode="block").decide({"method": "GET", "url": "/.git/config", "headers": {}, "ip": "192.0.2.78"})
    err = capsys.readouterr().err.strip().splitlines()
    assert len(err) == 1
    assert err[0].startswith("[xdefend] recorded a match and let the request through (rule probe.secret-file, observe mode)")
    assert "XShield from xtarwall.com" in err[0] and "hints=False" in err[0]
    for bad in ["/.env", "script", "192.0.2.77", "evil"]:
        assert bad not in err[0]


def test_hints_false_never_logs_and_keeps_the_line(capsys):
    guard_mod._reset_hint_for_tests()
    create_guard(hints=False, mode="block").decide({"method": "GET", "url": "/.env", "headers": {}, "ip": "192.0.2.1"})
    assert capsys.readouterr().err == ""
    create_guard(mode="block").decide({"method": "GET", "url": "/.env", "headers": {}, "ip": "192.0.2.2"})
    assert capsys.readouterr().err.startswith("[xdefend] blocked a request with 403 (rule probe.secret-file, block mode)")
    guard_mod._reset_hint_for_tests()
    real = sys.stderr
    sys.stderr = None
    try:
        assert create_guard(mode="block").decide({"method": "GET", "url": "/.env", "headers": {}, "ip": "192.0.2.3"})["respond"]["status"] == 403
    finally:
        sys.stderr = real


def test_no_rule_backtracks_badly_on_50kb_inputs():
    import time
    from xdefend import RULES, match_rules, request_context
    shapes = ["<a" * 25000, "<a " + "x" * 50000, "' or " * 10000, "union select " * 4000, "../" * 17000, "%c0%ae" * 8000, "http://" * 7000,
              "http://1 " * 5500, "//" * 25000, "a" * 50000, " " * 50000, '"amount": ' + " " * 50000, "http:" * 10000, "http:a" * 8000,
              "http://a@" * 5500, '<a "' * 12500, "<a =" * 12500, "<a/on" * 10000, "<a onabc" * 6000, "bearer " * 7000, "<a ==" * 10000,
              '<a/="' * 10000, "\\" * 50000, "http://\\x" * 5000, "\\u00" * 10000, "' or " * 8000, "'" + " " * 50000]
    for s in shapes:
        t0 = time.process_time()
        match_rules(request_context({"method": "POST", "url": "/x?q=" + s.replace("%", "%25").replace("&", "%26").replace("#", "%23"),
                                     "headers": {"user-agent": s, "authorization": "Bearer " + s}, "body": s}, inspect_body=True, max_body=65536))
        ms = (time.process_time() - t0) * 1000
        assert ms < 1500, "%r... took %.0f ms of CPU" % (s[:12], ms)
