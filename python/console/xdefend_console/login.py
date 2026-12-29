"""`xdefend login` (python -m xdefend_console login): link this terminal's sign-in approval to the Xtarwall console account with the device flow,
storing nothing on this machine
(RFC 8628 style). The same contract, words and exit codes as the JS console's login.js and `xwatch login`.

  1. POST <console>/api/leads/device/start with {"product": "xdefend"} and nothing else: no email, no git config, no host
     name, no user name, no MAC address. Nothing about this machine is read or sent.
  2. Print the sign-in page, always <console>/auth/device (the console's verification_uri is ignored), and the short
     code. Never a link that carries the code.
  3. POST <console>/api/leads/device/poll with {"device_code": ...} every `interval` seconds (5 more after each
     slow_down) until the console says approved, the code expires or is unknown.
  4. Print the console's notice and Privacy Policy link. Nothing is written to disk.

The console is https://console.xtarwall.com unless XDEFEND_CONSOLE_URL says otherwise (https only; plain http just for
localhost, 127.0.0.1 or [::1]). Exit codes: 0 signed in, 1 not signed in (not open yet, expired, unknown code, too many
tries), 2 error, off-line or bad arguments. Standard library only."""
import http.client
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request

LOGIN_USAGE = "usage: xdefend login   (python -m xdefend_console login: links this terminal's sign-in approval to the console account in the browser; stores nothing on this machine; sends only the product name)"
DEFAULT_CONSOLE_URL = "https://console.xtarwall.com"
DEFAULT_PRIVACY = "https://xtarwall.com/privacy/"
PRODUCT, NAME, CMD, ENV = "xdefend", "XDefend", "xdefend login", "XDEFEND_CONSOLE_URL"
USER_CODE_RE = re.compile(r"\A[A-Z]{4}-[A-Z]{4}\Z")
DEVICE_CODE_RE = re.compile(r"\A[A-Za-z0-9_-]{20,128}\Z")
_CTRL = re.compile("[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]")
REQUEST_TIMEOUT_S = 15
MAX_BODY = 64 * 1024
USER_AGENT = "xtarwall-login/1"  # one fixed user-agent in every port: never the interpreter or its version
_SAFE = "/%:@!$&'()*+,;=~"


def clean(v, n=200):
    return _CTRL.sub("", v)[:n] if isinstance(v, str) else ""


def console_origin(env):
    raw = env.get(ENV) or DEFAULT_CONSOLE_URL
    try:
        u = urllib.parse.urlsplit(raw)
        host, port = u.hostname, u.port
    except ValueError:
        return None
    if not host or u.username or u.password or "@" in u.netloc:
        return None
    loop = host in ("localhost", "127.0.0.1", "::1")
    if u.scheme != "https" and not (u.scheme == "http" and loop):
        return None
    h = "[%s]" % host if ":" in host else host
    return "%s://%s%s" % (u.scheme, h, ":%d" % port if port else "")


def _privacy(v):
    # rebuilt from its parts with the same normalisation as the JS URL parser (lower-case host, percent-encoded path)
    if isinstance(v, str):
        try:
            u = urllib.parse.urlsplit(clean(v, 300).strip())
            host, port = u.hostname, u.port
            if u.scheme == "https" and host and "@" not in u.netloc:
                host = host.encode("idna").decode("ascii")
                link = "https://%s%s%s%s%s" % (
                    "[%s]" % host if ":" in host else host,
                    ":%d" % port if port and port != 443 else "",
                    urllib.parse.quote(u.path or "/", safe=_SAFE),
                    "?" + urllib.parse.quote(u.query, safe=_SAFE + "?") if u.query else "",
                    "#" + urllib.parse.quote(u.fragment, safe=_SAFE + "?#") if u.fragment else "")
                return clean(link, 300)
        except (ValueError, UnicodeError):
            pass
    return DEFAULT_PRIVACY


def _notice(body):
    n = clean(body.get("notice"), 300)
    return "%sPrivacy Policy: %s\n" % (n + " " if n else "", _privacy(body.get("privacy")))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def _num(v, lo, hi, d):
    return min(hi, max(lo, int(v))) if isinstance(v, (int, float)) and not isinstance(v, bool) and v == v and abs(v) != float("inf") else d


def run_login(args, env, stdout, stderr, sleep=time.sleep, now=time.monotonic, opener=None):
    if list(args) in (["--help"], ["-h"]):
        stdout(LOGIN_USAGE + "\n")
        return 0
    if args:
        stderr("%s: takes no arguments. %s\n" % (CMD, LOGIN_USAGE))
        return 2
    origin = console_origin(env)
    if not origin:
        stderr("%s: %s must be an https:// URL (plain http only for localhost, 127.0.0.1 or [::1]) with no user name. Nothing was sent.\n" % (CMD, ENV))
        return 2
    # ProxyHandler({}): no proxy from the environment or system settings, the same as the JS ports
    op = opener or urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)

    def post(path, body):
        req = urllib.request.Request(origin + path, data=json.dumps(body).encode(), method="POST", headers={"content-type": "application/json", "accept": "application/json", "user-agent": USER_AGENT})
        try:
            with op.open(req, timeout=REQUEST_TIMEOUT_S) as r:
                st, raw = r.status, r.read(MAX_BODY)
        except urllib.error.HTTPError as e:
            st, raw = e.code, e.read(MAX_BODY)
        try:
            b = json.loads(raw)
        except (ValueError, RecursionError):
            b = None
        return st, b if isinstance(b, dict) else {}

    def offline():
        stderr("%s: could not reach %s (off-line?). Nothing was stored. Try again when you are online.\n" % (CMD, origin))
        return 2

    def not_open():
        stderr("%s: sign-in from the terminal is not open yet on %s. Nothing was stored.\n" % (CMD, origin))
        return 1

    def expired():
        stderr("%s: the code expired before it was approved. Run `%s` again. Nothing was stored.\n" % (CMD, CMD))
        return 1

    try:
        st, b = post("/api/leads/device/start", {"product": PRODUCT})
    except (OSError, ValueError, http.client.HTTPException):
        return offline()
    # 404 = DH_LEADS off; 401 / 403 / 405 = a console build without these routes: not open yet either
    if st in (401, 403, 404, 405):
        return not_open()
    if st == 429:
        stderr("%s: too many sign-in attempts from this network. Try again in an hour. Nothing was stored.\n" % CMD)
        return 1
    dc, uc = b.get("device_code"), b.get("user_code")
    if st != 200 or not isinstance(dc, str) or not DEVICE_CODE_RE.match(dc) or not isinstance(uc, str) or not USER_CODE_RE.match(uc):
        stderr("%s: the console gave an answer this version does not understand (HTTP %d). Nothing was stored.\n" % (CMD, st))
        return 2
    interval = _num(b.get("interval"), 1, 60, 5)
    ttl = _num(b.get("expires_in"), 1, 3600, 600)
    deadline = now() + ttl
    stdout("Sign in %s to Xtarwall. Only the product name was sent; nothing about this machine.\n"
           "Open this page in your browser and sign in to the console:\n  %s\n"
           "Then type this code: %s\n"
           "The code works for %d minute(s). Never type a code someone else sent you.\n"
           "%sWaiting for you to approve in the browser (Ctrl+C to stop)...\n"
           % (NAME, origin + "/auth/device", uc, max(1, round(ttl / 60)), _notice(b)))
    misses = 0
    while True:
        sleep(interval)
        if now() >= deadline:
            return expired()
        try:
            st, r = post("/api/leads/device/poll", {"device_code": dc})
        except (OSError, ValueError, http.client.HTTPException):
            misses += 1
            if misses >= 3:
                return offline()
            continue
        s = r.get("status")
        if st == 200 and s == "approved":
            who = clean(r.get("email"), 254) or clean(r.get("login"), 100) or "your console account"
            stdout("Approved: %s is now linked to %s in the console. Nothing was stored on this machine.\n%s" % (who, NAME, _notice(r)))
            return 0
        if st == 200 and s == "pending":
            misses = 0
            continue
        if st == 429 or (st == 200 and s == "slow_down"):
            misses = 0
            interval = min(60, interval + 5)
            continue
        if st == 410:
            return expired()
        if st == 404:
            if s == "unknown":
                stderr("%s: this code is no longer valid (already used, expired or unknown). Run `%s` again. Nothing was stored.\n" % (CMD, CMD))
                return 1
            return not_open()
        if st >= 500:
            misses += 1
            if misses >= 3:
                stderr("%s: the console is not answering right now (HTTP %d). Try again later. Nothing was stored.\n" % (CMD, st))
                return 2
            continue
        stderr("%s: the console gave an answer this version does not understand (HTTP %d). Nothing was stored.\n" % (CMD, st))
        return 2
