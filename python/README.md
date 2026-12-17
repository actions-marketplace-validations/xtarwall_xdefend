# XDefend for Python

An in-app request guard: every request is checked inside your own process, and nothing ever leaves it. Observe or
block (403, 429 for a source that keeps matching), plus decoy routes, canary keys and honey records. Pure Python 3.9+,
no dependencies, no network code. The same rules and answers as the JavaScript package (`@xtarwall/xdefend`), proven
on a shared conformance suite.

```python
from xdefend import create_guard
guard = create_guard(mode="observe")        # "block" answers matches with 403

app = guard.asgi(app)                       # FastAPI, Starlette, any ASGI app
app.wsgi_app = guard.wsgi(app.wsgi_app)     # Flask, any WSGI app
# Django: MIDDLEWARE = ["xdefend.django.XDefendMiddleware", ...]; options in settings.XDEFEND = {"mode": "block"}

decision = guard.decide({"method": "GET", "url": "/.env?x=1", "headers": {}, "ip": "203.0.113.5"})
# {"respond": None or {"status": 403, "text": "Forbidden"}, "rule": "probe.secret-file" or None}
```

Full guide: https://github.com/xtarwall/xdefend#python

## What the adapters read, and where Python differs from the JS guard

- **Threads.** One guard (and one decoy guard) is safe to share between threads: threaded WSGI servers (gunicorn
  gthread, waitress, mod_wsgi), Django under ASGI, free-threaded Python. The rate-limit and block tables sit behind one
  lock, held only for the table work. Once a rule has matched in block mode the answer is 403 even if that bookkeeping
  fails (`on_error` is told).
- **Bodies.** As an Express app's `express.json()` and `express.urlencoded()` would hand them to the JS guard: a JSON body
  (`application/json`, or a `+json` type; never `application/jsonp`) or a urlencoded form, with or without a
  content-length, up to 102,400 bytes (`guard.bodyReadCap` in rules.json). A whole body that parses is inspected as the
  parsed object (so whitespace padding cannot push a field past `max_body`); a form becomes a flat dict, a repeated key
  a list (Node's `querystring`). A longer body, or one that does not parse, is inspected as its raw text. Your app
  always gets every byte, unchanged.
  - WSGI: a body without a content-length is read only when the server sets `wsgi.input_terminated` (gunicorn and
    waitress do for chunked bodies). Without it PEP 3333 gives the app no body either, so there is nothing to inspect.
  - Charsets: a JSON body is read as `json.loads(bytes)` reads it (UTF-8, UTF-16 or UTF-32 from a BOM or the null-byte
    pattern), and a declared `charset` must give the same text; a form is read with its declared charset. A body the
    guard cannot read the way your app would (a charset that reads two ways, an unknown charset, bytes that do not
    decode, a high-byte `%XX` escape under a non-UTF-8 form charset) matches the Python-only rule `body.uninspectable`:
    403 in block mode, reported in observe mode. Turn it off with `disable=["body.uninspectable"]`.
  - Django: the middleware reads `request.body` (JSON and urlencoded only, never multipart). Over
    `DATA_UPLOAD_MAX_MEMORY_SIZE` Django refuses the body for your view as well, and the guard skips it.
- **ip_of.** A raising `ip_of` is reported to `on_error` and the request is still checked, without an IP (no
  rate-limit for it), as in JS.
- **proxy_hops.** Set it to the number of proxies in front of the app, and to 0 when the server already rewrites the
  client address from X-Forwarded-For (uvicorn `--proxy-headers`, on by default for 127.0.0.1; gunicorn
  `forwarded_allow_ips`; werkzeug `ProxyFix`), or the header is read twice.
- **Repeated headers.** ASGI: as Node joins them (the first value only for authorization, user-agent, content-type and
  the other single-value headers; cookie joined with `; `; set-cookie a list; anything else joined with `, `). WSGI:
  the server has already merged them.
- **Options** are read as JavaScript's `Number()` reads them (`"0x10"` is 16, `""` is 0, a non-number gives the
  default). One difference: `None` means "not given" (the default), where JS `null` is 0.
- **Host names.** The URL host parser (UTS 46) is a close port of Node's: every code point a host drops
  (`constants.hostIgnored`) is dropped, and every metadata address is caught. It accepts a few non-English labels
  Node rejects (bidi and joiner checks), which can only block more, never less.
