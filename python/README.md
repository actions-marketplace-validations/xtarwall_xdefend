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
