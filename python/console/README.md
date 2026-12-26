# XDefend console plug-in for Python (xdefend-console)

The optional console plug-in for [XDefend for Python (`xdefend`)](https://pypi.org/project/xdefend/). It is **the only
part of XDefend for Python that talks to the network**: it signs and sends the guard's events, decoy touches and slam
events to your Xtarwall console, pulls the console's signed answers, and hands the guard only the answers whose
signature verifies. A port of `@xtarwall/xdefend-console` (`console/console.js`): the same endpoints, fields, headers,
bounds and retries. Pure Python 3.9+, standard library only. Licence: Apache-2.0.

```sh
pip install xdefend xdefend-console
```

`xdefend-console` needs `xdefend>=0.1.10`. **Publish order:** bump and publish the core `xdefend` 0.1.10 first, then
`xdefend-console` 0.1.0 (published the other way round, `pip install xdefend-console` cannot resolve its dependency).

```python
from xdefend import create_guard, create_decoy_guard
from xdefend_console import create_console_reporter, create_decoy_reporter

decoys = create_decoy_guard(routes=[{"decoyId": "<decoy id>", "path": "/admin-old"}], reporter=create_decoy_reporter(
    report_url="https://<your console>/...", org_id="<org uuid>", trip_key="<trip key>"))
guard = create_guard(mode="observe", trap={"slam": True}, decoys=decoys, reporter=create_console_reporter(
    console_url="https://<your console>", org_id="<org uuid>", trip_key="<base64url, server-side only>"))
```

Pass the decoy guard to `create_guard(decoys=...)`: its routes are checked only there, and a decoy touch reaches
`report_url` only from a guard that also has a console reporter (as in JavaScript).

- `console_url` / `report_url` must be `https://` (plain `http://` only for `localhost`, `127.0.0.1`, `[::1]`); no user
  name or password in the URL. `org_id` is a UUID; `trip_key` at least 32 bytes (base64url). One reporter per guard.
- **Events** to `<console_url>/api/defend/event` (rule id, `observed`/`blocked`, count, method, path without query, IP,
  ASN, country, user agent, time), at most one per rule and source every `coalesce_ms` (5 s) with a count (the source
  is the guard's source key: an IPv6 address by its /64, IPv4-mapped IPv6 as IPv4; at most 5,000 sources waiting, at
  most 312 of them from one IPv4 /24 or IPv6 /48); **pulls** to
  `/api/defend/pull` every `pull_seconds` (30; 0 = never); **trap events** (`rule_slammed`, `slam_blocked`) to
  `/api/defend/trap`, at most 256 waiting, 3 retries with the same event id; **decoy touches** to `report_url`, signed
  with the trip key in `x-xtarwall-signature`, at most 4 retries within about 20 s, at most 100 waiting to retry and
  256 outstanding (queued + in flight + retrying); past that a touch is dropped (`on_error`). Every source string is cut
  before it is sent: ip 64, country 8, user agent 512, method 16, path 512 characters.
- **Answers** apply only when `x-xtarwall-defend-signature` verifies (HMAC-SHA256 over the exact body, within 5 minutes,
  key `HMAC-SHA256(trip key, "dh-defend-v1")`), the body is at most 1 MB, it names your org and its signed time is not
  older than the newest answer already applied (a replayed or reordered older answer never rolls the guard back).
- It never sits in the request path: work goes to a background sender (started on first use and again after a fork),
  and a forked child (gunicorn / uwsgi preload) starts with fresh locks and empty queues,
  every call has one deadline for the whole call, reading the answer included, as `AbortSignal.timeout` in JS
  (`timeout_ms`, 3 s; decoy 5 s; only a hung DNS lookup is left to the system resolver), at most `max_in_flight` (16) run at once, a `429`/`5xx`/
  unreachable console is retried at most 3 times then dropped (`on_error`). No environment proxy; redirects are not
  followed. `transport=` takes your own `(url, headers, body, timeout_s) -> (status, headers, body)` (tests use a fake).

Tests: `python -m pytest` in `python/` runs them with the guard (`tests/test_console.py`, a fake console that checks
every signature, plus one loopback server for the real timeout).
