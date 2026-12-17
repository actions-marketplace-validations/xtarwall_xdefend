# XDefend for PHP

The XDefend in-app request guard for PHP 8.1+, with the same decisions as the JavaScript guard (`conformance/cases.json`,
100%). No dependencies, no network code: every request is checked in your own PHP process and nothing leaves it.

- **observe** (the default): a match lets the request through and is recorded.
- **block**: a match is answered 403; a source that keeps matching gets 429; a decoy toucher gets 403 for `blockSeconds`;
  a body past `maxRead` gets 413, an unknown `Content-Encoding` 415.
- Decoy routes (404), canary keys (401) and honey records (`DecoyGuard::recordRead`).

## Turn it on

**Any PHP app, zero code change (WordPress, legacy apps, any front controller).** One php.ini, `.user.ini` or FPM pool line:

```ini
auto_prepend_file = /path/to/vendor/xtarwall/xdefend/php/prepend.php
```

Options come from the environment (`XDEFEND_MODE=block`, `XDEFEND_DISABLE=rule.a,rule.b`, `XDEFEND_HINTS=0`,
`XDEFEND_PROXY_HOPS=1`, `XDEFEND_MAX_READ`, `XDEFEND_MAX_UPLOAD`; under FPM set them with `env[XDEFEND_MODE] = block` in the pool).
Tested: `tests/PhpParserTest.php` starts `php -d auto_prepend_file=php/prepend.php -S …` with an app that holds no XDefend code.

**Or the first line of `index.php`:**

```php
require __DIR__ . '/vendor/autoload.php';          // or require 'path/to/xdefend/php/src/autoload.php';
\XDefend\Globals::guard(['mode' => 'block']);      // answers 403 / 429 / 413 / 415 / 404 / 401 itself, then exit
```

**PSR-15 (Slim, Mezzio, any PSR-15 pipeline).** Needs `psr/http-server-middleware`:

```php
$f = new \Nyholm\Psr7\Factory\Psr17Factory();     // any PSR-17 factory
$app->add(new \XDefend\Psr15\Middleware(\XDefend\XDefend::create(['mode' => 'block']), $f, $f));
```

**Laravel.** Bind the guard and prepend the middleware:

```php
// a service provider
$this->app->singleton(\XDefend\XDefend::class, fn () => \XDefend\XDefend::create(['mode' => 'block']));
// bootstrap/app.php (Laravel 11+); Laravel 10: app/Http/Kernel.php $middleware
->withMiddleware(fn ($m) => $m->prepend(\XDefend\Laravel\Middleware::class))
```

**Symfony.** A `kernel.request` subscriber at priority 256 (before the router and the firewall):

```yaml
# config/services.yaml
XDefend\XDefend:
    factory: ['XDefend\XDefend', 'create']
    arguments: [{ mode: block }]
XDefend\Symfony\RequestSubscriber: ~   # autoconfigure tags it kernel.event_subscriber
```

**Core, for anything else:** `\XDefend\XDefend::create($options)->decide($info)` with
`$info = ['method' => …, 'url' => raw path?query, 'headers' => [lower-case name => value], 'ip' => …, 'body' => string or parsed]`
returns `['respond' => null | ['status', 'text', 'headers'?], 'rule' => null | id]`.

Options (as in JS, camelCase): `mode`, `allowBlock`, `disable`, `decoys` (a `DecoyGuard`), `blockSeconds`, `rateLimit`
(`['matches', 'perSeconds', 'holdSeconds']` or `false`), `inspectBody`, `maxBody`, `maxRead` (102,400), `maxUpload`
(25 MB), `ipOf`, `proxyHops`, `maxSources`, `hints`, `now`, `onError`.

### What is tested and what is not

| Entry point | Tested how |
|---|---|
| `XDefend::decide` | `conformance/cases.json`, every request, sequence and vector |
| `Globals::guard` + `prepend.php` | `conformance/http-cases.json` over raw sockets into `php -S` (PHP's real parser), plus the PHP-parser tests |
| PSR-15 `Middleware` | nyholm/psr7 requests through `process()` |
| Symfony `RequestSubscriber` | a real `HttpKernel` + `EventDispatcher` handling `Request::create(...)` |
| Laravel `Middleware` | `Illuminate\Http\Request` objects through `handle()` (illuminate/http); a full Laravel app kernel is not booted in CI |

Not tested, so a **sketch**: Laravel Octane, RoadRunner, Swoole, FrankenPHP worker mode (no superglobals; the PSR-15 or
Symfony/Laravel adapters are the route there).

**Rate limits and decoy blocks hold per process.** Under PHP-FPM or mod_php every request starts with fresh state, so
the 429 hold and the decoy block of a source do not carry to the next request (the 403 for a matching request does).
They hold in long-running servers. A shared store (APCu / Redis) is a follow-up.

## How it reads the body

The one rule: the guard inspects exactly what your app will read. Verified under `php -S` (PHP 8.5; the CI runs 8.1 and
the latest release) and held by `tests/PhpParserTest.php`:

- `application/x-www-form-urlencoded` and `multipart/form-data` POST bodies are parsed by PHP's SAPI into `$_POST` and
  `$_FILES` **before any PHP code runs**. For multipart, `php://input` is then empty; for urlencoded it still holds the
  raw bytes (re-readable).
- So the guard reads: the raw `php://input` (urlencoded, JSON, text, any type; at most `maxRead` bytes) **and** what PHP's
  parser produced: every `$_POST` key path and leaf (nested `a[b][c]`, `.` and space mangled to `_`, the last duplicate
  wins, `max_input_vars` truncation), as the nested values, the flat key paths, and a Latin-1 reading of any leaf that is
  not UTF-8 (`%A0`); and every `$_FILES` entry's name, type and `full_path`, plus the content of text-like files (text
  type, first 4 KB that look like text or JSON, or a name that is "", "." or "..") up to `maxRead` in all. Real binary
  uploads are never inspected nor size-limited. `$_POST` past `maxRead` bytes in all is `body.too-large` (413 in block).
- PHP never decodes a part's `Content-Transfer-Encoding`, ignores `filename*` (such a part is a field in `$_POST`), splits
  at a delimiter after a bare LF, skips a preamble and drops the content of a `filename=""` part. The guard reads the
  same `$_POST` / `$_FILES`, so none of these is a differential in a PHP app; `tests/http-cases-php.json` lists each
  http-case whose PHP answer differs from the shared policy, with what PHP hands the app (`appReads`) and the proof test.
- Raw multipart bytes that do reach PHP code (PUT / PATCH, `enable_post_data_reading=Off`, a PSR-7 stream) are read by
  the strict scanner of the other ports: anything frameworks may read two ways is `body.uninspectable`.
- JSON bodies (Laravel and Symfony read `php://input`): parsed (objects kept apart from arrays), and the first value when
  bytes follow it. A declared charset adds a view; UTF-16/32 bodies are read too.
- `Content-Encoding: gzip` / `deflate` is inflated (at most `maxRead`); PHP itself never inflates, so `$_POST` is always
  inspected as the SAPI parsed it. Any other encoding is `body.encoding` (415 in block mode).

Regexes run on PHP's PCRE (a backtracking engine) in the portable dialect, with `\b` rewritten to the ASCII boundary
(PHP's `u` flag makes `\b` Unicode-aware). A PCRE error (backtrack or JIT limit) is never a silent "no match": the
request is answered as `body.uninspectable`.

## Tests

`php tests/run.php` (no Composer needed for the core, the HTTP and the parser tests). `composer update` adds the PSR-15,
Symfony and Laravel tests. `resources/rules.json` is written by `node scripts/export-rules.mjs`; `resources/idna.txt` is
the JVM port's table (from `go/idna_table.go`), checked byte for byte in CI.

## Publishing (not done)

Packagist reads a `composer.json` at the **root** of a repository, and this package lives in `php/`. Publishing needs
either a split read-only repository (for example `xtarwall/xdefend-php`, filled by a subtree-split workflow) registered on
Packagist, or a root `composer.json` (which would also make the npm/Python/Go files part of the Composer download).
