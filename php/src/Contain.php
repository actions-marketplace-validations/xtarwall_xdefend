<?php

declare(strict_types=1);

namespace XDefend;

/**
 * CONTAIN (opt-in, OFF by default): ported from guard.js / python/xdefend/contain.py / ruby contain.rb (the same rules).
 *
 * Nothing here runs unless the app sets 'contain' => true AND its OWN 'mode' => 'block' (allowBlock not false) AND
 * supplies the hook under 'trap'. The guard only CALLS the app's own hooks; it never ends a session, rotates a key or
 * switches anything off itself. No network code and no dependency.
 *
 *   onEvict(array $identity, array $ctx)   identity = your identify($request) -> ['userId' =>, 'sessionId' =>]
 *   onRotate(string $keyRef, array $ctx)   keyRef = trap keys[canary decoy id] (your own reference, never the canary)
 *   onIsolate(string $component, array $ctx) component = trap components[decoy id] (a route also needs isolateOnRoute)
 *   ctx = ['reason', 'decoyId', 'source', 'method', 'path' (no query), 'at']; path at most 512 characters, source 64,
 *   method 16, decoyId 256. The identity is passed WHOLE (never cut short); a userId / sessionId over
 *   IDENTITY_MAX_BYTES bytes is refused (no identity: nothing evicted or isolated) and reported to onError.
 *
 * PHP runs one request at a time per worker and has no threads, so hooks run AFTER the response: on
 * fastcgi_finish_request() (PHP-FPM) / litespeed_finish_request() in a shutdown function, Laravel's terminate() or
 * Symfony's kernel.terminate, in the order rotate -> isolate -> evict, each in its own try/catch (a throw goes to
 * onError, never to the visitor). A stalled hook holds the hooks after it AND the worker: give each hook its own short
 * timeout. Under a long-running runtime (RoadRunner, Swoole, FrankenPHP worker mode) a shutdown function runs only when
 * the worker exits: call $guard->runContain() after each response there (the Laravel / Symfony adapters do it).
 *
 * Dedupe (per hook and key, dedupeSeconds), the per-hook per-minute cap and "a key reference is rotated at most once"
 * live in the guard object, which PHP-FPM / mod_php build afresh per request: with the APCu shared store
 * ('sharedState' => ['backend' => 'apcu'], APCu 5.1.22 or later, apc.use_request_time=0) they hold across requests;
 * without it they hold per request only (told once to onError; see the tarpit and allowUnshared below). The
 * after-response runner is registered ONCE PER PROCESS (a static flag): it runs every guard that still has hook calls
 * waiting (a guard is listed only while it has some), so a guard built per request in Octane / RoadRunner never adds
 * a shutdown function per request (0.1.10 item 4).
 *
 * The tarpit: one bounded usleep per tarpitted answer (a decoy route's 404, an already-blocked source's 403). Every
 * wait occupies a PHP worker, and a cap per process caps nothing under FPM, so the wait count and the one-wait-per-
 * source rule go through the APCu shared store: at most 1 waits at once across the pool unless you set maxConcurrent,
 * at most ONE waiting request per source (keyed as the guard keys a source: an IPv6 address by its /64, IPv4-mapped
 * IPv6 as IPv4). A wait tries at most PROBES pool slots. Without APCu: under PHP-FPM / mod_php / CGI / LiteSpeed (many
 * processes) the tarpit is OFF, even with maxConcurrent (a cap per process caps nothing there); in a single long-running
 * process there is no wait unless you set maxConcurrent (then it caps that process). Never under `php -S` (one request
 * at a time). No free slot = no wait (fail open).
 *
 * Without APCu under PHP-FPM / mod_php / CGI / LiteSpeed, onRotate and onIsolate are NOT called (rotate-once and the
 * caps cannot hold there, so a leaked canary sent in a loop would rotate your real key on every request) unless the app
 * sets trap 'allowUnshared' => true; onEvict still runs. Told once to onError.
 */
final class Contain
{
    public const SEEN_MAX = 10000;          // per hook: the in-process dedupe table never grows past this
    public const IDENTITY_MAX_BYTES = 4096; // a userId / sessionId longer than this (bytes) is refused, never cut short
    public const PENDING_MAX = 256;         // hook calls waiting for the after-response run (a long-running worker)
    public const ROTATING_TTL = 600;        // seconds an in-flight call holds its key (across the pool with APCu; in-process)
    public const QUEUED_TTL = 60;           // seconds a QUEUED evict / isolate holds its key across the pool; extended to
                                            // ROTATING_TTL when the hook starts (a hook that never starts frees it soon)
    public const PROBES = 8;                // tarpit pool slots tried per wait (from a random start), never maxConcurrent
    /** PHP SAPIs that run many processes, each building the guard afresh per request */
    public const MULTI_PROCESS_SAPIS = ['fpm-fcgi', 'apache2handler', 'cgi-fcgi', 'cgi', 'litespeed', 'apache2filter'];
    public const HOOKS = ['identify', 'onEvict', 'onRotate', 'onIsolate'];
    public const TRAP_KEYS = ['identify', 'onEvict', 'onRotate', 'onIsolate', 'keys', 'components', 'isolateOnRoute',
        'dedupeSeconds', 'maxPerMinute', 'tarpit', 'allowUnshared'];
    private const SNAKE = ['on_evict' => 'onEvict', 'on_rotate' => 'onRotate', 'on_isolate' => 'onIsolate',
        'isolate_on_route' => 'isolateOnRoute', 'dedupe_seconds' => 'dedupeSeconds', 'max_per_minute' => 'maxPerMinute',
        'delay_ms' => 'delayMs', 'max_concurrent' => 'maxConcurrent', 'allow_unshared' => 'allowUnshared'];

    /** for tests: replaces register_shutdown_function (called with the after-response runner) */
    public static $scheduler = null;
    /** for tests: replaces usleep (called with microseconds) */
    public static $sleeper = null;
    /** for tests: the SAPI name the tarpit checks (null = PHP_SAPI) */
    public static $sapiForTests = null;

    private array $hooks;
    private $identify;
    private array $keys;
    private array $components;
    private array $routeIsolate;
    private float $perMinute;
    private float $dedupeMs;
    private array $per = [];
    private array $rotated = [];
    private array $rotating = [];
    private array $pending = [];
    /** @var array<int, self> guards with hook calls waiting (held only while they have some), run by the one runner */
    private static array $waiting = [];
    private static bool $registered = false; // the after-response runner is registered (once per process)
    private bool $unshared = false;  // a multi-process SAPI with no APCu store
    private bool $allowUnshared = false;
    private bool $typeWarned = false;
    private int $called = 0;
    private int $deduped = 0;
    private int $dropped = 0;
    private int $failed = 0;
    private int $rearmed = 0;
    /** @var callable */
    private $onError;
    /** @var callable */
    private $now;
    private ?SharedState $store;

    /** a trap option by its camelCase or snake_case name (camel wins); null when absent */
    public static function get($o, string $camel)
    {
        if (!is_array($o)) {
            return null;
        }
        if (array_key_exists($camel, $o) && $o[$camel] !== null) {
            return $o[$camel];
        }
        $snake = array_search($camel, self::SNAKE, true);
        return $snake !== false ? ($o[$snake] ?? null) : null;
    }

    /** throws on a misconfigured trap (as every other option does) */
    public static function check($trap): void
    {
        if ($trap === null) {
            return;
        }
        if (!is_array($trap)) {
            throw new \InvalidArgumentException('xdefend: trap must be an array');
        }
        // slam / caseSensitivePaths: the console side (XDefend::setupConsole), not contain
        $known = array_merge(self::TRAP_KEYS, array_keys(self::SNAKE), ['slam', 'caseSensitivePaths', 'case_sensitive_paths']);
        $unknown = array_diff(array_keys($trap), $known);
        if ($unknown) {
            throw new \InvalidArgumentException('xdefend: unknown trap option(s): ' . implode(', ', $unknown));
        }
        foreach (self::HOOKS as $h) {
            $v = self::get($trap, $h);
            if ($v !== null && !is_callable($v)) {
                throw new \InvalidArgumentException("xdefend: trap.$h must be a function");
            }
        }
    }

    /** whether the trap asks for anything contain does (a hook or a tarpit) */
    public static function wanted($trap): bool
    {
        if (!is_array($trap)) {
            return false;
        }
        foreach (self::HOOKS as $h) {
            if (self::get($trap, $h) !== null) {
                return true;
            }
        }
        $t = self::get($trap, 'tarpit');
        return $t !== null && $t !== false;
    }

    /** the SAPI name (tests may set $sapiForTests) */
    public static function sapi(): string
    {
        return self::$sapiForTests ?? PHP_SAPI;
    }

    /** PHP-FPM, mod_php, CGI, LiteSpeed: many processes, a fresh guard per request */
    public static function multiProcess(): bool
    {
        return in_array(self::sapi(), self::MULTI_PROCESS_SAPIS, true);
    }

    /** a finite number (bools are not) clamped to [lo, hi], else the default */
    public static function clamp($v, ?float $default, float $lo, float $hi): ?float
    {
        if (!(is_int($v) || is_float($v)) || (is_float($v) && !is_finite($v))) {
            return $default;
        }
        return (float) max($lo, min($hi, $v));
    }

    /** at most $n characters of a UTF-8 string (bytes when it is not UTF-8); no mbstring */
    public static function cut(string $s, int $n): string
    {
        if (strlen($s) <= $n) {
            return $s;
        }
        if (preg_match('//u', $s) === 1 && preg_match('/^.{0,' . $n . '}/su', $s, $m) === 1) {
            return $m[0];
        }
        return substr($s, 0, $n);
    }

    /** a non-empty string (or a finite number, as text) capped at $n characters (null = whole); anything else null */
    public static function capStr($v, ?int $n): ?string
    {
        if (is_string($v) && $v !== '') {
            $s = $v;
        } elseif (is_int($v)) {
            $s = (string) $v;
        } elseif (is_float($v) && is_finite($v)) {
            $s = $v == floor($v) && abs($v) < 1e15 ? (string) (int) $v : (string) $v;
        } else {
            return null;
        }
        return $n === null ? $s : self::cut($s, $n);
    }

    /** the path of a request target: no query or fragment, printable ASCII only, at most 512 characters */
    public static function pathOf($u): string
    {
        $s = is_string($u) && $u !== '' ? $u : '/';
        if (preg_match('~^https?://~i', $s)) {
            $s = preg_match('~^https?://[^/?#]*(/[^?#]*)?~i', $s, $m) === 1 && isset($m[1]) && $m[1] !== '' ? $m[1] : '/';
        }
        $s = preg_split('/[?#]/', $s, 2)[0];
        $out = ($s[0] ?? '') === '/' ? substr((string) preg_replace('/[^!-~]/', '', $s), 0, 512) : '/';
        return $out === '' ? '/' : $out;
    }

    private static function hdr($h, string $n): string
    {
        try {
            return strtolower(trim(Rules::headerOf(is_array($h) ? $h : null, $n)));
        } catch (\Throwable $e) {
            return '';
        }
    }

    /** a header is there at all (an empty value counts) */
    public static function present($h, string $n): bool
    {
        if (!is_array($h)) {
            return false;
        }
        if (array_key_exists($n, $h)) {
            return true;
        }
        foreach ($h as $k => $_) {
            if (is_string($k) && strtolower($k) === $n) {
                return true;
            }
        }
        return false;
    }

    private static function hostOf(string $u): ?string
    {
        if (preg_match('~^(https?)://([^/?#@]*@)?([^/?#]*)~', $u, $m) !== 1 || $m[3] === '') {
            return null;
        }
        $oh = $m[3];
        if ($m[1] === 'https' && substr($oh, -4) === ':443') {
            $oh = substr($oh, 0, -4);
        } elseif ($m[1] === 'http' && substr($oh, -3) === ':80') {
            $oh = substr($oh, 0, -3);
        }
        return $oh;
    }

    /**
     * a decoy-ROUTE hit or a honey read may evict or isolate only for your own page's script calling your own origin:
     * Sec-Fetch-Site same-origin with mode cors / same-origin and dest empty; a browser without Sec-Fetch-* must send
     * an Origin whose host is the Host header. A link, an <img>, a prefetch or a form from another site never qualifies.
     */
    public static function sameOriginScript($h): bool
    {
        $site = self::hdr($h, 'sec-fetch-site');
        if ($site !== '') {
            return $site === 'same-origin' && in_array(self::hdr($h, 'sec-fetch-mode'), ['cors', 'same-origin'], true)
                && self::hdr($h, 'sec-fetch-dest') === 'empty';
        }
        $origin = self::hdr($h, 'origin');
        $host = self::hdr($h, 'host');
        if ($origin === '' || $host === '' || $origin === 'null') {
            return false;
        }
        if (preg_match('~^[a-z][a-z0-9+.-]*://([^/?#@]*@)?([^/?#]*)~', $origin, $m) !== 1 || $m[2] === '') {
            return false;
        }
        $oh = $m[2];
        $scheme = (string) strstr($origin, ':', true);
        if ($scheme === 'https' && substr($oh, -4) === ':443') {
            $oh = substr($oh, 0, -4);
        } elseif ($scheme === 'http' && substr($oh, -3) === ':80') {
            $oh = substr($oh, 0, -3);
        }
        return $oh === $host;
    }

    /** the request looks like a browser's: any Sec-Fetch-*, an Origin, Upgrade-Insecure-Requests or a foreign Referer */
    public static function browserMarked($h): bool
    {
        foreach (['sec-fetch-site', 'sec-fetch-mode', 'sec-fetch-dest', 'sec-fetch-user'] as $n) {
            if (self::hdr($h, $n) !== '') {
                return true;
            }
        }
        if (self::present($h, 'origin') || self::present($h, 'upgrade-insecure-requests')) {
            return true;
        }
        if (self::present($h, 'referer')) {
            $host = self::hdr($h, 'host');
            return $host === '' || self::hostOf(self::hdr($h, 'referer')) !== $host;
        }
        return false;
    }

    /** the evict dedupe key: SHA-256 of the length-prefixed WHOLE values (null is "-"); the same key every port uses */
    public static function identityKey(?string $sid, ?string $uid): string
    {
        $parts = array_map(static fn (?string $v): string => $v === null ? '-' : strlen($v) . ':' . $v, [$sid, $uid]);
        return hash('sha256', implode('|', $parts));
    }

    private static function table($v): array
    {
        $out = [];
        if (!is_array($v)) {
            return $out;
        }
        foreach ($v as $k => $x) {
            if (is_string($x) && $x !== '' && strlen($x) <= 1024 && preg_match('//u', $x) === 1 && strlen((string) $k) > 0) {
                $out[(string) $k] = $x;
                if (count($out) >= 1000) {
                    break;
                }
            }
        }
        return $out;
    }

    public function __construct(array $trap, callable $onError, callable $now, ?SharedState $store)
    {
        $this->onError = $onError;
        $this->now = $now;
        $this->store = $store !== null && $store->backend() === 'apcu' ? $store : null;
        // no APCu under PHP-FPM / mod_php: every request starts from nothing, so "rotate once", dedupe and the caps
        // cannot hold and a leaked canary sent in a loop would call onRotate / onIsolate on EVERY request; they are not
        // called unless the app opts in with allowUnshared (evict stays: ending a session twice is harmless)
        $this->unshared = $this->store === null && self::multiProcess();
        $this->allowUnshared = self::get($trap, 'allowUnshared') === true;
        $this->hooks = ['rotate' => self::get($trap, 'onRotate'), 'isolate' => self::get($trap, 'onIsolate'),
            'evict' => self::get($trap, 'onEvict')];
        $this->identify = self::get($trap, 'identify');
        $this->keys = self::table(self::get($trap, 'keys'));
        $this->components = self::table(self::get($trap, 'components'));
        $r = self::get($trap, 'isolateOnRoute');
        $this->routeIsolate = is_array($r) ? array_slice(array_values(array_filter($r, 'is_string')), 0, 1000) : [];
        if ($this->routeIsolate && $this->identify === null) {
            $onError(new \RuntimeException('live guard: trap.isolateOnRoute needs trap.identify (a route isolates only for a verified identity); no route will isolate'));
        }
        $this->perMinute = self::clamp(self::get($trap, 'maxPerMinute'), 30, 1, 1000);
        $this->dedupeMs = self::clamp(self::get($trap, 'dedupeSeconds'), 300, 10, 86400) * 1000;
        foreach (array_keys($this->hooks) as $k) {
            $this->per[$k] = ['seen' => [], 'winAt' => -INF, 'winN' => 0];
        }
    }

    /** a multi-process SAPI with no APCu store (the tarpit is off there and rotate / isolate need allowUnshared) */
    public function unshared(): bool
    {
        return $this->unshared;
    }

    public function hasEvict(): bool
    {
        return $this->hooks['evict'] !== null;
    }

    public function hasIdentify(): bool
    {
        return $this->identify !== null;
    }

    private function err(\Throwable $e): void
    {
        try {
            ($this->onError)($e);
        } catch (\Throwable $e2) {
            // never escapes the guard
        }
    }

    /** the APCu name of a (hook, key) entry: the key is hashed (APCu never lists identities or references) */
    private function shared(string $what, string $kind, string $key): string
    {
        return $what . ':' . $kind . ':' . $this->store->hashKey($kind . "\0" . $key);
    }

    /** dedupe + cap for one hook call, in this process and (with APCu) across requests; true = it goes ahead */
    public function take(string $kind, string $key): bool
    {
        if (($this->hooks[$kind] ?? null) === null) {
            return false;
        }
        if ($this->unshared && !$this->allowUnshared && ($kind === 'rotate' || $kind === 'isolate')) {
            $this->dropped++; // told once at start-up (XDefend::MSG_CONTAIN_PER_REQUEST)
            return false;
        }
        $t = (float) ($this->now)();
        $st = &$this->per[$kind];
        $hk = $kind . "\0" . $key;
        // this process's own hold ['owner', 'at'] lasts ROTATING_TTL at most: a call queued and never run (a long-running
        // worker that never calls runContain()) or a hook that never returns must not block its key for good
        $held = $this->rotating[$hk] ?? null;
        if (($kind === 'rotate' && isset($this->rotated[$key])) || ($held !== null && $t - $held['at'] < self::ROTATING_TTL * 1000)) {
            $this->deduped++;
            return false;
        }
        $last = $st['seen'][$key] ?? null;
        if ($last !== null && $t - $last < $this->dedupeMs) {
            $this->deduped++;
            return false;
        }
        $claims = [];
        $owner = bin2hex(random_bytes(16)); // this call's token: its in-process hold and its pool-wide claim
        if ($this->store !== null) {
            try {
                // a key reference rotated once stays rotated while APCu lives ('rotd', written only when the hook
                // returned); one in flight is claimed for a FINITE time ('rot'), so a worker killed mid-hook, an exit
                // or a runner that never ran never blocks rotation for the whole pool for good
                // the in-flight claim (every kind since W11A item 2: an evict / isolate still running in another
                // worker past dedupeSeconds is not started again either) carries this worker's owner token: done()
                // frees it only while it is still ours (a hook past ROTATING_TTL never frees the claim another worker
                // took since; 0.1.10 item 1)
                // an evict / isolate holds it only QUEUED_TTL while it waits for the after-response run (extended at
                // start: W11A-4 (b)), so one that never starts stops suppressing that key soon after dedupeSeconds
                $n = $this->shared('rot', $kind, $key);
                if ($kind === 'rotate' && $this->store->has($this->shared('rotd', $kind, $key))) {
                    $this->deduped++;
                    return false;
                }
                if (!$this->store->claim($n, $kind === 'rotate' ? self::ROTATING_TTL : self::QUEUED_TTL, $owner)) {
                    $this->deduped++;
                    if (!$this->store->has($this->shared('dd', $kind, $key))) {
                        $this->err(new \RuntimeException($this->inFlightMsg($kind)));
                    }
                    return false;
                }
                $claims[] = [$n, $owner];
                if ($kind === 'rotate' && $this->store->has($this->shared('rotd', $kind, $key))) {
                    // rotated by another worker between the check above and our claim (it writes 'rotd' BEFORE it
                    // frees 'rot'): rotate once (W11A-4 (a))
                    $this->release($claims);
                    $this->deduped++;
                    return false;
                }
                $n = $this->shared('dd', $kind, $key);
                if (!$this->store->claim($n, (int) ceil($this->dedupeMs / 1000))) {
                    $this->release($claims);
                    $this->deduped++;
                    return false;
                }
                $claims[] = $n;
                $c = $this->store->count('cap:' . $kind . ':' . (int) floor($t / 60000), 120);
                if ($c === null) {
                    SharedState::tellOnce(fn (\Throwable $e) => $this->err($e), 'xdefend: contain could not count the per-minute cap in APCu (apcu_inc failed); the cap holds per process only', $this->store);
                } elseif ($c > $this->perMinute) {
                    $this->release($claims);
                    $this->dropped++;
                    $this->err(new \RuntimeException("live guard: contain $kind cap ({$this->perMinute} a minute) reached; hook not called"));
                    return false;
                }
            } catch (\Throwable $e) {
                $this->err($e); // the shared store failed: the in-process rules below still hold
            }
        }
        if ($t - $st['winAt'] >= 60000) {
            $st['winAt'] = $t;
            $st['winN'] = 0;
        }
        if ($st['winN'] >= $this->perMinute) {
            $this->release($claims);
            $this->dropped++;
            $this->err(new \RuntimeException("live guard: contain $kind cap ({$this->perMinute} a minute) reached; hook not called"));
            return false;
        }
        $st['winN']++;
        unset($st['seen'][$key]);
        if (count($st['seen']) >= self::SEEN_MAX) {
            unset($st['seen'][array_key_first($st['seen'])]); // never array_shift: it renumbers numeric keys
        }
        $st['seen'][$key] = $t;
        $this->rotating[$hk] = ['owner' => $owner, 'at' => $t];
        $this->called++;
        if ($held !== null) {
            // stale hold: started again (W11A-4 (c), as every port's rearm); the earlier call frees only its own hold
            $this->rearmed++;
            $this->err(new \RuntimeException("live guard: a contain $kind of this " . self::what($kind) . ' has not returned after '
                . (int) round(($t - $held['at']) / 1000) . ' s; started again (the earlier call may still be queued or running)'));
        }
        return true;
    }

    private static function what(string $kind): string
    {
        return $kind === 'rotate' ? 'key reference' : ($kind === 'evict' ? 'identity' : 'component');
    }

    private function inFlightMsg(string $kind): string
    {
        return "live guard: a contain $kind of this " . self::what($kind) . ' is still in flight in another worker past dedupeSeconds; not started again (freed when that call ends, or after ' . self::ROTATING_TTL . ' s)';
    }

    /** @param array<string|array{0: string, 1: string}> $names a name, or [name, owner token] for an owned claim */
    private function release(array $names): void
    {
        foreach ($names as $n) {
            try {
                if (is_array($n)) {
                    $this->store->release($n[0], $n[1]);
                } else {
                    $this->store->release($n);
                }
            } catch (\Throwable $e) {
                $this->err($e);
            }
        }
    }

    /**
     * identify($request) on the hit request only; a throw = no identity (logged). Values are passed whole; one over
     * IDENTITY_MAX_BYTES bytes = no identity (onError told), never a cut-short id
     */
    public function identity($req): array
    {
        $r = null;
        try {
            $r = ($this->identify)($req);
        } catch (\Throwable $e) {
            $this->err($e);
            $r = null;
        }
        $uid = $sid = null;
        if (is_array($r) || is_object($r)) {
            $get = static function (string $camel, string $snake) use ($r) {
                if (is_array($r)) {
                    return $r[$camel] ?? $r[$snake] ?? null;
                }
                return $r->$camel ?? $r->$snake ?? null;
            };
            try {
                $raw = [$get('userId', 'user_id'), $get('sessionId', 'session_id')];
                $uid = self::capStr($raw[0], null);
                $sid = self::capStr($raw[1], null);
                if (!$this->typeWarned && (($raw[0] !== null && $raw[0] !== '' && $uid === null) || ($raw[1] !== null && $raw[1] !== '' && $sid === null))) {
                    $this->typeWarned = true;
                    $this->err(new \RuntimeException('live guard: trap.identify returned a userId / sessionId that is not a string or number; that value is not used'));
                }
            } catch (\Throwable $e) {
                $this->err($e);
            }
            if (($uid !== null && strlen($uid) > self::IDENTITY_MAX_BYTES) || ($sid !== null && strlen($sid) > self::IDENTITY_MAX_BYTES)) {
                $this->err(new \RuntimeException('live guard: trap.identify returned a userId / sessionId over ' . self::IDENTITY_MAX_BYTES . ' bytes; refused (no identity used, nothing evicted or isolated)'));
                $uid = $sid = null;
            }
        }
        return ['userId' => $uid, 'sessionId' => $sid];
    }

    /** queue one hook call for the after-response run (scheduled on the first call, BEFORE identify or any wait) */
    public function queue(string $kind, string $key, array $args, ?callable $then = null): void
    {
        $owner = $this->rotating[$kind . "\0" . $key]['owner'] ?? null; // the token take() gave this call
        if (count($this->pending) >= self::PENDING_MAX) {
            $this->notStarted($kind, $key, new \RuntimeException('live guard: ' . self::PENDING_MAX . " contain hook calls already waiting; $kind hook not started"), $owner);
            return;
        }
        $this->pending[] = [$kind, $key, $args, $owner, $then];
        $this->schedule();
    }

    private function schedule(): void
    {
        self::$waiting[spl_object_id($this)] = $this; // held while it has calls waiting (a collected guard would leave its claims)
        if (self::$registered) {
            return;
        }
        self::$registered = true;
        $run = static function (): void {
            self::runAll();
        };
        try {
            if (self::$scheduler !== null) {
                (self::$scheduler)($run);
            } else {
                register_shutdown_function($run);
            }
        } catch (\Throwable $e) {
            self::$registered = false;
            $this->err($e);
        }
    }

    /** the after-response runner (one per process): every guard with hook calls waiting, until none is left */
    private static function runAll(): void
    {
        $finished = false;
        while (self::$waiting) {
            if (!$finished && self::$scheduler === null) {
                $finished = true;
                // the visitor gets the answer first (PHP-FPM / LiteSpeed); nothing else here can wait on the hooks
                if (function_exists('fastcgi_finish_request')) {
                    @fastcgi_finish_request();
                } elseif (function_exists('litespeed_finish_request')) {
                    @litespeed_finish_request();
                }
            }
            $id = array_key_first(self::$waiting);
            $g = self::$waiting[$id];
            unset(self::$waiting[$id]);
            $g->run();
        }
    }

    /** for tests: forget the process-wide registration and the waiting guards */
    public static function resetForTests(): void
    {
        self::$registered = false;
        self::$waiting = [];
    }

    /** run every queued hook call now, rotate -> isolate -> evict; returns how many ran. Never throws. */
    public function run(): int
    {
        // the runner registered once per process keeps serving every guard, so a long-running worker calling run()
        // after every response (or building a guard per request) never piles up shutdown functions
        $order = ['rotate' => 0, 'isolate' => 1, 'evict' => 2];
        $n = 0;
        while ($this->pending) {
            $batch = $this->pending;
            $this->pending = [];
            usort($batch, static fn ($a, $b) => $order[$a[0]] <=> $order[$b[0]]);
            foreach ($batch as $entry) {
                [$kind, $key, $args, $owner, $then] = $entry + [3 => null, 4 => null];
                if (!$this->start($kind, $key, $owner)) {
                    continue;
                }
                $t = (float) ($this->now)();
                if (isset($this->per[$kind]['seen'][$key])) {
                    $this->per[$kind]['seen'][$key] = $t; // stamped when it starts
                }
                $ok = false;
                try {
                    ($this->hooks[$kind])(...$args);
                    $ok = true;
                } catch (\Throwable $e) {
                    $this->err($e);
                }
                $this->done($kind, $key, $ok, $owner);
                if ($ok && $then !== null) {
                    try {
                        $then(); // the hook returned: tell the owner (a response event)
                    } catch (\Throwable $e) {
                        $this->err($e);
                    }
                }
                $n++;
            }
        }
        unset(self::$waiting[spl_object_id($this)]);
        return $n;
    }

    /**
     * at hook start: the pool-wide claim becomes ROTATING_TTL from now (still ours, or taken again when gone); held by
     * another worker = not started (deduped, onError). The store failing = the hook runs (never fails open).
     */
    private function start(string $kind, string $key, ?string $owner): bool
    {
        $hk = $kind . "\0" . $key;
        $holder = $this->rotating[$hk]['owner'] ?? null;
        if ($owner !== null && (($holder !== null && $holder !== $owner) || ($kind === 'rotate' && isset($this->rotated[$key])))) {
            // superseded ONLY when another live call holds the key (re-armed past ROTATING_TTL: the newer call runs; told
            // then) or it was rotated since: never twice. Same-kind calls run in queue order (usort is stable), so an
            // older call always runs before a newer one of the same key.
            $this->deduped++;
            if ($this->store !== null) {
                $this->release([[$this->shared('rot', $kind, $key), $owner]]);
            }
            return false;
        }
        if ($owner !== null && $holder === null) {
            // the hold is gone (a re-arming call refused at a full queue dropped it, AUTO-SEC-W11A item 15): this call
            // still owns the key, so its hold is set again and it runs (never zero times)
            $this->rotating[$hk] = ['owner' => $owner, 'at' => (float) ($this->now)()];
        }
        if ($this->store === null || $owner === null) {
            return true;
        }
        $n = $this->shared('rot', $kind, $key);
        try {
            $mine = $this->store->extend($n, self::ROTATING_TTL, $owner);
            $rotd = $mine && $kind === 'rotate' && $this->store->has($this->shared('rotd', $kind, $key));
        } catch (\Throwable $e) {
            $this->err($e);
            return true;
        }
        if ($mine && !$rotd) {
            return true;
        }
        $this->deduped++;
        $this->dropHold($kind, $key, $owner);
        if ($rotd) {
            $this->release([[$n, $owner]]); // rotated by another worker while this one waited: rotate once
        } else {
            $this->err(new \RuntimeException($this->inFlightMsg($kind)));
        }
        return false;
    }

    /** frees this process's hold of (kind, key) only while it is still the hold of the call with $owner */
    private function dropHold(string $kind, string $key, ?string $owner): void
    {
        $hk = $kind . "\0" . $key;
        if (isset($this->rotating[$hk]) && $this->rotating[$hk]['owner'] === $owner) {
            unset($this->rotating[$hk]);
        }
    }

    public function notStarted(string $kind, string $key, \Throwable $e, ?string $owner = null): void
    {
        unset($this->per[$kind]['seen'][$key]);
        if ($this->store !== null) {
            $this->release([$this->shared('dd', $kind, $key)]);
        }
        $this->done($kind, $key, false, $owner ?? ($this->rotating[$kind . "\0" . $key]['owner'] ?? null));
        $this->err($e);
    }

    private function done(string $kind, string $key, bool $ok, ?string $owner): void
    {
        $this->dropHold($kind, $key, $owner); // only this call's own hold: a call started again since keeps its own
        if ($kind === 'rotate' && $ok) {
            $this->rotated[$key] = true;
        }
        if ($this->store !== null && $owner !== null) {
            if ($kind === 'rotate' && $ok) {
                // 'rotd' FIRST, then 'rot' is freed: no gap in which another worker sees neither (W11A-4 (a))
                try {
                    $this->store->claim($this->shared('rotd', $kind, $key), 0);
                } catch (\Throwable $e) {
                    $this->err($e);
                }
            }
            // done: a failed call may run again. Only OUR claim is freed: past ROTATING_TTL another worker may hold it
            // now; a token with no matching entry (gone, or the store failed when it was taken) is a no-op release
            $this->release([[$this->shared('rot', $kind, $key), $owner]]);
        }
        if (!$ok) {
            $this->failed++;
        }
    }

    /**
     * CONTAIN, on a high-confidence signal only: the request that ITSELF hit a decoy route, presented a canary key, or
     * read a honey record. A canary always rotates; it isolates or evicts only for a same-origin script request, or a
     * request with no browser marks that carries no ambient browser credentials (no Cookie, not HTTP Basic). A route
     * hit or a honey read acts only on a same-origin script request carrying a verified identity.
     */
    public function containFor(string $reason, array $info, $source, string $decoyId, string $kind, $req, bool $basic = false, ?callable $told = null): void
    {
        // $told($taken) -> the callable run once that hook SUCCEEDED (a response event); null = nobody told
        $then = static fn (string $taken): ?callable => $told !== null ? $told($taken) : null;
        $t = (float) ($this->now)();
        $ctx = ['reason' => $reason, 'decoyId' => self::cut($decoyId, 256), 'source' => self::capStr($source, 64),
            'method' => self::capStr($info['method'] ?? null, 16), 'path' => self::pathOf($info['url'] ?? null),
            'at' => $t == floor($t) && abs($t) < 1e15 ? (int) $t : $t];
        $canary = $kind === 'canary';
        if ($canary) {
            $ref = $this->keys[$decoyId] ?? null;
            // queued (and the after-response run registered) BEFORE identify runs app code: a throw, exit or fatal
            // there never skips the rotate or leaves its key marked rotating (REVIEW-AUTO-XD026 item 2)
            if ($ref !== null && $this->take('rotate', $ref)) {
                $this->queue('rotate', $ref, [$ref, $ctx], $then('key_rotate'));
            }
        }
        $h = $info['headers'] ?? null;
        if (!(self::sameOriginScript($h) || ($canary && !$basic && !self::present($h, 'cookie') && !self::browserMarked($h)))) {
            return;
        }
        $comp = $this->components[$decoyId] ?? null;
        $wantIsolate = $comp !== null && ($kind !== 'route' || in_array($decoyId, $this->routeIsolate, true));
        if (!$wantIsolate && !$this->hasEvict()) {
            return;
        }
        if ($this->identify === null) {
            if ($canary && $wantIsolate && $this->take('isolate', $comp)) {
                $this->queue('isolate', $comp, [$comp, $ctx], $then('component_isolate'));
            }
            return;
        }
        $id = $this->identity($req ?? $info);
        $known = $id['sessionId'] !== null || $id['userId'] !== null;
        if ($wantIsolate && ($canary || $known) && $this->take('isolate', $comp)) {
            $this->queue('isolate', $comp, [$comp, $ctx], $then('component_isolate'));
        }
        if ($this->hasEvict() && $known) {
            $k = self::identityKey($id['sessionId'], $id['userId']);
            if ($this->take('evict', $k)) {
                $this->queue('evict', $k, [$id, $ctx], $then('session_kill'));
            }
        }
    }

    public function pendingCount(): int
    {
        return count($this->pending);
    }

    public function stats(): array
    {
        // rearmed: same key as every port: this process's hold of a key found older than ROTATING_TTL and started again
        // (a pool-wide claim that old is dropped by the store's TTL, unseen by the next worker)
        return ['called' => $this->called, 'deduped' => $this->deduped, 'dropped' => $this->dropped, 'failed' => $this->failed,
            'rearmed' => $this->rearmed, 'pending' => count($this->pending),
            // alive / saturated: the same shape as every port (decision 11+12 (a)). PHP runs each hook to its end in this
            // request's after-response run (no thread or task outlives it), so nothing is left unfinished: always 0 / false
            'alive' => ['evict' => 0, 'rotate' => 0, 'isolate' => 0], 'saturated' => false];
    }

    // ---- tarpit ---------------------------------------------------------------------------------------------------

    private array $tp = ['delayMs' => 0, 'max' => null, 'active' => 0, 'applied' => 0, 'skipped' => 0, 'peak' => 0];
    private array $tpSources = [];

    /** the tarpit settings (trap.tarpit true or ['delayMs', 'maxConcurrent']); the hooks need not be set */
    public function setTarpit($cfg): void
    {
        $c = is_array($cfg) ? $cfg : [];
        $this->tp['delayMs'] = (int) self::clamp(self::get($c, 'delayMs'), 5000, 0, 30000);
        $m = self::clamp(self::get($c, 'maxConcurrent'), null, 1, 1024);
        $this->tp['max'] = $m === null ? null : (int) $m;
        $this->tp['on'] = true;
    }

    public function tarpitOn(): bool
    {
        return !empty($this->tp['on']);
    }

    /**
     * sleep delayMs (at most) for one tarpitted answer, unless: under `php -S`, no APCu and no explicit maxConcurrent,
     * no free slot, or this source (its source key) already waits. true = it waited. Never throws.
     */
    public function hold($source): bool
    {
        if (!$this->tarpitOn()) {
            return false;
        }
        $key = null;
        if (is_string($source) && $source !== '') {
            try {
                $key = XDefend::sourceKey($source) ?: $source;
            } catch (\Throwable $e) {
                $key = $source;
            }
        }
        $sapi = self::sapi();
        $d = $this->tp['delayMs'];
        $claims = [];
        $took = false;
        try {
            if ($d > 0 && $sapi !== 'cli-server') {
                if ($this->store !== null) {
                    // across the whole pool: one wait per source key, at most max (1 unless set) at once; each claim
                    // carries a TTL, so a worker killed mid-wait frees its slot by itself
                    $ttl = (int) ceil($d / 1000) + 2;
                    // owned claims: a wait stalled past its TTL never frees the slot another worker took since (W11A-4 (d))
                    $tok = bin2hex(random_bytes(16));
                    $ok = true;
                    if ($key !== null) {
                        $n = 'tps:' . $this->store->hashKey('tarpit' . "\0" . $key);
                        $ok = $this->store->claim($n, $ttl, $tok);
                        if ($ok) {
                            $claims[] = [$n, $tok];
                        }
                    }
                    if ($ok) {
                        // a few slots from a random start: a full pool costs PROBES claims, never maxConcurrent
                        $max = $this->tp['max'] ?? 1;
                        $start = $max > self::PROBES ? random_int(0, $max - 1) : 0;
                        for ($j = 0, $tries = min($max, self::PROBES); $j < $tries; $j++) {
                            $i = ($start + $j) % $max;
                            if ($this->store->claim('tpn:' . $i, $ttl, $tok)) {
                                $claims[] = ['tpn:' . $i, $tok];
                                $took = true;
                                break;
                            }
                        }
                    }
                } elseif ($this->tp['max'] !== null && !$this->unshared) {
                    // no APCu, one process (php-cli workers, Swoole, RoadRunner): your own maxConcurrent, per process
                    $took = $this->tp['active'] < $this->tp['max'] && ($key === null || !isset($this->tpSources[$key]));
                }
            }
        } catch (\Throwable $e) {
            $this->err($e);
            $took = false;
        }
        if (!$took) {
            if ($this->store !== null) {
                $this->release($claims);
            }
            $this->tp['skipped']++;
            return false;
        }
        $this->tp['active']++;
        $this->tp['applied']++;
        $this->tp['peak'] = max($this->tp['peak'], $this->tp['active']);
        if ($key !== null) {
            $this->tpSources[$key] = true;
        }
        try {
            if (self::$sleeper !== null) {
                (self::$sleeper)($d * 1000);
            } else {
                usleep($d * 1000);
            }
        } catch (\Throwable $e) {
            $this->err($e);
        } finally {
            $this->tp['active']--;
            if ($key !== null) {
                unset($this->tpSources[$key]);
            }
            if ($this->store !== null) {
                $this->release($claims);
            }
        }
        return true;
    }

    public function tarpitStats(): ?array
    {
        if (!$this->tarpitOn()) {
            return null;
        }
        return ['active' => $this->tp['active'], 'applied' => $this->tp['applied'], 'skipped' => $this->tp['skipped'],
            'peak' => $this->tp['peak'], 'delayMs' => $this->tp['delayMs'], 'maxConcurrent' => $this->tp['max'],
            'shared' => $this->store !== null];
    }
}
