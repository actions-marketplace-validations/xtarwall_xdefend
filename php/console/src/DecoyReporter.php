<?php

declare(strict_types=1);

namespace XDefend\Console;

use XDefend\Js;
use XDefend\Rules;
use XDefend\Slam;

/**
 * Signed decoy touch reports to reportUrl (raw trip key, x-xtarwall-signature), ported from console.js and the Go /
 * Rust / Ruby DecoyReporter. Call trip($decoyId, $request) from your decoy route or canary check; it only queues. The
 * reports go at shutdown (after the response) or on drain(): timeout 5 s, at most 4 retries within 20 s (Retry-After
 * honoured, 0-250 ms jitter; retries wait in the shared store for a later request), at most 100 waiting to retry, 256
 * outstanding (16 per IPv4 /24 | IPv6 /48, 25 per /16 | /32, the last 16 only for a network with none open); repeats of
 * one (decoy, guard source key) inside coalesceMs are not sent again (5,000 windows, 312 / 500 per network); a touch
 * that finds the window table full is rate-bounded instead (10/s per /16 | /32 burst 20, checked first; 2/s per /24 |
 * /48 burst 4; 50/s in all; a 10/s reserve for a network quiet in its /24 | /48 AND its /16 | /32, at most 1/s of it
 * per /16 | /32). Under PHP-FPM every cap holds across requests through the shared store (one locked record).
 *
 * $request = ['ip', 'asn', 'country', 'headers', 'method', 'url' (the raw target), 'urlDecoded' (bool), 'path',
 * 'presentedHeader', 'presentedScheme' (a canary hit's, from DecoyGuard::presented())]; the body's optional 'request'
 * carries Sec-Fetch-Site / Sec-Fetch-Mode and those two (requestMeta(), console.js requestMeta).
 */
final class DecoyReporter
{
    private const KNOWN = ['reportUrl', 'orgId', 'tripKey', 'timeoutMs', 'transport', 'now', 'onError', 'maxRetries', 'coalesceMs',
        'sharedState', 'finishRequest'];
    public const MAX_OUTSTANDING = 256;
    public const NET_OPEN = 16;   // 256 / 16
    public const WIDE_OPEN = 25;  // 256 / 10
    public const QUIET_SLOTS = 16;
    public const MAX_WAITING = 100;
    public const MAX_QUEUED = 256; // trips queued by one request before its flush
    private const RETRY_BUDGET_MS = 20000;
    private const RETRY_MAX_WAIT_MS = 8000;
    private const UNCOALESCED_NET = [2, 4];
    private const UNCOALESCED_WIDE = [10, 20]; // per IPv4 /16 | IPv6 /32, checked first (rotating /24s or /48s share it)
    private const UNCOALESCED_ALL = [50, 50];
    private const UNCOALESCED_QUIET = [10, 10];
    /** one /16 | /32's share of the quiet reserve: a paced wide network stays "quiet" but cannot drain it (W11B-3) */
    private const UNCOALESCED_QUIET_WIDE = [1, 1];
    private const UNCOALESCED_NETS = 1024;
    private const FETCH_SITES = ['cross-site', 'same-site', 'same-origin', 'none'];
    private const FETCH_MODES = ['cors', 'navigate', 'no-cors', 'same-origin', 'websocket'];
    private const PRESENTED_SCHEMES = ['basic', 'bearer', 'token', 'plain'];
    public const RECORD = 'xddc';
    private const RECORD_BYTES = 200000;
    /**
     * the rate buckets' share of the shared record past RECORD_BYTES (windows stop at RECORD_BYTES, the buckets at
     * RECORD_BYTES + this; under Store's 256 KiB cap with room for the outstanding table): past it a new network's touch
     * uses the overflow bucket '*' (XD039C M2: a record over the cap reads back empty and resets every cap)
     */
    private const BUCKET_BYTES = 40000;
    private const BUCKET_ENTRY_BYTES = 96; // one bucket in the record's JSON, at most (an IPv6 /48 key and two floats)
    public const DECOY_ID_MAX = 128; // a longer decoyId is cut (XD039C M2: a queued retry carries it)
    private const DROP_WHY = ['too many reports outstanding', 'too many reports outstanding from one network',
        'too many reports outstanding from one wide network', 'too many reports waiting to retry',
        'too many uncoalesced reports from one network', 'too many uncoalesced reports',
        'too many uncoalesced reports from one wide network']; // indexes are stored in the shared record: append only

    private string $url;
    private string $org;
    private string $key;
    private Transport $transport;
    private ?\Closure $clock;
    private ?\Closure $userOnError;
    private float $timeoutS;
    private int $maxRetries;
    private float $coalesceMs;
    private Store $store;
    private bool $finish;
    private bool $armed = false;
    private array $local = [];
    private int $localDrops = 0;

    public function __construct(array $o)
    {
        $unknown = array_diff(array_keys($o), self::KNOWN);
        if ($unknown) {
            throw new \InvalidArgumentException('decoy reporter: unknown option(s): ' . implode(', ', $unknown));
        }
        $this->url = Wire::secureUrl($o['reportUrl'] ?? null, 'decoy reporter', 'reportUrl');
        if (!is_string($o['orgId'] ?? null) || preg_match(Wire::UUID, $o['orgId']) !== 1) {
            throw new \InvalidArgumentException('decoy reporter: orgId must be a UUID');
        }
        $this->key = Wire::b64url($o['tripKey'] ?? null);
        if (strlen($this->key) < 32) {
            throw new \InvalidArgumentException('decoy reporter: tripKey is required (base64url, at least 32 bytes)');
        }
        $this->org = $o['orgId'];
        $t = $o['transport'] ?? null;
        if ($t !== null && !$t instanceof Transport) {
            throw new \InvalidArgumentException('decoy reporter: transport must implement XDefend\Console\Transport');
        }
        if ($t === null && !function_exists('curl_multi_init')) {
            throw new \InvalidArgumentException('decoy reporter: needs ext-curl (or pass a transport)');
        }
        $this->transport = $t ?? new CurlTransport();
        $this->clock = isset($o['now']) && is_callable($o['now']) ? \Closure::fromCallable($o['now']) : null;
        $this->userOnError = isset($o['onError']) && is_callable($o['onError']) ? \Closure::fromCallable($o['onError']) : null;
        $this->timeoutS = Wire::clamp($o['timeoutMs'] ?? null, 5000, 100, 30000) / 1000;
        $mr = $o['maxRetries'] ?? null;
        $this->maxRetries = is_int($mr) ? max(0, min(4, $mr)) : 4;
        $this->coalesceMs = Wire::clamp($o['coalesceMs'] ?? null, 5000, 0, 60000);
        $this->finish = ($o['finishRequest'] ?? true) !== false;
        $this->store = Wire::storeOf($o['sharedState'] ?? null, fn (\Throwable $e) => $this->onError($e));
    }

    public function __debugInfo(): array
    {
        return [];
    }

    /** report one touch (signed) after the response; returns at once */
    public function trip(?string $decoyId, array $req = []): void
    {
        if (count($this->local) >= self::MAX_QUEUED) {
            $this->localDrops++;
        } else {
            try {
                [$sk, $net, $wide] = Wire::keys($req['ip'] ?? null);
                $decoyId = $decoyId === null ? null : (string) Js::slice(Js::scrub((string) $decoyId), self::DECOY_ID_MAX); // scrubbed first: invalid UTF-8 would make json_encode fail (AUTO-SEC-XD039C item 5)
                $did = (string) $decoyId;
                $ua = is_array($req['headers'] ?? null) ? Rules::headerOf($req['headers'], 'user-agent') : '';
                $b = ['v' => 1, 'orgId' => $this->org, 'decoyId' => $decoyId, 'tripId' => Wire::uuid4(), 'observedAt' => Wire::iso($this->now()),
                    'source' => Wire::src(['ip' => $req['ip'] ?? null, 'asn' => $req['asn'] ?? null, 'country' => $req['country'] ?? null,
                        'userAgent' => $ua, 'method' => $req['method'] ?? null, 'path' => self::touchPath($req)])];
                // the request's Fetch-Metadata and, for a canary, the header + scheme that presented it (left out when empty)
                $meta = self::requestMeta($req);
                if ($meta !== null) {
                    $b['request'] = $meta;
                }
                $this->local[] = [
                    // a non-IP source is never coalesced
                    'k' => $sk !== '-' && $this->coalesceMs > 0 ? substr(hash('sha256', strlen($did) . ':' . $did . '|' . $sk), 0, 24) : null,
                    'net' => $net, 'wide' => $wide, 'b' => $b,
                ];
            } catch (\Throwable $e) {
                $this->onError($e);
            }
        }
        if (!$this->armed) {
            $this->armed = true;
            register_shutdown_function([$this, 'shutdown']);
        }
    }

    /** send what is queued and due within $seconds; true when nothing is left outstanding */
    public function drain(float $seconds): bool
    {
        $stop = hrtime(true) + (int) (max(0.0, $seconds) * 1e9);
        while (true) {
            $left = ($stop - hrtime(true)) / 1e9;
            if ($left > 0) {
                $this->round($left);
            }
            $c = $this->store->read(self::RECORD);
            if (!$this->local && empty($c['q'])) {
                return true;
            }
            $left = ($stop - hrtime(true)) / 1e9;
            if ($left <= 0) {
                return false;
            }
            usleep((int) (min(0.02, $left) * 1e6));
        }
    }

    public function shutdown(): void
    {
        $this->armed = false;
        try {
            $t = $this->now();
            $due = false;
            foreach ((array) ($this->store->read(self::RECORD)['q'] ?? []) as $it) {
                $due = $due || (is_array($it) && (float) ($it['nb'] ?? INF) <= $t);
            }
            if (!$this->local && !$due && !$this->localDrops) {
                return;
            }
            if ($this->finish && PHP_SAPI === 'fpm-fcgi' && function_exists('fastcgi_finish_request')) {
                @fastcgi_finish_request();
            } elseif ($this->finish && PHP_SAPI === 'litespeed' && function_exists('litespeed_finish_request')) {
                @litespeed_finish_request();
            }
            $this->round($this->timeoutS + 0.05);
        } catch (\Throwable $e) {
            $this->onError($e);
        }
    }

    /**
     * a decoy trip's optional request verdict, built exactly like console.js requestMeta: the request's Sec-Fetch-Site /
     * Sec-Fetch-Mode and, for a canary, the lowercase header that presented it ($req['presentedHeader']) and its scheme
     * ($req['presentedScheme'], only with a header). Known values only, trimmed (JS trim) and ASCII lower-cased; anything
     * else left out (the console refuses an unknown value); null when nothing is left.
     */
    public static function requestMeta(array $req): ?array
    {
        $norm = static function ($v): string {
            if (!is_string($v)) {
                return '';
            }
            try {
                return Js::lower(Js::trim(preg_match('//u', $v) === 1 ? $v : Js::latin1($v)));
            } catch (\Throwable $e) {
                return '';
            }
        };
        $h = is_array($req['headers'] ?? null) ? $req['headers'] : null;
        $site = $norm(Rules::headerOf($h, 'sec-fetch-site'));
        $mode = $norm(Rules::headerOf($h, 'sec-fetch-mode'));
        $ph = $norm($req['presentedHeader'] ?? null);
        $sc = $norm($req['presentedScheme'] ?? null);
        $out = [];
        if (in_array($site, self::FETCH_SITES, true)) {
            $out['fetchSite'] = $site;
        }
        if (in_array($mode, self::FETCH_MODES, true)) {
            $out['fetchMode'] = $mode;
        }
        if (preg_match('/^[a-z0-9-]{1,64}$/D', $ph) === 1) {
            $out['presentedHeader'] = $ph;
            if (in_array($sc, self::PRESENTED_SCHEMES, true)) {
                $out['presentedScheme'] = $sc;
            }
        }
        return $out ?: null;
    }

    /** the touch path from the raw target (query, fragment and every ;params cut); a decoded path cut at its first ';' */
    private static function touchPath(array $req): string
    {
        $u = $req['url'] ?? null;
        if (is_string($u) && $u !== '') {
            return Slam::reportPath($u, ($req['urlDecoded'] ?? false) === true);
        }
        $p = $req['path'] ?? null;
        return Slam::reportPath(is_string($p) && $p !== '' ? $p : '/', true);
    }

    private function now(): float
    {
        try {
            $v = $this->clock !== null ? ($this->clock)() : microtime(true) * 1000;
        } catch (\Throwable $e) {
            return 0.0;
        }
        return (is_int($v) || is_float($v)) && is_finite((float) $v) ? (float) $v : 0.0;
    }

    private function onError(\Throwable $e): void
    {
        try {
            if ($this->userOnError !== null) {
                ($this->userOnError)($e);
            }
        } catch (\Throwable $x) {
        }
    }

    private static function refill(array &$b, array $rb, float $t): float
    {
        [$rate, $burst] = $rb;
        if ($t > $b[1]) {
            $b[0] = min((float) $burst, $b[0] + ($t - $b[1]) / 1000 * $rate);
            $b[1] = $t;
        }
        return $b[0];
    }

    /**
     * the key of $net's bucket in map $m ($rb: its [rate, burst]), made when missing; past UNCOALESCED_NETS a full
     * bucket is forgotten, then new networks share one overflow bucket '*' (console.js bucketOf)
     */
    private static function bucketOf(array &$m, array $rb, string $net, float $t, bool $room = true): string
    {
        if (isset($m[$net])) {
            return $net;
        }
        if (!$room) {
            $net = '*'; // the shared record has no room for another bucket: the overflow bucket
        }
        if (count($m) >= self::UNCOALESCED_NETS) {
            foreach ($m as $n => $x) {
                if (self::refill($m[$n], $rb, $t) >= $rb[1]) {
                    unset($m[$n]);
                }
            }
        }
        if (count($m) >= self::UNCOALESCED_NETS) {
            $net = '*'; // past the cap: new networks share one overflow bucket
        }
        $m[$net] ??= [(float) $rb[1], $t];
        return $net;
    }

    /** no window, none open ($quiet) and no recent uncoalesced touch in this network ($m: its bucket map) */
    private static function quietIn(array &$m, array $rb, string $net, float $t, bool $quiet): bool
    {
        return $quiet && (!isset($m[$net]) || self::refill($m[$net], $rb, $t) >= $rb[1]);
    }

    /**
     * a touch without a window: may it go out now? (takes the tokens only when every check passes; console.js
     * uncoalescedOk: the /16 | /32 bucket first, then the /24 | /48, then all, else the quiet reserve when the source is
     * quiet in its network AND its wide network, at most UNCOALESCED_QUIET_WIDE of it per wide network) — $why set when not
     */
    private static function uncoalescedOk(array &$bk, string $net, string $wide, float $t, bool $quietNet, bool $quietWide, ?int &$why, bool $room = true): bool
    {
        // quiet only when its wide network is quiet too: rotating /48s (or /24s) inside one /32 (or /16) are not quiet
        $quiet = self::quietIn($bk['n'], self::UNCOALESCED_NET, $net, $t, $quietNet) && self::quietIn($bk['w'], self::UNCOALESCED_WIDE, $wide, $t, $quietWide);
        $wk = self::bucketOf($bk['w'], self::UNCOALESCED_WIDE, $wide, $t, $room);
        if (self::refill($bk['w'][$wk], self::UNCOALESCED_WIDE, $t) < 1) {
            $why = 6;
            return false;
        }
        $nk = self::bucketOf($bk['n'], self::UNCOALESCED_NET, $net, $t, $room);
        if (self::refill($bk['n'][$nk], self::UNCOALESCED_NET, $t) < 1) {
            $why = 4;
            return false;
        }
        if (self::refill($bk['a'], self::UNCOALESCED_ALL, $t) >= 1) {
            $bk['a'][0] -= 1;
        } elseif ($quiet && self::refill($bk['q'], self::UNCOALESCED_QUIET, $t) >= 1) {
            // the reserve's share per wide network: a paced /16 | /32 stays quiet (its wide bucket refills between touches)
            $qk = self::bucketOf($bk['qw'], self::UNCOALESCED_QUIET_WIDE, $wide, $t, $room);
            if (self::refill($bk['qw'][$qk], self::UNCOALESCED_QUIET_WIDE, $t) < 1) {
                $why = 5;
                return false;
            }
            $bk['q'][0] -= 1;
            $bk['qw'][$qk][0] -= 1;
        } else {
            $why = 5;
            return false;
        }
        $bk['n'][$nk][0] -= 1;
        $bk['w'][$wk][0] -= 1;
        return true;
    }

    /**
     * the bucket maps as written to the record: a bucket that has refilled to full is the same as no bucket (a missing
     * one is made full), so it is left out; the record then holds only networks heard from in the last few seconds, and
     * the two wide maps add little to the decoy record's byte budget (XD039C M2: a record over the store's cap reads back
     * empty)
     */
    private static function pruneFull(array $m, array $rb, float $t): array
    {
        foreach ($m as $n => $x) {
            if (self::refill($m[$n], $rb, $t) >= $rb[1]) {
                unset($m[$n]);
            }
        }
        return $m;
    }

    private static function bucket($b, array $rb, float $t): array
    {
        return is_array($b) && count($b) === 2 && is_numeric($b[0]) && is_numeric($b[1]) ? [(float) $b[0], (float) $b[1]] : [(float) $rb[1], $t];
    }

    private function round(float $budgetS): void
    {
        $t0 = hrtime(true);
        $t = $this->now();
        $lease = $this->timeoutS * 1000 + 1000;
        $local = $this->local;
        $drops = $this->localDrops ? [0 => $this->localDrops] : [];
        $this->local = [];
        $this->localDrops = 0;
        $send = [];
        $tell = [];
        $ok = $this->store->update(self::RECORD, function (?array $c) use ($t, $lease, $local, $drops, &$send, &$tell): array {
            $send = [];
            $tell = [];
            $c ??= [];
            $w = is_array($c['w'] ?? null) ? $c['w'] : [];
            $o = is_array($c['o'] ?? null) ? $c['o'] : [];
            $q = is_array($c['q'] ?? null) ? array_values($c['q']) : [];
            $b = is_array($c['b'] ?? null) ? $c['b'] : [];
            $bk = ['a' => self::bucket($b['a'] ?? null, self::UNCOALESCED_ALL, $t), 'q' => self::bucket($b['q'] ?? null, self::UNCOALESCED_QUIET, $t),
                'n' => [], 'w' => [], 'qw' => []];
            foreach (['n' => self::UNCOALESCED_NET, 'w' => self::UNCOALESCED_WIDE, 'qw' => self::UNCOALESCED_QUIET_WIDE] as $m => $rb) {
                foreach ((array) ($b[$m] ?? []) as $n => $x) {
                    $bk[$m][(string) $n] = self::bucket($x, $rb, $t);
                }
            }
            $good = static fn ($x) => is_array($x) && count($x) === 3 && is_numeric($x[0]) && is_string($x[1]) && is_string($x[2]);
            $w = array_filter($w, static fn ($x) => $good($x) && (float) $x[0] > $t);
            $o = array_filter($o, static fn ($x) => $good($x) && (float) $x[0] > $t);
            $cnt = static function (array $tab, int $i): array {
                $m = [];
                foreach ($tab as $x) {
                    $m[$x[$i]] = ($m[$x[$i]] ?? 0) + 1;
                }
                return $m;
            };
            [$openNet, $openWide, $winNet, $winWide] = [$cnt($o, 1), $cnt($o, 2), $cnt($w, 1), $cnt($w, 2)];
            $bytes = strlen((string) json_encode($c));
            foreach ($local as $l) {
                [$k, $net, $wide] = [$l['k'], $l['net'], $l['wide']];
                if ($k !== null && isset($w[$k])) {
                    continue; // a repeat inside the window
                }
                $open = count($o);
                $on = $openNet[$net] ?? 0;
                $why = null;
                if ($open >= self::MAX_OUTSTANDING || ($open >= self::MAX_OUTSTANDING - self::QUIET_SLOTS && $on > 0)) {
                    $why = 0;
                } elseif ($on >= self::NET_OPEN) {
                    $why = 1;
                } elseif (($openWide[$wide] ?? 0) >= self::WIDE_OPEN) {
                    $why = 2;
                } elseif ($k !== null) {
                    $full = count($w) >= Wire::MAX_SOURCES || ($winNet[$net] ?? 0) >= Wire::NET_SHARE || ($winWide[$wide] ?? 0) >= Wire::WIDE_SHARE
                        || ($this->store->shared() && $bytes + 80 > self::RECORD_BYTES);
                    if (!$full) {
                        $w[$k] = [$t + $this->coalesceMs, $net, $wide];
                        $winNet[$net] = ($winNet[$net] ?? 0) + 1;
                        $winWide[$wide] = ($winWide[$wide] ?? 0) + 1;
                        $bytes += 80;
                    } else {
                        // up to three new buckets (the shared record keeps its byte budget: BUCKET_BYTES)
                        $room = !$this->store->shared() || $bytes + 3 * self::BUCKET_ENTRY_BYTES <= self::RECORD_BYTES + self::BUCKET_BYTES;
                        $nb0 = count($bk['n']) + count($bk['w']) + count($bk['qw']);
                        $ok = self::uncoalescedOk($bk, $net, $wide, $t, $on <= 0 && ($winNet[$net] ?? 0) <= 0,
                            ($openWide[$wide] ?? 0) <= 0 && ($winWide[$wide] ?? 0) <= 0, $why, $room);
                        $bytes += self::BUCKET_ENTRY_BYTES * max(0, count($bk['n']) + count($bk['w']) + count($bk['qw']) - $nb0);
                        if (!$ok) {
                            $why ??= 5;
                        } else {
                            $k = null; // sent without a window
                        }
                    }
                }
                if ($why !== null) {
                    $drops[$why] = ($drops[$why] ?? 0) + 1;
                    continue;
                }
                $id = Wire::uuid4();
                $o[$id] = [$t + $lease, $net, $wide];
                $openNet[$net] = $on + 1;
                $openWide[$wide] = ($openWide[$wide] ?? 0) + 1;
                $bytes += 80;
                $send[] = ['id' => $id, 'k' => $k, 'net' => $net, 'wide' => $wide, 'b' => $l['b'], 'i' => 0, 's' => 0];
            }
            foreach ($q as $j => $it) {
                if (!is_array($it) || !is_array($it['b'] ?? null) || !is_string($it['id'] ?? null)) {
                    unset($q[$j]);
                } elseif ((float) ($it['nb'] ?? INF) <= $t) {
                    $o[$it['id']] = [$t + $lease, (string) $it['net'], (string) $it['wide']];
                    $send[] = $it;
                    unset($q[$j]);
                }
            }
            $d = is_array($c['d'] ?? null) ? $c['d'] : [];
            foreach ($drops as $why => $n) {
                $d[$why] = ($d[$why] ?? 0) + $n;
            }
            if ($d && $t - (float) ($c['dt'] ?? 0) >= 1000) {
                $tell = $d;
                $d = [];
                $c['dt'] = $t;
            }
            foreach (['n' => self::UNCOALESCED_NET, 'w' => self::UNCOALESCED_WIDE, 'qw' => self::UNCOALESCED_QUIET_WIDE] as $m => $rb) {
                $bk[$m] = self::pruneFull($bk[$m], $rb, $t);
            }
            return ['w' => $w, 'o' => $o, 'q' => array_values($q), 'b' => $bk, 'd' => $d, 'dt' => $c['dt'] ?? 0, 'x' => 3600];
        });
        if (!$ok) {
            $n = count($local);
            if ($n > 0) {
                $this->onError(new \RuntimeException("decoy reporter: the shared store stayed busy; $n reports dropped"));
            }
            return;
        }
        $this->tellDrops($tell);
        if (!$send) {
            return;
        }
        $calls = [];
        foreach ($send as $s) {
            $body = Wire::json($s['b']);
            $ts = (int) floor($this->now() / 1000);
            $calls[] = ['url' => $this->url, 'body' => $body, 'headers' => ['content-type' => 'application/json',
                Wire::DECOY_SIGNATURE_HEADER => 't=' . $ts . ',v1=' . Wire::sign($this->key, $ts, $body)]];
        }
        try {
            $res = $this->transport->send($calls, $this->timeoutS, 16, max(0.0, $budgetS - (hrtime(true) - $t0) / 1e9));
        } catch (\Throwable $e) {
            $this->onError($e);
            $res = [];
        }
        $now = $this->now();
        $errors = [];
        $this->store->update(self::RECORD, function (?array $c) use ($send, $res, $now, $lease, &$errors): array {
            $errors = [];
            $c ??= [];
            $o = is_array($c['o'] ?? null) ? $c['o'] : [];
            $w = is_array($c['w'] ?? null) ? $c['w'] : [];
            $q = is_array($c['q'] ?? null) ? array_values($c['q']) : [];
            $d = is_array($c['d'] ?? null) ? $c['d'] : [];
            // both re-queue branches keep the record under its byte budget, counting each queued item's real size
            // (XD039C M2: a record over the store's cap would read back empty and reset every cap and window)
            $bytes = strlen((string) json_encode($c));
            $room = function (array $s) use (&$bytes): bool {
                $js = json_encode($s);
                if ($js === false) {
                    return false; // cannot be stored: no room, counted as a drop
                }
                $n = strlen($js) + 1;
                if ($this->store->shared() && $bytes + $n > self::RECORD_BYTES) {
                    return false;
                }
                $bytes += $n;
                return true;
            };
            foreach ($send as $i => $s) {
                [$status, $headers] = ($res[$i] ?? null) ?: [0, []];
                $status = (int) $status;
                if ($status === -1) {
                    $s['nb'] = $now; // never started: next round, not counted as a try
                    if (count($q) < self::MAX_WAITING && $room($s)) {
                        $q[] = $s;
                        $o[$s['id']] = [$now + $lease, $s['net'], $s['wide']];
                        continue;
                    }
                    $d[3] = ($d[3] ?? 0) + 1; // no room to wait: a drop, told with the others
                    unset($o[$s['id']]);
                    if ($s['k'] !== null) {
                        unset($w[$s['k']]);
                    }
                    continue;
                }
                if (!Wire::retryable($status)) {
                    unset($o[$s['id']]); // answered (accepted or refused): the (decoy, source) window stays
                    continue;
                }
                if ($s['i'] < $this->maxRetries) {
                    $ra = (string) ($headers['retry-after'] ?? '');
                    $raMs = preg_match('/^\d+(\.\d+)?$/D', $ra) === 1 ? (float) $ra * 1000 : 0.0;
                    $wait = min(max($raMs, (float) min(1000 * (2 ** $s['i']), self::RETRY_MAX_WAIT_MS)) + random_int(0, 249), self::RETRY_MAX_WAIT_MS + 250);
                    if ($s['s'] + $wait <= self::RETRY_BUDGET_MS) {
                        if (count($q) < self::MAX_WAITING && $room($s)) {
                            $s['i']++;
                            $s['s'] += $wait;
                            $s['nb'] = $now + $wait * Wire::$delayScale;
                            $q[] = $s;
                            $o[$s['id']] = [$s['nb'] + $lease, $s['net'], $s['wide']];
                            continue;
                        }
                        $d[3] = ($d[3] ?? 0) + 1;
                    }
                }
                unset($o[$s['id']]);
                if ($s['k'] !== null) {
                    unset($w[$s['k']]); // an unanswered report frees its (decoy, source) window
                }
                $errors[] = "decoy reporter: report not accepted (status $status)";
            }
            $c['o'] = $o;
            $c['w'] = $w;
            $c['q'] = $q;
            $c['d'] = $d;
            $c['x'] = 3600;
            return $c;
        });
        foreach ($errors as $m) {
            $this->onError(new \RuntimeException($m));
        }
    }

    private function tellDrops(array $tell): void
    {
        foreach ($tell as $why => $n) {
            $this->onError(new \RuntimeException('decoy reporter: ' . (self::DROP_WHY[(int) $why] ?? 'dropped') . "; $n dropped"));
        }
    }
}
