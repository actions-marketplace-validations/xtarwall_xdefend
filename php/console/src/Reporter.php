<?php

declare(strict_types=1);

namespace XDefend\Console;

use XDefend\Sink;

/**
 * Xtarwall console reporter for the XDefend PHP guard, ported from console/console.js and the Go / Rust / Ruby ports:
 * the ONLY part of XDefend for PHP that talks to the network (Composer package xtarwall/xdefend-console; the core
 * xtarwall/xdefend has no network code).
 *
 *   $reporter = new XDefend\Console\Reporter(['consoleUrl' => 'https://console.example', 'orgId' => '...', 'tripKey' => '...']);
 *   $guard = XDefend\XDefend::create(['reporter' => $reporter, 'trap' => ['slam' => true]]);
 *
 * PHP is per request: the guard's calls (event / trap / tick / pull) only queue in memory; the sending happens at
 * shutdown, after the response (fastcgi_finish_request first where present), within ONE deadline (timeoutMs), or when
 * you call drain(). Under PHP-FPM / mod_php / CGI the shared store (the core's sharedState: a folder by default, APCu when
 * asked) carries, under its record lock, the pull gate (at most one pull per pullSeconds for the whole app, not one per
 * request), the per-field answer watermarks, the coalescing windows (the first event of a (rule, action, guard source
 * key) is sent, repeats inside coalesceMs are counted in the store and sent later as one batch by a later request, so
 * FPM never POSTs on every request), the retry queue (retries keep their event id) and the drop counts (told to onError
 * at most once a second). No network call ever runs inside the lock.
 *
 * Answers (any 200) are applied ONLY when the signature header verifies over the exact body bytes (constant time),
 * inside +-300 s, declared and actual size at most 1 MB, and the answer names our org; then each field (mode, disable,
 * block with its blockSeconds, slam) applies only when its signed time is not older than the newest answer that carried
 * it (checked, recorded and applied under the store lock); a stale pull answer asks for one early re-pull (1 s).
 * At most 5,000 sources waiting, 312 per IPv4 /24 | IPv6 /48 and 500 per IPv4 /16 | IPv6 /32 (all non-IP sources one
 * bucket); at most 256 trap events and 256 retries waiting. Events and trap events share maxInFlight - 1 slots (FIFO);
 * the pull has its own reserved slot and never waits behind them (with maxInFlight 1 it goes first).
 */
final class Reporter implements \XDefend\Reporter
{
    private const KNOWN = ['consoleUrl', 'orgId', 'tripKey', 'pullSeconds', 'timeoutMs', 'maxInFlight', 'coalesceMs', 'transport',
        'now', 'onError', 'sharedState', 'finishRequest'];
    private const DROP_WHY = ['too many distinct sources waiting', 'too many sources waiting from one network',
        'too many sources waiting from one wide network', 'too many trap events waiting', 'too many reports waiting to retry'];
    public const MAX_TRAPS = 256;
    public const MAX_RETRIES_WAITING = 256;
    public const PULL_RECORD = 'xdcp';
    public const EVENT_RECORD = 'xdce';
    private const RECORD_BYTES = 200000;
    // each network's share of the record in BYTES as well as rows (XD039C M3: one /48 or /24 sending fat rows must
    // never fill the record and crowd out every other network): a /24 or /48 1/16, a /16 or /32 1/10, like the row shares
    public const NET_BYTES = self::RECORD_BYTES / 16;
    public const WIDE_BYTES = self::RECORD_BYTES / 10;
    private const PULL_LIFE = 7 * 86400;
    private const EVENT_LIFE = 3600;
    public const FRESH_SAPIS = ['cli-server', 'fpm-fcgi', 'apache2handler', 'cgi-fcgi', 'cgi', 'litespeed', 'apache2filter'];

    private string $org;
    private string $key;
    private string $eventUrl;
    private string $pullUrl;
    private string $trapUrl;
    private float $pullMs;
    private float $timeoutS;
    private int $maxInFlight;
    private float $coalesceMs;
    private Transport $transport;
    private ?\Closure $clock;
    private ?\Closure $userOnError;
    private ?Sink $sink = null;
    private Store $store;
    private bool $finish;
    private bool $tickPulls;
    private float $lastNow = 0.0;
    private bool $armed = false;
    /** @var array<string,array> this request's events by coalesce key */
    private array $local = [];
    private array $nets = [];
    private array $wides = [];
    private array $traps = [];
    private array $drops = [];
    private bool $pullAsked = false;
    private bool $tickDue = false;
    private static bool $toldNoStore = false;

    public function __construct(array $o)
    {
        $unknown = array_diff(array_keys($o), self::KNOWN);
        if ($unknown) {
            throw new \InvalidArgumentException('console reporter: unknown option(s): ' . implode(', ', $unknown));
        }
        $url = rtrim(Wire::secureUrl($o['consoleUrl'] ?? null, 'console reporter', 'consoleUrl'), '/');
        if (!is_string($o['orgId'] ?? null) || preg_match(Wire::UUID, $o['orgId']) !== 1) {
            throw new \InvalidArgumentException('console reporter: orgId must be a UUID');
        }
        $trip = Wire::b64url($o['tripKey'] ?? null);
        if (strlen($trip) < 32) {
            throw new \InvalidArgumentException('console reporter: tripKey must be at least 32 bytes (base64url, from the console)');
        }
        $this->org = $o['orgId'];
        $this->key = hash_hmac('sha256', Wire::DEFEND_KEY_CONTEXT, $trip, true);
        $this->eventUrl = $url . '/api/defend/event';
        $this->pullUrl = $url . '/api/defend/pull';
        $this->trapUrl = $url . '/api/defend/trap';
        $this->pullMs = Wire::clamp($o['pullSeconds'] ?? null, 30, 0, 3600) * 1000;
        $this->timeoutS = Wire::clamp($o['timeoutMs'] ?? null, 3000, 100, 30000) / 1000;
        $this->maxInFlight = (int) Wire::clamp($o['maxInFlight'] ?? null, 16, 1, 256);
        $this->coalesceMs = Wire::clamp($o['coalesceMs'] ?? null, 5000, 0, 60000);
        $t = $o['transport'] ?? null;
        if ($t !== null && !$t instanceof Transport) {
            throw new \InvalidArgumentException('console reporter: transport must implement XDefend\Console\Transport');
        }
        if ($t === null && !function_exists('curl_multi_init')) {
            throw new \InvalidArgumentException('console reporter: needs ext-curl (or pass a transport)');
        }
        $this->transport = $t ?? new CurlTransport();
        $this->clock = isset($o['now']) && is_callable($o['now']) ? \Closure::fromCallable($o['now']) : null;
        $this->userOnError = isset($o['onError']) && is_callable($o['onError']) ? \Closure::fromCallable($o['onError']) : null;
        $this->finish = ($o['finishRequest'] ?? true) !== false;
        $this->store = Wire::storeOf($o['sharedState'] ?? null, fn (\Throwable $e) => $this->onError($e));
        // a fresh-per-request SAPI without the store: no pull gate across requests, so only an explicit pull() pulls
        $this->tickPulls = $this->store->shared() || !in_array(PHP_SAPI, self::FRESH_SAPIS, true);
    }

    public function __debugInfo(): array
    {
        return ['console' => substr($this->eventUrl, 0, -strlen('/api/defend/event'))];
    }

    public function attach(Sink $sink): void
    {
        if ($this->sink !== null) {
            throw new \RuntimeException('console reporter: already attached to a guard (create one reporter per guard)');
        }
        $this->sink = $sink;
        if (!$this->tickPulls && !self::$toldNoStore) {
            self::$toldNoStore = true;
            $this->onError(new \RuntimeException('console reporter: no shared store under ' . PHP_SAPI . ': pulls only on an explicit pull() and no coalescing across requests; set sharedState'));
        }
    }

    public function event(string $ruleId, string $action, array $info): void
    {
        [$sk, $net, $wide] = Wire::keys($info['ip'] ?? null);
        $k = $ruleId . '|' . $action . '|' . $sk;
        if (isset($this->local[$k])) {
            $this->local[$k]['n']++;
            return;
        }
        if (count($this->local) >= Wire::MAX_SOURCES) {
            $this->drop(0);
        } elseif (($this->nets[$net] ?? 0) >= Wire::NET_SHARE) {
            $this->drop(1);
        } elseif (($this->wides[$wide] ?? 0) >= Wire::WIDE_SHARE) {
            $this->drop(2);
        } else {
            $this->local[$k] = ['rule' => $ruleId, 'action' => $action, 'src' => Wire::src($info), 'net' => $net, 'wide' => $wide,
                'n' => 1, 'first' => $this->now()];
            $this->nets[$net] = ($this->nets[$net] ?? 0) + 1;
            $this->wides[$wide] = ($this->wides[$wide] ?? 0) + 1;
        }
        $this->arm();
    }

    public function trap(string $kind, array $info): void
    {
        if ($kind !== 'rule_slammed' && $kind !== 'slam_blocked') {
            return;
        }
        if (count($this->traps) >= self::MAX_TRAPS) {
            $this->drop(3);
        } else {
            $ref = $info['ref'] ?? null;
            $this->traps[] = ['u' => 'trap', 'a' => 0, 'b' => ['v' => 1, 'orgId' => $this->org, 'eventId' => Wire::uuid4(), 'kind' => $kind,
                'ref' => is_string($ref) && preg_match(Wire::UUID, $ref) === 1 ? $ref : null,
                'count' => (int) floor(Wire::clamp($info['count'] ?? null, 1, 1, 100000)), 'observedAt' => Wire::iso($this->now()),
                'source' => Wire::src($info)]];
        }
        $this->arm();
    }

    public function tick(): void
    {
        if ($this->pullMs > 0 && $this->tickPulls) {
            $this->tickDue = true;
            $this->arm();
        }
    }

    public function pull(): void
    {
        if ($this->pullMs > 0) {
            $this->pullAsked = true;
            $this->arm();
        }
    }

    /** send what is queued and due, within $seconds; true when nothing is left waiting (here or in the store) */
    public function drain(float $seconds): bool
    {
        $stop = hrtime(true) + (int) (max(0.0, $seconds) * 1e9);
        while (true) {
            $left = ($stop - hrtime(true)) / 1e9;
            if ($left > 0) {
                $this->round($left);
            }
            if (!$this->leftOver()) {
                return true;
            }
            $left = ($stop - hrtime(true)) / 1e9;
            if ($left <= 0) {
                return false;
            }
            usleep((int) (min(0.02, $left) * 1e6));
        }
    }

    /**
     * the shutdown flush (registered on first use): after the response (fastcgi_finish_request / litespeed_finish_request
     * when present and finishRequest is not false), one round within the one deadline (timeoutMs). Long-running servers
     * (RoadRunner, Swoole, FrankenPHP worker mode, ReactPHP) call $guard->drain() after each response instead.
     */
    public function shutdown(): void
    {
        $this->armed = false;
        try {
            if (!$this->hasWork()) {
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

    private function arm(): void
    {
        if (!$this->armed) {
            $this->armed = true;
            register_shutdown_function([$this, 'shutdown']);
        }
    }

    private function now(): float
    {
        try {
            $v = $this->clock !== null ? ($this->clock)() : microtime(true) * 1000;
        } catch (\Throwable $e) {
            $v = NAN;
        }
        if ((is_int($v) || is_float($v)) && is_finite((float) $v)) {
            $this->lastNow = (float) $v;
        }
        return $this->lastNow;
    }

    private function onError(\Throwable $e): void
    {
        try {
            if ($this->userOnError !== null) {
                ($this->userOnError)($e);
            } elseif ($this->sink !== null) {
                $this->sink->onError($e);
            }
        } catch (\Throwable $x) {
        }
    }

    private function drop(int $why): void
    {
        $this->drops[$why] = ($this->drops[$why] ?? 0) + 1;
    }

    private function pullDue(float $t): bool
    {
        // a shared store that failed in this process: no pull (its answer could not be recorded against the watermarks,
        // and every FPM request would pull; XD039C M4). Each new request tries the store again.
        if ($this->pullMs <= 0 || $this->store->degraded()) {
            return false;
        }
        if ($this->pullAsked) {
            return true;
        }
        if (!$this->tickDue) {
            return false;
        }
        $lp = $this->store->read(self::PULL_RECORD)['lp'] ?? null;
        if ($this->store->degraded()) {
            return false;
        }
        return !is_numeric($lp) || $t - (float) $lp >= $this->pullMs;
    }

    /** something in the store is due now: a closed window with a count, or a retry whose time came */
    private function storeDue(?array $c, float $t): bool
    {
        foreach ((array) ($c['q'] ?? []) as $it) {
            if (is_array($it) && (float) ($it['nb'] ?? INF) <= $t) {
                return true;
            }
        }
        foreach ((array) ($c['e'] ?? []) as $x) {
            if (is_array($x) && ($x[1] ?? 0) > 0 && (float) ($x[0] ?? 0) + $this->coalesceMs <= $t) {
                return true;
            }
        }
        return false;
    }

    private function hasWork(): bool
    {
        $t = $this->now();
        return $this->local || $this->traps || $this->drops || $this->pullDue($t) || $this->storeDue($this->store->read(self::EVENT_RECORD), $t);
    }

    private function leftOver(): bool
    {
        if ($this->local || $this->traps || $this->pullAsked) {
            return true;
        }
        $c = $this->store->read(self::EVENT_RECORD);
        if (!empty($c['q'])) {
            return true;
        }
        foreach ((array) ($c['e'] ?? []) as $x) {
            if (is_array($x) && ($x[1] ?? 0) > 0) {
                return true;
            }
        }
        return false;
    }

    private function eventItem(string $rule, string $action, array $src, int $n, float $first): array
    {
        return ['u' => 'event', 'a' => 0, 'b' => ['v' => 1, 'orgId' => $this->org, 'eventId' => Wire::uuid4(), 'ruleId' => $rule,
            'action' => $action, 'count' => $n, 'observedAt' => Wire::iso($first), 'source' => $src]];
    }

    /** one round: the pull gate, the send gate, the POSTs (pull in its reserved slot), the answers, the retries */
    private function round(float $budgetS): void
    {
        $t0 = hrtime(true);
        $t = $this->now();
        // 1 the pull gate: at most one pull per pullMs for every worker sharing the store
        $pull = false;
        if ($this->pullDue($t)) {
            $force = $this->pullAsked;
            $ok = $this->store->update(self::PULL_RECORD, function (?array $c, bool $unusable = false) use ($t, $force, &$pull): ?array {
                if ($unusable) {
                    // the watermarks were lost with the unreadable record: the next answer is recorded, not applied
                    // (answer() reads 'uw'), so an older answer can never roll the guard back (XD039C M4)
                    $c = ['uw' => true];
                }
                $c ??= [];
                $lp = $c['lp'] ?? null;
                if (!$force && is_numeric($lp) && $t - (float) $lp < $this->pullMs) {
                    return null; // another worker pulled meanwhile
                }
                $c['lp'] = $t;
                if (!empty($c['en'])) {
                    $c['en'] = false; // this is the early re-pull: the cycle keeps its one re-pull spent
                } else {
                    $c['rp'] = false;
                }
                $c['x'] = self::PULL_LIFE;
                $pull = true;
                return $c;
            });
            if ($ok) {
                $this->pullAsked = false;
            }
            if (!$ok || $this->store->degraded()) {
                // the gate was not recorded in the shared store (busy, or the store failed): no pull (XD039C M4)
                $pull = false;
            }
        }
        $this->tickDue = false;
        // 2 the send gate: coalescing windows, caps, due retries, drop counts (one locked record, no network inside)
        $items = [];
        $tell = [];
        if ($this->local || $this->traps || $this->drops || $this->storeDue($this->store->read(self::EVENT_RECORD), $t)) {
            $local = $this->local;
            $traps = $this->traps;
            $drops = $this->drops;
            $ok = $this->store->update(self::EVENT_RECORD, function (?array $c) use ($t, $local, $traps, $drops, &$items, &$tell): array {
                $items = [];
                $c ??= [];
                $e = is_array($c['e'] ?? null) ? $c['e'] : [];
                $q = is_array($c['q'] ?? null) ? array_values($c['q']) : [];
                $d = is_array($c['d'] ?? null) ? $c['d'] : [];
                foreach ($e as $k => $x) {
                    if (!is_array($x) || count($x) !== 7 || !is_numeric($x[0]) || !is_int($x[1]) || !is_string($x[4]) || !is_string($x[5]) || !is_array($x[6])) {
                        unset($e[$k]);
                    } elseif ((float) $x[0] + $this->coalesceMs <= $t) {
                        if ($x[1] > 0) {
                            // the window closed with repeats: one batch (new event id), the window goes on from now
                            $items[] = $this->eventItem($x[4], $x[5], $x[6], $x[1], $t);
                            $e[$k][0] = $t;
                            $e[$k][1] = 0;
                        } else {
                            unset($e[$k]);
                        }
                    }
                }
                $nets = [];
                $wides = [];
                $netB = [];
                $wideB = [];
                $sh = $this->store->shared(); // the byte budget and its shares bound the shared record only
                foreach ($e as $k => $x) {
                    $nets[$x[2]] = ($nets[$x[2]] ?? 0) + 1;
                    $wides[$x[3]] = ($wides[$x[3]] ?? 0) + 1;
                    $sz = strlen((string) json_encode([(string) $k => $x]));
                    $netB[$x[2]] = ($netB[$x[2]] ?? 0) + $sz;
                    $wideB[$x[3]] = ($wideB[$x[3]] ?? 0) + $sz;
                }
                $bytes = strlen((string) json_encode([$e, $q]));
                foreach ($local as $k => $l) {
                    $k = (string) $k;
                    if (isset($e[$k])) {
                        $e[$k][1] += $l['n']; // a repeat inside the window: counted, sent later as one batch
                        continue;
                    }
                    $row = [$t, 0, $l['net'], $l['wide'], $l['rule'], $l['action'], $l['src']];
                    $size = strlen((string) json_encode([$k => $row]));
                    $why = count($e) >= Wire::MAX_SOURCES || ($this->store->shared() && $bytes + $size > self::RECORD_BYTES) ? 0
                        : (($nets[$l['net']] ?? 0) >= Wire::NET_SHARE || ($sh && ($netB[$l['net']] ?? 0) + $size > self::NET_BYTES) ? 1
                        : (($wides[$l['wide']] ?? 0) >= Wire::WIDE_SHARE || ($sh && ($wideB[$l['wide']] ?? 0) + $size > self::WIDE_BYTES) ? 2 : -1));
                    if ($why >= 0) {
                        $drops[$why] = ($drops[$why] ?? 0) + $l['n'];
                        continue;
                    }
                    $e[$k] = $row;
                    $bytes += $size;
                    $netB[$l['net']] = ($netB[$l['net']] ?? 0) + $size;
                    $wideB[$l['wide']] = ($wideB[$l['wide']] ?? 0) + $size;
                    $nets[$l['net']] = ($nets[$l['net']] ?? 0) + 1;
                    $wides[$l['wide']] = ($wides[$l['wide']] ?? 0) + 1;
                    $items[] = $this->eventItem($l['rule'], $l['action'], $l['src'], $l['n'], $l['first']);
                }
                foreach ($traps as $tr) {
                    $items[] = $tr;
                }
                foreach ($q as $j => $it) {
                    if (is_array($it) && is_array($it['b'] ?? null) && (float) ($it['nb'] ?? INF) <= $t) {
                        $items[] = $it;
                        unset($q[$j]);
                    } elseif (!is_array($it) || !is_array($it['b'] ?? null)) {
                        unset($q[$j]);
                    }
                }
                foreach ($drops as $w => $n) {
                    $d[$w] = ($d[$w] ?? 0) + $n;
                }
                if ($d && $t - (float) ($c['dt'] ?? 0) >= 1000) {
                    $tell = $d;
                    $d = [];
                    $c['dt'] = $t;
                }
                $c['e'] = $e;
                $c['q'] = array_values($q);
                $c['d'] = $d;
                $c['x'] = self::EVENT_LIFE;
                return $c;
            });
            $n = array_sum(array_column($local, 'n')) + count($traps);
            $this->local = $this->nets = $this->wides = $this->traps = $this->drops = [];
            if (!$ok) {
                $items = [];
                if ($n > 0) {
                    $this->onError(new \RuntimeException("console reporter: the shared store stayed busy; $n events dropped"));
                }
            }
        }
        // 3 the POSTs: the pull in its own reserved slot (with maxInFlight 1: first in line), the rest FIFO in maxInFlight - 1
        $calls = [];
        $kinds = [];
        if ($pull) {
            $calls[] = $this->signed($this->pullUrl, ['v' => 1, 'orgId' => $this->org, 'kind' => 'pull']) + ['reserved' => $this->maxInFlight > 1];
            $kinds[] = null;
        }
        foreach ($items as $it) {
            $calls[] = $this->signed($it['u'] === 'trap' ? $this->trapUrl : $this->eventUrl, $it['b']);
            $kinds[] = $it;
        }
        if (!$calls) {
            $this->tellDrops($tell);
            return;
        }
        $left = $budgetS - (hrtime(true) - $t0) / 1e9;
        try {
            $res = $this->transport->send($calls, $this->timeoutS, max(1, $this->maxInFlight - 1), max(0.0, $left));
        } catch (\Throwable $e) {
            $this->onError($e);
            $res = [];
        }
        // 4 answers and outcomes
        $again = [];
        foreach ($calls as $i => $_) {
            [$status, $headers, $body] = ($res[$i] ?? null) ?: [0, [], null];
            $status = (int) $status;
            $it = $kinds[$i];
            if ($status === 200) {
                $this->answer(is_array($headers) ? $headers : [], is_string($body) ? $body : null, $it === null);
            }
            if ($it === null) {
                continue;
            }
            if ($status === -1) {
                $it['nb'] = $this->now(); // never started (out of time): next round, not counted as a try
                $again[] = $it;
            } elseif (Wire::retryable($status)) {
                $it['a'] = (int) $it['a'] + 1;
                if ($it['a'] <= 3) {
                    // events back off 2, 4, 8 s; trap events 1, 2, 4 s; the SAME event id each time
                    $wait = 1000 * (2 ** ($it['u'] === 'trap' ? $it['a'] - 1 : $it['a'])) * Wire::$delayScale;
                    $it['nb'] = $this->now() + $wait;
                    $again[] = $it;
                } else {
                    $this->onError(new \RuntimeException('console reporter: ' . ($it['u'] === 'trap' ? 'trap event' : 'event') . " not accepted (status $status); " . ($it['b']['count'] ?? 1) . ' dropped'));
                }
            } elseif ($status !== 200) {
                $this->onError(new \RuntimeException('console reporter: ' . ($it['u'] === 'trap' ? 'trap event' : 'event') . " refused (status $status)"));
            }
        }
        if ($again) {
            $lost = 0;
            $ok = $this->store->update(self::EVENT_RECORD, function (?array $c) use ($again, &$lost): array {
                $c ??= [];
                $q = is_array($c['q'] ?? null) ? array_values($c['q']) : [];
                $lost = 0;
                $bytes = strlen((string) json_encode($c));
                foreach ($again as $it) {
                    $size = strlen((string) json_encode($it));
                    if (count($q) >= self::MAX_RETRIES_WAITING || ($this->store->shared() && $bytes + $size > self::RECORD_BYTES)) {
                        $lost++;
                        continue;
                    }
                    $q[] = $it;
                    $bytes += $size;
                }
                $c['q'] = $q;
                $c['x'] = self::EVENT_LIFE;
                return $c;
            });
            if (!$ok) {
                $lost = count($again);
            }
            if ($lost > 0) {
                $tell[4] = ($tell[4] ?? 0) + $lost;
            }
        }
        $this->tellDrops($tell);
    }

    private function tellDrops(array $tell): void
    {
        foreach ($tell as $why => $n) {
            $this->onError(new \RuntimeException('console reporter: ' . (self::DROP_WHY[(int) $why] ?? 'dropped') . "; $n events dropped"));
        }
    }

    private function signed(string $url, array $body): array
    {
        $b = Wire::json($body);
        $t = (int) floor($this->now() / 1000);
        return ['url' => $url, 'body' => $b, 'headers' => ['content-type' => 'application/json',
            Wire::DEFEND_SIGNATURE_HEADER => 't=' . $t . ',v1=' . Wire::sign($this->key, $t, $b)]];
    }

    /** a verified answer, field by field against the watermarks, applied under the pull record's lock */
    private function answer(array $headers, ?string $body, bool $isPull): void
    {
        try {
            $v = Wire::verify($headers, $body, $this->key, $this->org, $this->now());
        } catch (\Throwable $e) {
            $v = null;
        }
        if ($v === null) {
            return;
        }
        [$t, $j] = $v;
        $now = $this->now();
        if ($this->store->degraded()) {
            // never apply an answer whose watermark cannot be recorded (XD039C M4)
            $this->onError(new \RuntimeException('console reporter: the shared store is not usable; a console answer was not applied'));
            return;
        }
        // two-phase (item 26, AUTO-SEC-XD039C 3-4): the first locked update only records the watermarks and names what to
        // apply; the guard gets the answer AFTER the store confirmed that write, so a write that fails after the closure
        // ran (or a store that failed before it, which runs the closure on this process's memory) never applies an
        // answer without its stored watermark. The apply itself (W12B-2, AUTO-SEC-W12B 1) runs in a second locked
        // update of the same record, field by field only where the stored watermark is still THIS answer's time: a
        // newer answer another worker recorded in between wins, and an older one can never be applied after it (the
        // pull lock is held around the guard's own console-record lock, the order main always had). A crash or a busy
        // store between the two loses one answer; the next pull carries it again (the same time is not older than its
        // own watermark).
        $apply = [];
        $ok = $this->store->update(self::PULL_RECORD, function (?array $c, bool $unusable = false) use ($t, $j, $isPull, $now, &$apply): ?array {
            $apply = [];
            if ($unusable || !empty($c['uw'])) {
                // the stored watermarks cannot be read: this answer is NOT applied (it may be older than one already
                // applied); its time becomes the floor for every field so an older answer in flight is refused too,
                // and the record is rewritten readable (XD039C M4)
                $wm = [];
                foreach (['mode', 'disable', 'block', 'slam'] as $f) {
                    $wm[$f] = $t;
                }
                return ['wm' => $wm, 'lp' => $now, 'x' => self::PULL_LIFE];
            }
            $c ??= [];
            $wm = is_array($c['wm'] ?? null) ? $c['wm'] : [];
            $out = [];
            $stale = false;
            foreach (['mode', 'disable', 'block', 'slam'] as $f) {
                if (!array_key_exists($f, $j)) {
                    continue;
                }
                if (is_int($wm[$f] ?? null) && $t < $wm[$f]) {
                    $stale = true; // older than the newest answer that carried this field: never rolls the guard back
                    continue;
                }
                $wm[$f] = $t;
                $out[$f] = $j[$f];
                if ($f === 'block' && array_key_exists('blockSeconds', $j)) {
                    $out['blockSeconds'] = $j['blockSeconds'];
                }
            }
            $apply = $out;
            if ($stale && $isPull && empty($c['rp'])) {
                // a stale pull answer: pull again in 1 s instead of pullSeconds, once per pull cycle (never chained)
                $c['rp'] = true;
                $c['en'] = true;
                $lp = is_numeric($c['lp'] ?? null) ? (float) $c['lp'] : $now;
                $c['lp'] = min($lp, $now - $this->pullMs + min(1000, $this->pullMs));
            } elseif (!$out) {
                return null;
            }
            $c['wm'] = $wm;
            $c['x'] = self::PULL_LIFE;
            return $c;
        });
        if (!$ok) {
            // busy past the budget (nothing ran), or the store failed after the closure ran (told by the store)
            $this->onError(new \RuntimeException('console reporter: the shared store was busy or failed; a console answer was not applied'));
            return;
        }
        if (!$apply || $this->sink === null) {
            return;
        }
        if ($this->store->degraded()) {
            // the store failed before the closure ran: the watermarks are in this process's memory only
            $this->onError(new \RuntimeException('console reporter: the shared store is not usable; a console answer was not applied'));
            return;
        }
        $refused = false;
        $did = false;
        $ok = $this->store->update(self::PULL_RECORD, function (?array $c, bool $unusable = false) use ($t, $apply, &$refused, &$did): ?array {
            if ($unusable || !empty($c['uw']) || $this->store->degraded()) {
                // unreadable now, or the store failed before this ran (the closure is on this process's memory): the
                // stored watermarks cannot be checked, so nothing is applied
                $refused = true;
                return null;
            }
            $wm = is_array($c['wm'] ?? null) ? $c['wm'] : [];
            $now = [];
            foreach (['mode', 'disable', 'block', 'slam'] as $f) {
                if (array_key_exists($f, $apply) && ($wm[$f] ?? null) === $t) {
                    $now[$f] = $apply[$f];
                    if ($f === 'block' && array_key_exists('blockSeconds', $apply)) {
                        $now['blockSeconds'] = $apply['blockSeconds'];
                    }
                }
            }
            if ($now) {
                $did = true;
                try {
                    $this->sink->apply($now); // under the pull record's lock: no other answer is recorded or applied meanwhile
                } catch (\Throwable $e) {
                    $this->onError($e);
                }
            }
            return null; // nothing to rewrite
        });
        if ($refused || (!$ok && !$did)) {
            // busy past the budget (nothing ran), or the watermarks could not be checked: the next pull carries it again
            $this->onError(new \RuntimeException('console reporter: the shared store was busy or not usable; a console answer was not applied'));
        }
    }
}
