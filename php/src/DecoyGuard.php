<?php

declare(strict_types=1);

namespace XDefend;

/**
 * The XDefend decoy guard, ported from client.js (python/xdefend/decoys.py): decoy routes, canary keys and honey
 * records, local-only. A request to one of YOUR decoy routes is answered 404 and counts as a touch; a request
 * presenting one of YOUR canary keys (Authorization / x-api-key, or headers you name) is answered 401; your code calls
 * recordRead(ref, info) when it reads one of YOUR honey records. Nothing is ever sent anywhere.
 */
final class DecoyGuard
{
    private array $routes = [];
    private array $canaries = [];
    private array $records = [];
    private array $credHeaders;
    private float $blockMs;
    /** @var callable|null */
    private $now;
    /** @var callable */
    private $onError;
    private array $blocked = [];

    public static function create(array $o = []): self
    {
        return new self($o);
    }

    public function __construct(array $o = [])
    {
        Rules::load();
        $given = array_values(array_intersect(array_keys(array_filter($o, static fn ($v) => $v !== null)), ['reportUrl', 'orgId', 'tripKey', 'fetch', 'reporter']));
        if ($given) {
            throw new \InvalidArgumentException('xdefend: ' . implode(', ', $given) . ': the PHP decoy guard is local-only (no console reporter); leave them out');
        }
        $unknown = array_diff(array_keys($o), ['routes', 'canaries', 'records', 'credentialHeaders', 'blockSeconds', 'now', 'onError']);
        if ($unknown) {
            throw new \InvalidArgumentException('xdefend: unknown option(s): ' . implode(', ', $unknown));
        }
        foreach ($o['routes'] ?? [] as $r) {
            $this->routes[(string) $r['path']] = (string) $r['decoyId'];
        }
        foreach ($o['canaries'] ?? [] as $c) {
            $this->canaries[Js::lower((string) $c['sha256'])] = (string) $c['decoyId'];
        }
        foreach ($o['records'] ?? [] as $r) {
            $this->records[(string) $r['ref']] = (string) $r['decoyId'];
        }
        $this->credHeaders = $o['credentialHeaders'] ?? Rules::$SPEC['decoys']['credentialHeaders'];
        $bs = is_numeric($o['blockSeconds'] ?? 0) ? (float) ($o['blockSeconds'] ?? 0) : 0.0;
        $this->blockMs = max(0.0, min(is_nan($bs) ? 0.0 : $bs, (float) Rules::$SPEC['decoys']['blockSecondsMax'])) * 1000;
        $this->now = is_callable($o['now'] ?? null) ? $o['now'] : null;
        $this->onError = is_callable($o['onError'] ?? null) ? $o['onError'] : static function (): void {
        };
    }

    /** sha256 hex of a string: turn a planted canary value into the hash you configure */
    public static function canarySha256(string $value): string
    {
        return hash('sha256', $value);
    }

    private function t(): float
    {
        return $this->now ? (float) ($this->now)() : microtime(true) * 1000;
    }

    private static function pathOnly($url): string
    {
        $s = is_string($url) && $url !== '' ? $url : '/';
        if (Rules::isAbsoluteTarget($s)) {
            $s = Rules::absolutePathSearch($s);
        }
        $p = preg_split('/[?#]/', $s, 2)[0];
        return $p === '' ? '/' : $p;
    }

    private function credentials(?array $headers, ?array $raw): array
    {
        $values = [];
        foreach ($this->credHeaders as $n) {
            $values[] = Rules::headerOf($headers, $n);
            $r = $raw[Js::lower($n)] ?? null;
            if (is_array($r)) {
                foreach ($r as $x) {
                    $values[] = $x;
                }
            }
        }
        $ws = '[' . Js::WS_CLASS . ']';
        $out = [];
        $failed = null;
        foreach ($values as $v) {
            if (!is_string($v) || $v === '') {
                continue;
            }
            if (preg_match('//u', $v) !== 1) {
                $v = Js::latin1($v); // header bytes as Node reads them (latin1); never a /u regex on invalid UTF-8
            }
            try {
                $one = $this->credentialOf($v, $ws, $basic);
            } catch (\Throwable $e) {
                $failed = $failed ?? $e; // the other values are still checked
                continue;
            }
            foreach ($one as $x) {
                $out[] = [$x, $basic]; // basic: it came in HTTP Basic credentials (a browser resends those on its own)
            }
        }
        $out = array_values(array_filter($out, static fn ($x) => $x[0] !== ''));
        if ($failed !== null) {
            // a hit in another value still wins; with none, the caller answers uninspectable
            foreach ($out as [$c]) {
                if (isset($this->canaries[self::canarySha256($c)])) {
                    return $out;
                }
            }
            throw $failed;
        }
        return $out;
    }

    /** the credential strings in one header value */
    private function credentialOf(string $v, string $ws, ?bool &$basic = null): array
    {
        $basic = false;
        if (Js::len($v) > 4096) {
            return [];
        }
        if (Rules::m('~^(?:[bB][eE][aA][rR][eE][rR]|[tT][oO][kK][eE][nN])' . $ws . '+([^\n\r\x{2028}\x{2029}]+)$~uD', $v, $m)) {
            return [Js::trim($m[1])];
        }
        if (Rules::m('~^[bB][aA][sS][iI][cC]' . $ws . '+([A-Za-z0-9+/=]+)$~uD', $v, $m)) {
            $t = Js::atob($m[1]);
            if ($t === null) {
                return [];
            }
            $basic = true;
            $parts = explode(':', $t);
            return [$parts[0], implode(':', array_slice($parts, 1))];
        }
        return [Js::trim($v)];
    }

    /** ['decoyId' => id, 'kind' => 'route'|'canary'] or null */
    public function inspect(array $info): ?array
    {
        $p = self::pathOnly($info['path'] ?? $info['url'] ?? null);
        $r = $this->routes[$p] ?? null;
        if ($r === null && strlen($p) > 1 && substr($p, -1) === '/') {
            $r = $this->routes[substr($p, 0, -1)] ?? null;
        }
        // each RAW segment's path parameter (";jsessionid=x", "%3Btoken=y") cut before matching: only an exact route after the cut
        $c = Slam::cutRawParams($p);
        if ($r === null && $c !== $p) {
            $r = $this->routes[$c] ?? null;
            if ($r === null && strlen($c) > 1 && substr($c, -1) === '/') {
                $r = $this->routes[substr($c, 0, -1)] ?? null;
            }
        }
        if ($r !== null) {
            return ['decoyId' => $r, 'kind' => 'route'];
        }
        if ($this->canaries) {
            $h = $info['headers'] ?? null;
            $raw = $info['rawHeaders'] ?? null;
            foreach ($this->credentials(is_array($h) ? $h : null, is_array($raw) ? $raw : null) as [$c, $basic]) {
                $d = $this->canaries[self::canarySha256($c)] ?? null;
                if ($d !== null) {
                    return $basic ? ['decoyId' => $d, 'kind' => 'canary', 'basic' => true] : ['decoyId' => $d, 'kind' => 'canary'];
                }
            }
        }
        return null;
    }

    public function isBlocked(?string $ip): bool
    {
        if (!$ip || !$this->blockMs || !isset($this->blocked[$ip])) {
            return false;
        }
        if ($this->blocked[$ip] <= $this->t()) {
            unset($this->blocked[$ip]);
            return false;
        }
        return true;
    }

    /** one touch: blocks the source locally (blockSeconds). Returns 0: nothing is sent (local-only). */
    public function report(string $decoyId, array $info = []): int
    {
        $ip = $info['ip'] ?? null;
        if (is_string($ip) && $ip !== '' && $this->blockMs) {
            if (count($this->blocked) >= Rules::$SPEC['decoys']['blockTableMax'] && !isset($this->blocked[$ip])) {
                $min = array_keys($this->blocked, min($this->blocked), true)[0];
                unset($this->blocked[$min]);
            }
            $this->blocked[$ip] = $this->t() + $this->blockMs;
        }
        return 0;
    }

    /** the decoy id of a honey record ref, or null (no touch; XDefend::honeyRead() uses it) */
    public function recordOf($ref): ?string
    {
        return is_scalar($ref) ? ($this->records[(string) $ref] ?? null) : null;
    }

    /** call when your code reads a row; true (and a touch) when ref is one of your honey records */
    public function recordRead($ref, array $info = []): bool
    {
        $d = $this->records[(string) $ref] ?? null;
        if ($d === null) {
            return false;
        }
        $this->report($d, $info);
        return true;
    }

    /** the decoy routes (for adapters that serve them) */
    public function routes(): array
    {
        return $this->routes;
    }
}
