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
    /**
     * WHERE a canary was planted (operator config, never read from a request), so a hit says where the value was stolen
     * from. A closed list, the same as client.js CANARY_LOCATIONS (docs/CANARY-LOCATIONS.md): anything else is refused
     * when the decoy guard is built. XDefend.php and Avad.php keep their own copies (tests/CanaryLocationTest.php checks).
     */
    public const CANARY_LOCATIONS = ['env_file', 'client_bundle', 'html_comment', 'api_response', 'db_row', 'log_line', 'config_repo', 'ci_secret'];
    /** real vendor key shapes a canary must never imitate (client.js VENDOR_KEY_PREFIXES, exactly) */
    public const VENDOR_KEY_PREFIXES = ['sk_live_', 'sk_test_', 'rk_live_', 'rk_test_', 'pk_live_', 'pk_test_', 'whsec_', 'akia', 'asia', 'ghp_', 'gho_', 'ghu_', 'ghs_', 'ghr_', 'github_pat_', 'glpat-', 'xoxb-', 'xoxp-', 'xoxa-', 'xoxs-', 'aiza', 'sk-ant-', 'sk-proj-', 'sk-', 'npm_', 'pypi-', 'shpat_', 'shpss_', 'sg.', 'sq0', 'dop_v1_', 'hf_'];
    public const B62 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';

    private array $routes = [];
    /** the routes by their canonical spelling (XD042, canonicalPath) */
    private array $canon = [];
    private array $canaries = [];
    private array $records = [];
    private array $credHeaders;
    private float $blockMs;
    /** @var callable|null */
    private $now;
    /** @var callable */
    private $onError;
    /** @var object|null the decoy reporter (trip), or null: local-only */
    private $reporter = null;
    private array $blocked = [];

    public static function create(array $o = []): self
    {
        return new self($o);
    }

    public function __construct(array $o = [])
    {
        Rules::load();
        $given = array_values(array_intersect(array_keys(array_filter($o, static fn ($v) => $v !== null)), ['reportUrl', 'orgId', 'tripKey', 'fetch']));
        if ($given) {
            throw new \InvalidArgumentException('xdefend: ' . implode(', ', $given) . ": belong to the console package: pass 'reporter' => new XDefend\\Console\\DecoyReporter([...]) (xtarwall/xdefend-console), or leave them out to answer decoys locally");
        }
        // 'reporter' (opt-in, default none = local-only): XDefend\Console\DecoyReporter or any object with trip($decoyId,
        // $request); report() hands each touch to it (python decoys.py, W13C row 79)
        $rep = $o['reporter'] ?? null;
        if ($rep !== null && !(is_object($rep) && method_exists($rep, 'trip'))) {
            throw new \InvalidArgumentException('decoy guard: reporter must be XDefend\Console\DecoyReporter (an object with trip)');
        }
        $this->reporter = $rep;
        $unknown = array_diff(array_keys($o), ['routes', 'canaries', 'records', 'credentialHeaders', 'blockSeconds', 'now', 'onError', 'reporter']);
        if ($unknown) {
            throw new \InvalidArgumentException('xdefend: unknown option(s): ' . implode(', ', $unknown));
        }
        foreach ($o['routes'] ?? [] as $r) {
            self::refuseNonCanonicalRoute((string) $r['path']);
        }
        foreach ($o['routes'] ?? [] as $r) {
            $this->routes[(string) $r['path']] = (string) $r['decoyId'];
            $this->canon[self::canonicalPath((string) $r['path'])] = (string) $r['decoyId'];
        }
        // sha256 -> [decoyId, location|null]. A location (optional) must be on CANARY_LOCATIONS: refused HERE, at config
        // time; the same sha256 given two different locations (null counts) is refused too (a hit would be ambiguous)
        foreach ($o['canaries'] ?? [] as $c) {
            $key = Js::lower((string) $c['sha256']);
            $loc = $c['location'] ?? null;
            if ($loc !== null && !(is_string($loc) && in_array($loc, self::CANARY_LOCATIONS, true))) {
                throw new \InvalidArgumentException('decoy guard: canary ' . json_encode((string) ($c['decoyId'] ?? ''), JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE)
                    . ' location ' . json_encode(is_scalar($loc) ? (is_bool($loc) ? ($loc ? 'true' : 'false') : (string) $loc) : gettype($loc), JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE)
                    . ' is not one of ' . implode(', ', self::CANARY_LOCATIONS) . ' (leave it out for no location)');
            }
            $prev = $this->canaries[$key] ?? null;
            if ($prev !== null && $prev[1] !== $loc) {
                throw new \InvalidArgumentException('decoy guard: canary sha256 ' . substr($key, 0, 12) . '... is given two different locations ('
                    . ($prev[1] ?? 'none') . ', ' . ($loc ?? 'none') . '): mint one value per location (DecoyGuard::mintCanaries)');
            }
            $this->canaries[$key] = [(string) $c['decoyId'], $loc];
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

    /**
     * Mint one DISTINCT canary per location (so one hit names one location). Returns ['plant' => [[decoyId, location,
     * value]], 'canaries' => [[decoyId, sha256, location]]]: plant each value and throw that list away (shown once); pass
     * canaries (no values) to the decoy guard. $o: prefix (REQUIRED: 2-16 characters, a letter first, then letters,
     * digits, _ or -; never a real vendor key shape), idPrefix (default "canary-"), length (random base62 characters,
     * default 32, 16 to 128).
     */
    public static function mintCanaries(array $locations, array $o = []): array
    {
        if ($locations === [] || !array_is_list($locations)) {
            throw new \InvalidArgumentException('mintCanaries: locations must be a non-empty array');
        }
        $prefix = $o['prefix'] ?? null;
        // D: $ never matches before a trailing newline ("abc\n" is refused)
        if (!is_string($prefix) || preg_match('/^[A-Za-z][A-Za-z0-9_-]{1,15}$/D', $prefix) !== 1) {
            throw new \InvalidArgumentException('mintCanaries: prefix is required: 2-16 characters, a letter first, then letters, digits, _ or - (pick one your own services would plausibly use)');
        }
        $lower = strtolower($prefix);
        foreach (self::VENDOR_KEY_PREFIXES as $v) {
            if (str_starts_with($lower, $v)) {
                throw new \InvalidArgumentException('mintCanaries: prefix ' . json_encode($prefix) . " looks like a real vendor key ($v); use a prefix of your own");
            }
        }
        $idPrefix = array_key_exists('idPrefix', $o) && $o['idPrefix'] !== null ? (string) $o['idPrefix'] : 'canary-';
        $len = $o['length'] ?? 32;
        if (!is_int($len) || $len < 16 || $len > 128) {
            throw new \InvalidArgumentException('mintCanaries: length must be an integer from 16 to 128');
        }
        $seen = [];
        $plant = [];
        $canaries = [];
        foreach ($locations as $location) {
            if (!is_string($location) || !in_array($location, self::CANARY_LOCATIONS, true)) {
                throw new \InvalidArgumentException('mintCanaries: location ' . json_encode(is_scalar($location) ? (string) $location : gettype($location)) . ' is not one of ' . implode(', ', self::CANARY_LOCATIONS));
            }
            if (isset($seen[$location])) {
                throw new \InvalidArgumentException("mintCanaries: location $location is listed twice (one canary per location)");
            }
            $seen[$location] = true;
            // rejection sampling: 62 does not divide 256, so bytes >= 248 are drawn again (no modulo bias)
            $out = '';
            while (strlen($out) < $len) {
                foreach (unpack('C*', random_bytes($len)) as $b) {
                    if ($b < 248 && strlen($out) < $len) {
                        $out .= self::B62[$b % 62];
                    }
                }
            }
            $value = $prefix . $out;
            $decoyId = $idPrefix . $location;
            $plant[] = ['decoyId' => $decoyId, 'location' => $location, 'value' => $value];
            $canaries[] = ['decoyId' => $decoyId, 'sha256' => self::canarySha256($value), 'location' => $location];
        }
        return ['plant' => $plant, 'canaries' => $canaries];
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

    /**
     * the credential strings the configured headers present, each [value, basic, header, scheme] (client.js
     * credentialsOf): basic = it came in HTTP Basic credentials; header = the configured header name it came in, ASCII
     * lower-case (a repeated header's raw values too); scheme = 'bearer' | 'token' | 'basic' | 'plain'
     */
    private function credentials(?array $headers, ?array $raw): array
    {
        $values = [];
        foreach ($this->credHeaders as $n) {
            $header = Js::lower((string) $n);
            $values[] = [Rules::headerOf($headers, (string) $n), $header];
            $r = $raw[Js::lower((string) $n)] ?? null;
            if (is_array($r)) {
                foreach ($r as $x) {
                    $values[] = [$x, $header];
                }
            }
        }
        $ws = '[' . Js::WS_CLASS . ']';
        $out = [];
        $failed = null;
        foreach ($values as [$v, $header]) {
            if (!is_string($v) || $v === '') {
                continue;
            }
            if (preg_match('//u', $v) !== 1) {
                $v = Js::latin1($v); // header bytes as Node reads them (latin1); never a /u regex on invalid UTF-8
            }
            try {
                $one = $this->credentialOf($v, $ws, $basic, $scheme);
            } catch (\Throwable $e) {
                $failed = $failed ?? $e; // the other values are still checked
                continue;
            }
            foreach ($one as $x) {
                $out[] = [$x, $basic, $header, $scheme]; // basic: it came in HTTP Basic credentials (a browser resends those on its own)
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
    private function credentialOf(string $v, string $ws, ?bool &$basic = null, ?string &$scheme = null): array
    {
        $basic = false;
        $scheme = 'plain';
        if (Js::len($v) > 4096) {
            return [];
        }
        if (Rules::m('~^([bB][eE][aA][rR][eE][rR]|[tT][oO][kK][eE][nN])' . $ws . '+([^\n\r\x{2028}\x{2029}]+)$~uD', $v, $m)) {
            $scheme = Js::lower($m[1]);
            return [Js::trim($m[2])];
        }
        if (Rules::m('~^[bB][aA][sS][iI][cC]' . $ws . '+([A-Za-z0-9+/=]+)$~uD', $v, $m)) {
            $t = Js::atob($m[1]);
            if ($t === null) {
                return [];
            }
            $basic = true;
            $scheme = 'basic';
            $parts = explode(':', $t);
            return [$parts[0], implode(':', array_slice($parts, 1))];
        }
        return [Js::trim($v)];
    }

    /** headers a cross-site page can make a browser send without a preflight the app allows: client.js BROWSER_SENDABLE */
    public const BROWSER_SENDABLE = ['cookie', 'accept', 'accept-language', 'content-language', 'content-type'];

    /**
     * how strongly a canary match proves a scripted use (client.js presentationRank): 0 = a header a browser cannot send
     * on its own (x-api-key, Bearer / Token, any other header), 1 = a Basic credential, 2 = a cookie / CORS-safelisted
     * header. The lowest rank wins; a tie keeps the first match in credentialHeaders order.
     */
    public static function presentationRank(string $scheme, string $header): int
    {
        return $scheme === 'basic' ? 1 : (in_array($header, self::BROWSER_SENDABLE, true) ? 2 : 0);
    }

    /**
     * the request info a report carries, with the header + scheme that presented a canary ('presentedHeader' /
     * 'presentedScheme'; a route or honey-record hit carries none): client.js presented(). The PHP decoy guard is
     * local-only, so a wrapper that sends touches with XDefend\Console\DecoyReporter calls
     * $reporter->trip($hit['decoyId'], DecoyGuard::presented($info, $hit)); the console can then tell a scripted canary
     * use from one a cross-site page can make a browser send.
     */
    public static function presented(array $info, ?array $hit): array
    {
        if ($hit === null || ($hit['kind'] ?? null) !== 'canary' || !is_string($hit['header'] ?? null)) {
            return $info;
        }
        $info['presentedHeader'] = $hit['header'];
        $info['presentedScheme'] = $hit['scheme'] ?? null;
        return $info;
    }

    /**
     * ['decoyId' => id, 'kind' => 'route'|'canary', 'header' => ?, 'scheme' => ?, 'basic' => true?, 'location' =>
     * configured location?] or null. A canary hit's header (the configured header that presented it, lower-case) and
     * scheme ('bearer' | 'token' | 'basic' | 'plain') are client.js inspect()'s: every presented credential is checked and
     * the strongest match is reported (presentationRank), so a canary also sent in a header a browser cannot send on its
     * own is never reported as its cookie / Basic copy. Pass them on with DecoyGuard::presented($info, $hit).
     */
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
        // the raw path's canonical form (XD042: raw ';' cut, unreserved escapes, "//", "." and ".."), the same in all 8 ports
        if ($r === null) {
            $k = self::canonicalPath($p);
            $r = $this->canon[$k] ?? null;
            if ($r === null && strlen($k) > 1 && substr($k, -1) === '/') {
                $r = $this->canon[substr($k, 0, -1)] ?? null;
            }
        }
        if ($r !== null) {
            return ['decoyId' => $r, 'kind' => 'route'];
        }
        return $this->canaryOf($info);
    }

    /**
     * the canary hit a request presents (the strongest match, inspect()'s fields), whatever its path, or null. The live
     * guard asks it for a decoy ROUTE hit (W13C row 79): a route + canary request is reported as both (the route, then
     * the canary with presented()), and the answer stays the route's 404.
     */
    public function canaryOf(array $info): ?array
    {
        if ($this->canaries) {
            $h = $info['headers'] ?? null;
            $raw = $info['rawHeaders'] ?? null;
            $best = null;
            $bestRank = 3;
            foreach ($this->credentials(is_array($h) ? $h : null, is_array($raw) ? $raw : null) as [$c, $basic, $header, $scheme]) {
                $m = $this->canaries[self::canarySha256($c)] ?? null;
                if ($m === null) {
                    continue;
                }
                $rank = self::presentationRank($scheme, $header);
                if ($rank < $bestRank) {
                    // location only when one was configured: an existing config (no location) gets exactly today's hit fields
                    $best = ['decoyId' => $m[0], 'kind' => 'canary', 'header' => $header, 'scheme' => $scheme];
                    if ($basic) {
                        $best['basic'] = true;
                    }
                    if ($m[1] !== null) {
                        $best['location'] = $m[1];
                    }
                    $bestRank = $rank;
                }
            }
            if ($best !== null) {
                return $best;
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

    /**
     * one touch: blocks the source locally (blockSeconds), then hands it to the reporter (when one was given), which only
     * queues it (sent at shutdown, after the response). Returns 0. A reporter that throws reaches onError, never the caller.
     */
    public function report(string $decoyId, array $info = []): int
    {
        try {
            return $this->reportLocal($info);
        } finally {
            if ($this->reporter !== null) {
                try {
                    $this->reporter->trip($decoyId, $info);
                } catch (\Throwable $e) {
                    ($this->onError)($e);
                }
            }
        }
    }

    private function reportLocal(array $info): int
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

    /**
     * XD042: the ONE decoy-path canonical form, the same in all 8 ports (conformance/README.md "Decoy path canonical form",
     * replayed from conformance/decoy-path-cases.json). Split on a literal '/' only; per segment cut at the first RAW ';'
     * (an encoded %3B stays literal); decode ONLY an unreserved escape (%61 -> a), one pass; drop "" and "." segments, ".."
     * pops one (never above the root); a trailing '/' when the LAST segment (after cut and decode) is "", "." or "..".
     * %2F, %5C, a backslash and %3B never become structure. A path not starting with '/' is left as it is. Case is kept.
     */
    /**
     * XD042B: a decoy route whose canonical form is not the route itself is refused at config time: the canonical lookup
     * would make it trap that other path ("/..;/" -> "/", "/.;/admin" -> "/admin"). The same rule and message in all 8
     * ports and the front door (conformance/decoy-path-cases.json routeChecks).
     */
    private static function refuseNonCanonicalRoute(string $r): void
    {
        // XD045: "/" is canonical, but a decoy there traps every visitor of the homepage (by explicit config): refused too
        if ($r === '/') {
            throw new \InvalidArgumentException('decoy guard: route "/" is the site root: every visitor of the homepage would be trapped; configure a path no real visitor uses, such as "/admin-old"');
        }
        $c = self::canonicalPath($r);
        if ($c !== $r) {
            $q = static fn (string $v): string => (string) json_encode($v, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
            throw new \InvalidArgumentException('decoy guard: route ' . $q($r) . ' is not a plain path: it resolves to ' . $q($c)
                . " (dot segments, ';' parameters, repeated '/' and %XX of unreserved characters are resolved before matching), so requests to "
                . $q($c) . ' would be trapped; configure the resolved path itself');
        }
    }

    public static function canonicalPath(string $p): string
    {
        if ($p === '' || $p[0] !== '/') {
            return $p;
        }
        $out = [];
        $trailing = false;
        foreach (array_slice(explode('/', $p), 1) as $raw) {
            $semi = strpos($raw, ';');
            if ($semi !== false) {
                $raw = substr($raw, 0, $semi);
            }
            $seg = (string) preg_replace_callback('/%([0-9A-Fa-f]{2})/', static function (array $m): string {
                $ch = chr((int) hexdec($m[1]));
                return preg_match('/\A[A-Za-z0-9\-._~]\z/', $ch) === 1 ? $ch : $m[0];
            }, $raw);
            if ($seg === '' || $seg === '.') {
                $trailing = true;
                continue;
            }
            if ($seg === '..') {
                array_pop($out);
                $trailing = true;
                continue;
            }
            $out[] = $seg;
            $trailing = false;
        }
        return '/' . implode('/', $out) . ($trailing && $out !== [] ? '/' : '');
    }
}
