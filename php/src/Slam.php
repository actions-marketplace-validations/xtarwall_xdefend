<?php

declare(strict_types=1);

namespace XDefend;

/**
 * The slam comparison, ported from guard.js (canonPath / slamPath / slamReadings / slamFolds / cutRawParams /
 * reportPath) and the Go / Rust / Ruby ports. NO network code. The case folds use resources/case.txt (generated from V8
 * by resources/gen-case.mjs), so they equal JS toLowerCase / toUpperCase with no mbstring or intl (CI runs `php -n`).
 */
final class Slam
{
    /** at most this many front-controller (*.php/...) readings per reading; more = unreadable under a slam */
    public const PHP_SPLIT_MAX = 16;

    public const MAX = 100;
    public const BODY_RULES = ['ssrf.metadata-host', 'money.negative-amount'];
    public const DEPTH_MAX = 10000; // JSON.stringify throws on a deeper body in JS: unreadable, never matched on a cut text
    private const RAW_PARAM = '/;|%(?:25)*3b/i';
    private const UUID = '/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/D';
    private const METHOD = '/^[A-Z]{3,7}$/D';

    /** @var array<string,string>|null one UTF-8 character => JS toLowerCase of it (where it differs) */
    private static ?array $lower = null;
    /** @var array<string,string> one UTF-8 character => JS toUpperCase of it (where it differs and is one code point) */
    private static array $upper = [];
    /** @var list<array{0:int,1:int}> */
    private static array $cased = [];
    /** @var list<array{0:int,1:int}> */
    private static array $ignorable = [];

    private static function load(): void
    {
        if (self::$lower !== null) {
            return;
        }
        $lower = [];
        $text = file_get_contents(__DIR__ . '/../resources/case.txt');
        if ($text === false) {
            throw new \RuntimeException('xdefend: resources/case.txt missing');
        }
        foreach (explode("\n", $text) as $line) {
            if ($line === '' || $line[0] === '#') {
                continue;
            }
            $f = explode(' ', $line);
            $a = hexdec($f[1]);
            if ($f[0] === 'L' || $f[0] === 'U') {
                $to = '';
                for ($i = 2, $n = count($f); $i < $n; $i++) {
                    $to .= Js::chr((int) hexdec($f[$i]));
                }
                if ($f[0] === 'L') {
                    $lower[Js::chr((int) $a)] = $to;
                } else {
                    self::$upper[Js::chr((int) $a)] = $to;
                }
            } elseif ($f[0] === 'C') {
                self::$cased[] = [(int) $a, (int) hexdec($f[2])];
            } elseif ($f[0] === 'I') {
                self::$ignorable[] = [(int) $a, (int) hexdec($f[2])];
            }
        }
        self::$lower = $lower;
    }

    /** @return list<string> the UTF-8 characters of a (scrubbed) string */
    private static function chars(string $s): array
    {
        $r = preg_split('//u', $s, -1, PREG_SPLIT_NO_EMPTY);
        return $r === false ? str_split($s) : $r;
    }

    private static function inRanges(array $ranges, int $cp): bool
    {
        $lo = 0;
        $hi = count($ranges) - 1;
        while ($lo <= $hi) {
            $mid = ($lo + $hi) >> 1;
            if ($cp < $ranges[$mid][0]) {
                $hi = $mid - 1;
            } elseif ($cp > $ranges[$mid][1]) {
                $lo = $mid + 1;
            } else {
                return true;
            }
        }
        return false;
    }

    private static function cp(string $ch): int
    {
        $c = Js::codePoints($ch);
        return $c[0] ?? 0;
    }

    /** JS String.prototype.toLowerCase (full mapping: U+0130 -> "i" + U+0307, Final_Sigma by context) */
    public static function jsLower(string $s): string
    {
        if (Js::isAscii($s)) {
            return Js::lower($s);
        }
        self::load();
        $cs = self::chars($s);
        $out = '';
        foreach ($cs as $i => $c) {
            if ($c === "\u{03a3}") {
                $out .= self::finalSigma($cs, $i) ? "\u{03c2}" : "\u{03c3}";
            } else {
                $out .= self::$lower[$c] ?? $c;
            }
        }
        return $out;
    }

    private static function finalSigma(array $cs, int $i): bool
    {
        $j = $i - 1;
        while ($j >= 0 && self::inRanges(self::$ignorable, self::cp($cs[$j]))) {
            $j--;
        }
        if ($j < 0 || !self::inRanges(self::$cased, self::cp($cs[$j]))) {
            return false;
        }
        $k = $i + 1;
        $n = count($cs);
        while ($k < $n && self::inRanges(self::$ignorable, self::cp($cs[$k]))) {
            $k++;
        }
        return $k >= $n || !self::inRanges(self::$cased, self::cp($cs[$k]));
    }

    /** the first code point of JS toLowerCase of one character (guard.js lowerCp) */
    private static function lowerCp(string $c): string
    {
        $l = self::$lower[$c] ?? null;
        if ($l === null) {
            return $c;
        }
        $first = self::chars($l);
        return $first[0] ?? $l;
    }

    /** F2: each code point lowercased on its own (U+0130 -> "i", a sigma always "σ") */
    public static function lowerEach(string $s): string
    {
        self::load();
        $out = '';
        foreach (self::chars($s) as $c) {
            $out .= self::lowerCp($c);
        }
        return $out;
    }

    /** F3: each code point upper-cased on its own (a multi-code-point uppercase leaves it as is), then F2 */
    public static function upperLowerEach(string $s): string
    {
        self::load();
        $out = '';
        foreach (self::chars($s) as $c) {
            $out .= self::lowerCp(self::$upper[$c] ?? $c);
        }
        return $out;
    }

    /** @return list<string> the folded forms of a case-preserved canonical path: [F1, F2, F3] or [p] (case-sensitive) */
    public static function folds(string $p, bool $caseSensitive): array
    {
        if ($caseSensitive) {
            return [$p];
        }
        if (Js::isAscii($p)) {
            $l = Js::lower($p);
            return [$l, $l, $l];
        }
        return [self::jsLower($p), self::lowerEach($p), self::upperLowerEach($p)];
    }

    /** @return list<string> */
    private static function segs(string $p): array
    {
        return explode('/', str_replace('\\', '/', $p));
    }

    private static function cutAt(string $s, string $c): string
    {
        $i = strpos($s, $c);
        return $i === false ? $s : substr($s, 0, $i);
    }

    /** the ONE canonical form a slam compares (each side percent-decoded once already) */
    public static function canonPath(string $p, bool $caseSensitive = false): string
    {
        $out = [];
        foreach (self::segs($p) as $raw) {
            $seg = self::cutAt($raw, ';');
            if ($seg === '' || $seg === '.') {
                continue;
            }
            if ($seg === '..') {
                array_pop($out);
                continue;
            }
            $out[] = $seg;
        }
        $c = '/' . implode('/', $out);
        return $caseSensitive ? $c : self::jsLower($c);
    }

    /** a slam path in its canonical form; null = refused ("/", empty, a wildcard, query or fragment, whitespace, > 256) */
    public static function slamPath($p, bool $caseSensitive = false): ?string
    {
        if (!is_string($p)) {
            return null;
        }
        try {
            $p = Js::scrub($p);
            $n = Js::len($p);
            if ($n < 2 || $n > 256 || strncmp($p, '/', 1) !== 0 || preg_match('/[?#*' . Js::WS_CLASS . ']/u', $p) !== 0) {
                return null;
            }
            $c = self::canonPath(Rules::requestContext(['method' => 'GET', 'url' => $p, 'headers' => []])->path, $caseSensitive);
            return Js::len($c) >= 2 && strncmp($c, '/', 1) === 0 && preg_match('/[*' . Js::WS_CLASS . ']/u', $c) === 0 ? $c : null;
        } catch (\Throwable $e) {
            return null;
        }
    }

    /** @return list<string> R1 = canonPath; R2 = dots resolved with ;params KEPT, then params cut, empties dropped */
    public static function readings(string $p): array
    {
        $r1 = self::canonPath($p, true);
        $kept = [];
        foreach (self::segs($p) as $seg) {
            if ($seg === '' || $seg === '.') {
                continue;
            }
            if ($seg === '..') {
                array_pop($kept);
                continue;
            }
            $kept[] = $seg;
        }
        $cut = array_values(array_filter(array_map(static fn ($s) => self::cutAt($s, ';'), $kept), static fn ($s) => $s !== ''));
        $r2 = '/' . implode('/', $cut);
        return $r1 === $r2 ? [$r1] : [$r1, $r2];
    }

    /** each RAW path segment cut at its first raw or encoded ';' (before any percent-decoding) */
    public static function cutRawParams(string $raw): string
    {
        if (preg_match(self::RAW_PARAM, $raw) !== 1) {
            return $raw;
        }
        return implode('/', array_map(static function (string $s): string {
            return preg_match(self::RAW_PARAM, $s, $m, PREG_OFFSET_CAPTURE) === 1 ? substr($s, 0, $m[0][1]) : $s;
        }, explode('/', $raw)));
    }

    /** whether a request target carries a path parameter (a raw or encoded ';' in its raw path, or any ';' when the
     *  adapter rebuilt it from an already-decoded path): only then can the decoded event path hold one */
    public static function hasPathParam($url, bool $decoded = false): bool
    {
        if (!is_string($url)) {
            return false;
        }
        return preg_match(self::RAW_PARAM, self::rawPathOf($url)) === 1 || ($decoded && strpos($url, ';') !== false);
    }

    /** the raw path of a request target: absolute form resolved, query and fragment cut, never decoded */
    public static function rawPathOf(?string $url): string
    {
        $raw = ($url === null || $url === '') ? '/' : $url;
        if (Rules::isAbsoluteTarget($raw)) {
            $raw = Rules::absolutePathSearch($raw);
        }
        $i = strcspn($raw, '?#');
        return substr($raw, 0, $i);
    }

    /** the raw ;params reading (cut at a raw or encoded ';', decoded once); null without one */
    public static function rawReading(string $url): ?string
    {
        $raw = self::rawPathOf($url);
        if (preg_match(self::RAW_PARAM, $raw) !== 1) {
            return null;
        }
        return Js::lenientDecode(self::cutRawParams($raw));
    }

    /** the second raw reading: each raw segment cut ONLY at a literal ';', decoded once; null without a literal ';' */
    public static function literalReading(string $url): ?string
    {
        $raw = self::rawPathOf($url);
        if (strpos($raw, ';') === false) {
            return null;
        }
        return Js::lenientDecode(implode('/', array_map(static fn ($s) => self::cutAt($s, ';'), explode('/', $raw))));
    }

    /** the event path shape: starts with '/', printable ASCII only, at most 512 characters */
    public static function eventPath($p): string
    {
        if (!is_string($p) || strncmp($p, '/', 1) !== 0) {
            $p = '/';
        }
        $p = Js::slice((string) preg_replace('/[^!-~]/', '', $p), 512);
        return $p === '' ? '/' : $p;
    }

    /**
     * the path a reporter gets, built from the RAW target: absolute form resolved, query and fragment cut, capped at
     * the path cap, each raw segment cut at its first raw or encoded ';', decoded, any decoded ';' cut too, then the
     * event path shape. $decoded: the adapter rebuilt the target from an already-decoded path: cut from the first ';'.
     */
    public static function reportPath($url, bool $decoded = false): string
    {
        Rules::load(); // a DecoyReporter may run where no guard was built yet (XD039C L4: pathMax unset = path '/')
        try {
            $url = is_string($url) ? Js::scrub($url) : '/';
            $raw = Js::slice(self::rawPathOf($url), (int) Rules::$C['pathMax']);
            if ($decoded) {
                $raw = self::cutAt($raw, ';');
            }
            $s = array_map(static fn ($x) => self::cutAt($x, ';'), explode('/', Js::lenientDecode(self::cutRawParams($raw))));
            return self::eventPath(implode('/', $s));
        } catch (\Throwable $e) {
            return '/';
        }
    }

    /** @return list<list<string>> every reading of a request under every fold */
    public static function requestForms(array $paths, string $url, bool $caseSensitive, bool &$phpOverflow = false): array
    {
        $phpOverflow = false;
        $rd = [];
        foreach ($paths as $p) {
            foreach (self::readings($p) as $r) {
                $rd[$r] = true;
            }
        }
        foreach ([self::rawReading($url), self::literalReading($url)] as $rr) {
            if ($rr !== null) {
                foreach (self::readings($rr) as $r) {
                    $rd[$r] = true;
                }
            }
        }
        // a front controller (Symfony / Laravel getPathInfo(), plain PHP PATH_INFO, nginx try_files): /index.php/admin,
        // /a.php/../index.php/admin and /x.php/index.php/admin all route as /admin, so each reading (dots already
        // resolved, ;params already cut) also gives the rest after EVERY *.php segment (AUTO-SEC-XD039 item 3, XD039C M1)
        foreach (array_keys($rd) as $r) {
            // counted on the SAME canonical reading afterPhp() splits: more *.php segments than it reads = the caller
            // refuses (a slam cannot read this target whole)
            $phpOverflow = $phpOverflow || self::phpOverflow((string) $r);
            foreach (self::afterPhp((string) $r) as $x) {
                $rd[$x] = true;
            }
        }
        return array_map(static fn ($r) => self::folds((string) $r, $caseSensitive), array_keys($rd));
    }

    /** @return list<string> the path after each *.php segment of a resolved reading (nothing after the last one) */
    /** more than PHP_SPLIT_MAX non-final *.php segments in this reading (the afterPhp() split would be cut short) */
    public static function phpOverflow(string $r): bool
    {
        $c = 0;
        foreach (array_slice(explode('/', ltrim($r, '/')), 0, -1) as $seg) {
            if (strlen($seg) >= 4 && strcasecmp(substr($seg, -4), '.php') === 0 && ++$c > self::PHP_SPLIT_MAX) {
                return true;
            }
        }
        return false;
    }

    public static function afterPhp(string $r): array
    {
        $segs = explode('/', ltrim($r, '/'));
        $out = [];
        $n = count($segs);
        for ($i = 0; $i < $n - 1 && count($out) < self::PHP_SPLIT_MAX; $i++) {
            if (strlen($segs[$i]) >= 4 && strcasecmp(substr($segs[$i], -4), '.php') === 0) {
                $out[] = '/' . implode('/', array_slice($segs, $i + 1));
            }
        }
        return $out; // bounded (AUTO-SEC-XD039C item 1); a target with more *.php segments is unreadable(), refused under a slam
    }

    public static function foldHit(array $forms, array $slam): bool
    {
        foreach ($forms as $f) {
            foreach ($f as $i => $x) {
                if (isset($slam['folds'][$i]) && $x === $slam['folds'][$i]) {
                    return true;
                }
            }
        }
        return false;
    }

    public static function methodHit(array $slam, string $m): bool
    {
        return $slam['method'] === $m || ($slam['method'] === 'GET' && $m === 'HEAD');
    }

    /** a raw target a slam cannot read whole: a raw '#' anywhere, or a raw path past the path cap (UTF-16 units) */
    public static function unreadable(string $url): bool
    {
        if (strpos($url, '#') !== false) {
            return true;
        }
        $raw = Rules::isAbsoluteTarget($url) ? Rules::absolutePathSearch($url) : $url;
        $path = self::cutAt($raw, '?');
        // more *.php segments than the front-controller split reads (afterPhp) = a target a slam cannot read whole
        if (preg_match_all('~\.php/~i', rawurldecode(rawurldecode($path))) > self::PHP_SPLIT_MAX) {
            return true;
        }
        return Js::len($path) > Rules::$C['pathMax'];
    }

    /** a raw query past the query cap the rules read (refused while a slammed RULE covers the request) */
    public static function queryLong(string $url): bool
    {
        $raw = $url === '' ? '/' : $url;
        if (Rules::isAbsoluteTarget($raw)) {
            $raw = Rules::absolutePathSearch($raw);
        }
        $raw = self::cutAt($raw, '#');
        $q = strpos($raw, '?');
        return $q !== false && Js::len(substr($raw, $q + 1)) > Rules::$C['queryMax'];
    }

    /** an absolute-form target read two ways: an empty authority, a '\' in it, or WHATWG path != the raw text after it */
    public static function absoluteSplit(string $url): bool
    {
        if (!Rules::isAbsoluteTarget($url)) {
            return false;
        }
        $rest = substr($url, strpos($url, '://') + 3);
        $ai = strcspn($rest, '/?#');
        $auth = substr($rest, 0, $ai);
        if ($auth === '' || strpos($auth, '\\') !== false) {
            return true;
        }
        if ($ai >= strlen($rest)) {
            $after = '/';
        } elseif ($rest[$ai] === '/') {
            $after = substr($rest, $ai);
        } else {
            $after = '/' . substr($rest, $ai);
        }
        $w = Rules::whatwgPathSearch($url);
        if ($w === null) {
            return false;
        }
        $read = static fn (string $s): string => self::canonPath(Js::lenientDecode(substr($s, 0, strcspn($s, '?#'))), true);
        return $read($w) !== $read($after);
    }

    /** JS Number(v) for a decoded JSON value; $present false = undefined (NaN) */
    public static function jsNum($v, bool $present = true): float
    {
        if (!$present) {
            return NAN;
        }
        if ($v === null || $v === false) {
            return 0.0;
        }
        if (is_array($v)) {
            if ($v === []) {
                return 0.0;
            }
            if (!array_is_list($v) || count($v) > 1) {
                return NAN;
            }
            $e = $v[0];
            return $e === null ? 0.0 : (is_string($e) || is_int($e) || is_float($e) || is_array($e) ? self::jsNum($e) : NAN);
        }
        return XDefend::jsNumber($v);
    }

    public static function jsClamp($v, bool $present, array $spec): float
    {
        $n = self::jsNum($v, $present);
        if (!is_finite($n)) {
            return (float) $spec['default'];
        }
        return (float) max($spec['min'], min($n, $spec['max']));
    }

    /**
     * the slam list of a verified answer bounded again: at most 100, uuid ids, a known rule id and/or a refused-if-broad
     * path, the one method proven (HEAD read as GET), 1 s .. a day; an entry with anything wrong is dropped whole
     * @return list<array{id:string,path:?string,method:string,ruleId:?string,until:float,folds:?list<string>}>
     */
    public static function parse(array $list, float $t, bool $caseSensitive): array
    {
        $out = [];
        $spec = ['default' => 0, 'min' => 0, 'max' => 86400];
        foreach (array_slice(array_values($list), 0, self::MAX) as $s) {
            if ($s instanceof \stdClass) {
                $s = get_object_vars($s);
            }
            if (!is_array($s) || ($s !== [] && array_is_list($s))) {
                continue;
            }
            $id = $s['id'] ?? null;
            if (!is_string($id) || preg_match(self::UUID, $id) !== 1) {
                continue;
            }
            $ms = self::jsClamp($s['seconds'] ?? null, array_key_exists('seconds', $s), $spec) * 1000;
            if (!($ms > 0)) {
                continue;
            }
            $rv = $s['ruleId'] ?? null;
            $pv = $s['path'] ?? null;
            $ruleId = is_string($rv) && in_array($rv, Rules::$IDS, true) ? $rv : null;
            $path = $pv === null ? null : self::slamPath($pv, $caseSensitive);
            if (($rv !== null && $ruleId === null) || ($pv !== null && $path === null) || ($ruleId === null && $path === null)) {
                continue;
            }
            $m = $s['method'] ?? null;
            if (!is_string($m) || preg_match(self::METHOD, $m) !== 1) {
                continue;
            }
            if ($m === 'HEAD') {
                $m = 'GET';
            }
            $folds = $path !== null ? self::folds((string) self::slamPath($pv, true), $caseSensitive) : null;
            $out[] = ['id' => $id, 'path' => $path, 'raw' => $path !== null ? $pv : null, 'method' => $m, 'ruleId' => $ruleId, 'until' => $t + $ms, 'folds' => $folds];
        }
        return $out;
    }

    /** nesting deeper than DEPTH_MAX (JS JSON.stringify throws) or an object cycle: the body cannot be read whole */
    public static function tooDeep($v, int $depthMax = self::DEPTH_MAX): bool
    {
        $todo = [[$v, 1]];
        $seen = [];
        while ($todo) {
            [$x, $d] = array_pop($todo);
            if (!is_array($x) && !($x instanceof \stdClass)) {
                continue;
            }
            if ($d > $depthMax) {
                return true;
            }
            if ($x instanceof \stdClass) {
                $oid = spl_object_id($x);
                if (isset($seen[$oid])) {
                    return true;
                }
                $seen[$oid] = true;
                $x = get_object_vars($x);
            }
            foreach ($x as $y) {
                if (is_array($y) || $y instanceof \stdClass) {
                    $todo[] = [$y, $d + 1];
                }
            }
        }
        return false;
    }
}
