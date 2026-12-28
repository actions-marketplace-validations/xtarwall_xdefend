<?php

declare(strict_types=1);

namespace XDefend;

/**
 * XDefend request rules, ported from rules.js (the Python port, python/xdefend/rules.py, is the closest reference).
 *
 * Every number, set, pattern and answer comes from the bundled resources/rules.json, generated from the JavaScript rules
 * (scripts/export-rules.mjs). Patterns are the `portable` dialect compiled for PCRE: `u` (UTF-8), `D` ($ = end of input
 * only), never `i` (ASCII letters are written as [xX] pairs), and every \b rewritten as an ASCII word boundary (PHP's
 * `u` also turns on Unicode word classes, which would make \b differ from JS). sqliTautology runs its RE2 route (no
 * caseless backreference). Every match goes through Rules::m(): a PCRE error throws RegexError, never "no match".
 * No network code.
 */
final class Rules
{
    public const UNINSPECTABLE = 'body.uninspectable';
    public const TOO_LARGE = 'body.too-large';
    public const ENCODING = 'body.encoding';
    public const UNSCANNED = 'body.unscanned';

    /** @var array<string,mixed> */
    public static array $SPEC = [];
    /** @var array<string,string> compiled PCRE source per pattern name */
    public static array $P = [];
    /** @var array<string,mixed> */
    public static array $C = [];
    /** @var list<string> rule ids in match order */
    public static array $IDS = [];

    private static bool $loaded = false;
    private static string $tautology = '';
    private static array $metaV4 = [];
    private static int $llBase = 0;
    private static int $llSize = 0;
    private static array $metaV6 = [];
    private static array $v6Net = [];
    private static int $v6NetBits = 0;
    private static array $ignored = [];
    private static string $ignoredClass = '';

    public const MARK = "\u{ffff}";
    public const QUOTE = "\u{fffe}";
    private const WB = '(?:(?<=[0-9A-Za-z_])(?![0-9A-Za-z_])|(?<![0-9A-Za-z_])(?=[0-9A-Za-z_]))';
    private const NWB = '(?:(?<=[0-9A-Za-z_])(?=[0-9A-Za-z_])|(?<![0-9A-Za-z_])(?![0-9A-Za-z_]))';

    public static function load(): void
    {
        if (self::$loaded) {
            return;
        }
        $text = file_get_contents(__DIR__ . '/../resources/rules.json');
        $spec = json_decode((string) $text, true, 512, JSON_THROW_ON_ERROR);
        if (($spec['format'] ?? null) !== 'xdefend-rules' || ($spec['formatVersion'] ?? null) !== 1) {
            throw new \RuntimeException('xdefend: rules.json has a format this version does not read');
        }
        self::$SPEC = $spec;
        self::$C = $spec['constants'];
        foreach ($spec['patterns'] as $name => $p) {
            self::$P[$name] = self::compile($p['portable']);
        }
        self::$tautology = self::compile('\\G(?:' . $spec['patterns']['sqliTautology']['re2Portable'] . ')');
        $rules = $spec['rules'];
        usort($rules, static fn ($a, $b) => $a['order'] <=> $b['order']);
        self::$IDS = array_map(static fn ($r) => $r['id'], $rules);
        foreach (self::$IDS as $id) {
            if (!in_array($id, self::KNOWN, true)) {
                throw new \RuntimeException('xdefend: rules.json names a rule this version does not implement: ' . $id);
            }
        }
        foreach (self::$C['metadataV4'] as $a) {
            self::$metaV4[self::parseV4($a)] = true;
        }
        [$a, $bits] = explode('/', self::$C['linkLocalV4']);
        self::$llBase = self::parseV4($a);
        self::$llSize = 2 ** (32 - (int) $bits);
        self::$metaV6 = self::parseV6(self::$C['metadataV6']);
        [$n, $nb] = explode('/', self::$C['metadataV6Net']);
        self::$v6Net = self::parseV6($n);
        self::$v6NetBits = (int) $nb;
        $cls = '';
        foreach (self::$C['hostIgnored'] as [$lo, $hi]) {
            self::$ignored[] = [$lo, $hi];
            $cls .= $lo === $hi ? sprintf('\\x{%x}', $lo) : sprintf('\\x{%x}-\\x{%x}', $lo, $hi);
        }
        self::$ignoredClass = '/[' . $cls . ']/u';
        self::$loaded = true;
    }

    private const KNOWN = ['probe.secret-file', 'sqli.tautology', 'sqli.union-select', 'sqli.stacked-query', 'sqli.time-delay',
        'traversal.parent-dir', 'ssrf.metadata-host', 'xss.script-tag', 'authz.jwt-alg-none', 'encoding.overlong',
        'money.negative-amount', 'probe.scanner-ua'];

    /** the portable dialect as a PCRE pattern */
    public static function compile(string $src): string
    {
        $out = '';
        $inClass = false;
        $n = strlen($src);
        for ($i = 0; $i < $n; $i++) {
            $c = $src[$i];
            if ($c === '\\') {
                $e = substr($src, $i, 2);
                $i++;
                if (!$inClass && $e === '\\b') {
                    $out .= self::WB;
                } elseif (!$inClass && $e === '\\B') {
                    $out .= self::NWB;
                } elseif ($e === '\\~') {
                    $out .= '\\~';
                } else {
                    $out .= $e;
                }
                continue;
            }
            if ($inClass) {
                if ($c === ']') {
                    $inClass = false;
                }
            } elseif ($c === '[') {
                $inClass = true;
                // a ']' right after '[' or '[^' is a literal in JS too
            }
            $out .= $c === '~' ? '\\~' : $c;
        }
        return '~' . $out . '~uD';
    }

    /** preg_match that never fails silently: a PCRE error throws RegexError */
    public static function m(string $re, string $s, ?array &$m = null, int $flags = 0, int $offset = 0): bool
    {
        $r = preg_match($re, $s, $m, $flags, $offset);
        if ($r === false) {
            throw new RegexError('xdefend: regex engine error ' . preg_last_error() . ' (' . preg_last_error_msg() . ')');
        }
        return $r === 1;
    }

    public static function all(string $re, string $s): array
    {
        $r = preg_match_all($re, $s, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE);
        if ($r === false) {
            throw new RegexError('xdefend: regex engine error ' . preg_last_error() . ' (' . preg_last_error_msg() . ')');
        }
        return $m;
    }

    public static function sub(string $re, string $repl, string $s, int $limit = -1): string
    {
        $r = preg_replace($re, $repl, $s, $limit);
        if ($r === null) {
            throw new RegexError('xdefend: regex engine error ' . preg_last_error());
        }
        return $r;
    }

    public static function test(string $name, string $s, int $offset = 0): bool
    {
        return self::m(self::$P[$name], $s, $m, 0, $offset);
    }

    public static function split(string $re, string $s): array
    {
        $r = preg_split($re, $s);
        if ($r === false) {
            throw new RegexError('xdefend: regex engine error ' . preg_last_error());
        }
        return $r;
    }

    // ---- IPv4 / IPv6 (rules.js parseV4, parseV6) -------------------------------------------------------------------

    /** IPv4 the way URL parsers and inet_aton read it: the 32-bit value or -1 */
    public static function parseV4(string $s): int
    {
        if (substr($s, -1) === '.') {
            $s = substr($s, 0, -1);
        }
        $parts = explode('.', $s);
        if (count($parts) > 4) {
            return -1;
        }
        $n = [];
        foreach ($parts as $p) {
            if (preg_match('/^0x[0-9a-f]{0,8}$/Di', $p)) {
                $n[] = strlen($p) > 2 ? (int) hexdec(substr($p, 2)) : 0;
            } elseif (preg_match('/^0[0-7]{1,11}$/D', $p)) {
                $n[] = (int) octdec($p);
            } elseif (preg_match('/^(?:0|[1-9][0-9]{0,9})$/D', $p)) {
                $n[] = (int) $p;
            } else {
                return -1;
            }
        }
        $last = array_pop($n);
        foreach ($n as $x) {
            if ($x > 255) {
                return -1;
            }
        }
        if ($last >= 2 ** (8 * (4 - count($n)))) {
            return -1;
        }
        $v = $last;
        foreach ($n as $i => $x) {
            $v += $x * 2 ** (8 * (3 - $i));
        }
        return $v;
    }

    /** an IPv6 address (brackets and a zone id allowed, a dotted IPv4 tail too) as 8 numbers, or null */
    public static function parseV6(string $s): ?array
    {
        if (substr($s, 0, 1) === '[' && substr($s, -1) === ']') {
            $s = substr($s, 1, -1);
        }
        $z = strpos($s, '%');
        if ($z !== false) {
            $s = substr($s, 0, $z);
        }
        if (Js::len($s) > 45 || strpos($s, ':') === false) {
            return null;
        }
        if (preg_match('/:([0-9]{1,3}(?:\.[0-9]{1,3}){3})$/D', $s, $d, PREG_OFFSET_CAPTURE)) {
            $o = array_map('intval', explode('.', $d[1][0]));
            foreach ($o as $x) {
                if ($x > 255) {
                    return null;
                }
            }
            $s = substr($s, 0, $d[0][1] + 1) . dechex(($o[0] << 8) | $o[1]) . ':' . dechex(($o[2] << 8) | $o[3]);
        }
        $halves = explode('::', $s);
        if (count($halves) > 2) {
            return null;
        }
        $head = $halves[0] !== '' ? explode(':', $halves[0]) : [];
        $rest = count($halves) === 2 ? ($halves[1] !== '' ? explode(':', $halves[1]) : []) : [];
        if (count($halves) === 2 && count($head) + count($rest) > 7) {
            return null;
        }
        $groups = count($halves) === 2 ? array_merge($head, array_fill(0, 8 - count($head) - count($rest), '0'), $rest) : $head;
        if (count($groups) !== 8) {
            return null;
        }
        $out = [];
        foreach ($groups as $g) {
            if (!preg_match('/^[0-9a-f]{1,4}$/Di', $g)) {
                return null;
            }
            $out[] = (int) hexdec($g);
        }
        return $out;
    }

    private static function linkLocal(int $v): bool
    {
        return $v >= self::$llBase && $v < self::$llBase + self::$llSize;
    }

    private static function v4Hit(int $v): bool
    {
        return $v >= 0 && (self::linkLocal($v) || isset(self::$metaV4[$v]));
    }

    private static function embeddedV4(array $g): int
    {
        $zero = static function (int $a, int $b) use ($g): bool {
            for ($i = $a; $i < $b; $i++) {
                if ($g[$i] !== 0) {
                    return false;
                }
            }
            return true;
        };
        $v4 = $g[6] * 65536 + $g[7];
        if ($zero(0, 5) && $g[5] === 0xffff) {
            return $v4;
        }
        if ($zero(0, 4) && $g[4] === 0xffff && $g[5] === 0) {
            return $v4;
        }
        if ($zero(0, 6)) {
            return $v4;
        }
        if ($g[0] === 0x64 && $g[1] === 0xff9b && $zero(2, 6)) {
            return $v4;
        }
        return -1;
    }

    private static function inV6Net(array $g): bool
    {
        for ($bit = 0; $bit < self::$v6NetBits; $bit += 16) {
            $take = min(16, self::$v6NetBits - $bit);
            $i = intdiv($bit, 16);
            $mask = (0xffff << (16 - $take)) & 0xffff;
            if (($g[$i] & $mask) !== (self::$v6Net[$i] & $mask)) {
                return false;
            }
        }
        return true;
    }

    private static function hostHit(string $h): bool
    {
        if (in_array($h, self::$C['metadataNames'], true)) {
            return true;
        }
        if (substr($h, 0, 1) === '[') {
            $g = self::parseV6($h);
            if (!$g) {
                return false;
            }
            if (self::inV6Net($g)) {
                return true;
            }
            return self::v4Hit(self::embeddedV4($g));
        }
        return self::v4Hit(self::parseV4($h));
    }

    private static function embeddedHit(string $h): bool
    {
        if ($h === '' || $h[0] === '[') {
            return false;
        }
        $labels = preg_split('/[.-]/', $h);
        $run = 0;
        foreach ($labels as $i => $lab) {
            $run = (self::test('decOctet', $lab) && (int) $lab <= 255) ? $run + 1 : 0;
            if ($run >= 4) {
                $v4 = (((int) $labels[$i - 3] * 256 + (int) $labels[$i - 2]) * 256 + (int) $labels[$i - 1]) * 256 + (int) $lab;
                if (self::linkLocal($v4) || isset(self::$metaV4[$v4])) {
                    return true;
                }
            }
        }
        foreach (explode('.', $h) as $label) {
            if (Js::len($label) > 45 || (strpos($label, '--') === false && count(explode('-', $label)) < 8)) {
                continue;
            }
            $g = preg_match('/^[0-9a-f-]+$/D', $label) ? self::parseV6(str_replace('-', ':', $label)) : null;
            if (!$g) {
                continue;
            }
            if (self::inV6Net($g)) {
                return true;
            }
            if (self::v4Hit(self::embeddedV4($g))) {
                return true;
            }
        }
        return false;
    }

    private static function bareHit(string $u): bool
    {
        if (self::test('metadataNameText', $u) || self::test('metadataLiteral', $u)) {
            return true;
        }
        foreach (self::all(self::$P['ipToken'], $u) as $m) {
            $t = $m[0][0];
            if (!preg_match('/[0-9]/', $t)) {
                continue;
            }
            if ($t[0] === '[') {
                $e = strpos($t, ']');
                $t = $e !== false && $e > 0 ? substr($t, 1, $e - 1) : substr($t, 1);
            }
            if (substr_count($t, ':') >= 2) {
                $g = self::parseV6($t);
                if (!$g) {
                    continue;
                }
                if ($g === self::$metaV6) {
                    return true;
                }
                $v4 = self::embeddedV4($g);
                if ($v4 >= 0 && isset(self::$metaV4[$v4])) {
                    return true;
                }
                continue;
            }
            $t = (string) preg_replace('/:[0-9]{1,5}$/D', '', (string) preg_replace('/^[:.]+/', '', $t, 1), 1);
            if (strpos($t, ':') !== false || (strpos($t, '.') === false && Js::lower(substr($t, 0, 2)) !== '0x')) {
                continue;
            }
            $v4 = self::parseV4($t);
            if ($v4 >= 0 && isset(self::$metaV4[$v4])) {
                return true;
            }
        }
        return false;
    }

    // ---- the WHATWG URL host parser ------------------------------------------------------------------------------

    /** s without the hostIgnored code points (rules.js HOST_IGNORED_RE) */
    public static function stripHostIgnored(string $s): string
    {
        return Js::isAscii($s) ? $s : self::sub(self::$ignoredClass, '', $s);
    }

    private static ?array $idnaMap = null;
    private static array $idnaBad = [];
    private static array $idnaMarks = [];

    private static function idna(): void
    {
        if (self::$idnaMap !== null) {
            return;
        }
        $map = [];
        foreach (file(__DIR__ . '/../resources/idna.txt', FILE_IGNORE_NEW_LINES) ?: [] as $line) {
            $f = explode(' ', $line);
            if ($f[0] === 'M') {
                $s = '';
                for ($i = 2; $i < count($f); $i++) {
                    $s .= Js::chr((int) hexdec($f[$i]));
                }
                $map[(int) hexdec($f[1])] = $s;
            } elseif ($f[0] === 'B') {
                self::$idnaBad[] = [(int) hexdec($f[1]), (int) hexdec($f[2])];
            } elseif ($f[0] === 'K') {
                self::$idnaMarks[] = [(int) hexdec($f[1]), (int) hexdec($f[2])];
            }
        }
        if (!$map) {
            throw new \RuntimeException('xdefend: resources/idna.txt is missing');
        }
        self::$idnaMap = $map;
    }

    private static function inRanges(array $r, int $cp): bool
    {
        $lo = 0;
        $hi = count($r) - 1;
        while ($lo <= $hi) {
            $mid = ($lo + $hi) >> 1;
            if ($cp < $r[$mid][0]) {
                $hi = $mid - 1;
            } elseif ($cp > $r[$mid][1]) {
                $lo = $mid + 1;
            } else {
                return true;
            }
        }
        return false;
    }

    /** UTS 46 mapping as the Go and JVM ports apply it (hostIgnored dropped, idnaMap per code point, full stops as '.') */
    private static function mapHost(string $s): string
    {
        self::idna();
        $b = '';
        foreach (Js::codePoints($s) as $r) {
            if ($r < 0x80) {
                $b .= ($r >= 65 && $r <= 90) ? \chr($r + 32) : \chr($r);
                continue;
            }
            if (self::inRanges(self::$ignored, $r)) {
                continue;
            }
            $m = self::$idnaMap[$r] ?? null;
            $cps = $m === null ? [$r] : Js::codePoints($m);
            foreach ($cps as $x) {
                $b .= ($x === 0x3002 || $x === 0xff0e || $x === 0xff61) ? '.' : Js::chr($x);
            }
        }
        return $b;
    }

    private static function domainToAscii(string $domain): ?string
    {
        $s = self::mapHost($domain);
        $out = [];
        foreach (explode('.', $s) as $label) {
            if (Js::isAscii($label)) {
                $out[] = $label;
                continue;
            }
            $rs = Js::codePoints($label);
            foreach ($rs as $r) {
                if ($r > 0x7f && self::inRanges(self::$idnaBad, $r)) {
                    return null;
                }
            }
            if (self::inRanges(self::$idnaMarks, $rs[0])) {
                return null;
            }
            $p = self::punycode($rs);
            if ($p === null) {
                return null;
            }
            $out[] = 'xn--' . $p;
        }
        return implode('.', $out);
    }

    /** RFC 3492 encoding (the Python "punycode" codec); null on overflow */
    public static function punycode(array $input): ?string
    {
        $base = 36;
        $tmin = 1;
        $tmax = 26;
        $out = '';
        foreach ($input as $r) {
            if ($r < 0x80) {
                $out .= \chr($r);
            }
        }
        $b = strlen($out);
        $h = $b;
        if ($b > 0) {
            $out .= '-';
        }
        $n = 128;
        $bias = 72;
        $delta = 0;
        $total = count($input);
        $digit = static fn (int $d): string => \chr($d < 26 ? $d + 97 : $d + 22);
        while ($h < $total) {
            $m = PHP_INT_MAX;
            foreach ($input as $r) {
                if ($r >= $n && $r < $m) {
                    $m = $r;
                }
            }
            $delta += ($m - $n) * ($h + 1);
            if ($delta > 0x7fffffff) {
                return null;
            }
            $n = $m;
            foreach ($input as $r) {
                if ($r < $n) {
                    $delta++;
                }
                if ($r === $n) {
                    $q = $delta;
                    for ($k = $base;; $k += $base) {
                        $t = $k <= $bias ? $tmin : ($k >= $bias + $tmax ? $tmax : $k - $bias);
                        if ($q < $t) {
                            break;
                        }
                        $out .= $digit($t + ($q - $t) % ($base - $t));
                        $q = intdiv($q - $t, $base - $t);
                    }
                    $out .= $digit($q);
                    // adapt
                    $d = $h === $b ? intdiv($delta, 700) : intdiv($delta, 2);
                    $d += intdiv($d, $h + 1);
                    $k = 0;
                    while ($d > intdiv(($base - $tmin) * $tmax, 2)) {
                        $d = intdiv($d, $base - $tmin);
                        $k += $base;
                    }
                    $bias = $k + intdiv(($base - $tmin + 1) * $d, $d + 38);
                    $delta = 0;
                    $h++;
                }
            }
            $delta++;
            $n++;
        }
        return $out;
    }

    private static function endsInNumber(string $s): bool
    {
        $parts = explode('.', $s);
        if (end($parts) === '') {
            if (count($parts) === 1) {
                return false;
            }
            array_pop($parts);
        }
        $last = (string) end($parts);
        if ($last !== '' && (preg_match("/^[0-9]+$/D", $last) === 1)) {
            return true;
        }
        $low = Js::lower(substr($last, 0, 2));
        return $low === '0x' && (strlen($last) === 2 || (preg_match("/^[0-9A-Fa-f]+$/D", substr($last, 2)) === 1));
    }

    private static function whatwgV4(string $s): ?int
    {
        $parts = explode('.', $s);
        if (end($parts) === '' && count($parts) > 1) {
            array_pop($parts);
        }
        if (count($parts) > 4) {
            return null;
        }
        $nums = [];
        foreach ($parts as $p) {
            if ($p === '') {
                return null;
            }
            $r = 10;
            if (strlen($p) >= 2 && Js::lower(substr($p, 0, 2)) === '0x') {
                $p = substr($p, 2);
                $r = 16;
            } elseif (strlen($p) >= 2 && $p[0] === '0') {
                $p = substr($p, 1);
                $r = 8;
            }
            if ($p === '') {
                $nums[] = 0;
                continue;
            }
            $ok = $r === 16 ? (preg_match("/^[0-9A-Fa-f]+$/D", $p) === 1) : ($r === 10 ? (preg_match("/^[0-9]+$/D", $p) === 1) : preg_match('/^[0-7]+$/D', $p) === 1);
            if (!$ok) {
                return null;
            }
            $t = ltrim($p, '0');
            if (strlen($t) > 12) {
                $nums[] = PHP_INT_MAX; // past any IPv4 value: fails below, as a bigint would
                continue;
            }
            $nums[] = $t === '' ? 0 : (int) base_convert($t, $r, 10);
        }
        $last = array_pop($nums);
        foreach ($nums as $x) {
            if ($x > 255) {
                return null;
            }
        }
        if ($last >= 256 ** (5 - (count($nums) + 1))) {
            return null;
        }
        $v = $last;
        foreach ($nums as $i => $x) {
            $v += $x * 256 ** (3 - $i);
        }
        return $v;
    }

    /** the WHATWG IPv6 parser: 8 numbers or null */
    private static function whatwgV6(string $s): ?array
    {
        $a = array_fill(0, 8, 0);
        $piece = 0;
        $compress = null;
        $i = 0;
        $n = strlen($s);
        $hex = static fn (int $i) => $i < $n && (preg_match("/^[0-9A-Fa-f]+$/D", $s[$i]) === 1);
        $dig = static fn (int $i) => $i < $n && $s[$i] >= '0' && $s[$i] <= '9';
        if ($i < $n && $s[$i] === ':') {
            if (substr($s, $i + 1, 1) !== ':') {
                return null;
            }
            $i += 2;
            $piece++;
            $compress = $piece;
        }
        while ($i < $n) {
            if ($piece === 8) {
                return null;
            }
            if ($s[$i] === ':') {
                if ($compress !== null) {
                    return null;
                }
                $i++;
                $piece++;
                $compress = $piece;
                continue;
            }
            $value = 0;
            $length = 0;
            while ($length < 4 && $hex($i)) {
                $value = $value * 16 + (int) hexdec($s[$i]);
                $i++;
                $length++;
            }
            if ($i < $n && $s[$i] === '.') {
                if ($length === 0) {
                    return null;
                }
                $i -= $length;
                if ($piece > 6) {
                    return null;
                }
                $seen = 0;
                while ($i < $n) {
                    $v4 = null;
                    if ($seen > 0) {
                        if ($s[$i] === '.' && $seen < 4) {
                            $i++;
                        } else {
                            return null;
                        }
                    }
                    if (!$dig($i)) {
                        return null;
                    }
                    while ($dig($i)) {
                        $num = (int) $s[$i];
                        if ($v4 === null) {
                            $v4 = $num;
                        } elseif ($v4 === 0) {
                            return null;
                        } else {
                            $v4 = $v4 * 10 + $num;
                        }
                        if ($v4 > 255) {
                            return null;
                        }
                        $i++;
                    }
                    $a[$piece] = $a[$piece] * 0x100 + $v4;
                    $seen++;
                    if ($seen === 2 || $seen === 4) {
                        $piece++;
                    }
                }
                if ($seen !== 4) {
                    return null;
                }
                break;
            } elseif ($i < $n && $s[$i] === ':') {
                $i++;
                if ($i >= $n) {
                    return null;
                }
            } elseif ($i < $n) {
                return null;
            }
            $a[$piece] = $value;
            $piece++;
        }
        if ($compress !== null) {
            $swaps = $piece - $compress;
            $piece = 7;
            while ($piece !== 0 && $swaps > 0) {
                $t = $a[$piece];
                $a[$piece] = $a[$compress + $swaps - 1];
                $a[$compress + $swaps - 1] = $t;
                $piece--;
                $swaps--;
            }
        } elseif ($piece !== 8) {
            return null;
        }
        return $a;
    }

    private static function serializeV6(array $a): string
    {
        $best = null;
        $bestLen = 1;
        $cur = null;
        $curLen = 0;
        $ext = array_merge($a, [1]);
        foreach ($ext as $i => $x) {
            if ($i < 8 && $x === 0) {
                if ($cur === null) {
                    $cur = $i;
                    $curLen = 0;
                }
                $curLen++;
            } else {
                if ($cur !== null && $curLen > $bestLen) {
                    $best = $cur;
                    $bestLen = $curLen;
                }
                $cur = null;
            }
        }
        $out = '';
        for ($i = 0; $i < 8;) {
            if ($i === $best) {
                $out .= $i === 0 ? '::' : ':';
                $i += $bestLen;
                continue;
            }
            $out .= dechex($a[$i]) . ($i < 7 ? ':' : '');
            $i++;
        }
        return '[' . $out . ']';
    }

    /** the host part of an authority (no user-info, no port) as WHATWG serializes it, or null (failure) */
    public static function whatwgHost(string $host): ?string
    {
        if (substr($host, 0, 1) === '[') {
            if (substr($host, -1) !== ']') {
                return null;
            }
            $a = self::whatwgV6(substr($host, 1, -1));
            return $a === null ? null : self::serializeV6($a);
        }
        if ($host === '') {
            return null;
        }
        $domain = Js::scrub(self::percentDecode($host));
        $ascii = self::domainToAscii($domain);
        if ($ascii === null || $ascii === '') {
            return null;
        }
        if (preg_match('/[\x00-\x20#%\/:<>?@\[\\\\\]^|\x7f]/', $ascii)) {
            return null;
        }
        if (self::endsInNumber($ascii)) {
            $v = self::whatwgV4($ascii);
            if ($v === null) {
                return null;
            }
            return implode('.', [($v >> 24) & 255, ($v >> 16) & 255, ($v >> 8) & 255, $v & 255]);
        }
        return $ascii;
    }

    private static function percentDecode(string $s): string
    {
        return (string) preg_replace_callback('/%([0-9A-Fa-f]{2})/', static fn ($m) => \chr((int) hexdec($m[1])), $s);
    }

    /** new URL("http://" + authority + "/").hostname, or null where it throws */
    public static function whatwgAuthorityHost(string $authority): ?string
    {
        $at = strrpos($authority, '@');
        if ($at !== false) {
            $rest = substr($authority, $at + 1);
            if ($rest === '') {
                return null;
            }
        } else {
            $rest = $authority;
        }
        $inside = false;
        $cut = strlen($rest);
        for ($i = 0; $i < strlen($rest); $i++) {
            $ch = $rest[$i];
            if ($ch === '[') {
                $inside = true;
            } elseif ($ch === ']') {
                $inside = false;
            } elseif ($ch === ':' && !$inside) {
                $cut = $i;
                break;
            }
        }
        $host = substr($rest, 0, $cut);
        $port = $cut < strlen($rest) ? substr($rest, $cut + 1) : '';
        if ($host === '') {
            return null;
        }
        if ($port !== '') {
            if (!(preg_match("/^[0-9]+$/D", $port) === 1)) {
                return null;
            }
            $t = ltrim($port, '0');
            if (strlen($t) > 5 || (int) $t > 65535) {
                return null;
            }
        }
        return self::whatwgHost($host);
    }

    // ---- absolute URLs: what new URL(raw).pathname + .search give ------------------------------------------------

    public static function isAbsoluteTarget($raw): bool
    {
        return is_string($raw) && preg_match('/^https?:\/\//i', $raw) === 1;
    }

    /** rules.js absolutePathSearch: pathname + search of an absolute-form target; when the WHATWG parser rejects the
     *  host, the text after the authority (what the app routes by), never "/" */
    public static function absolutePathSearch(string $raw): string
    {
        $r = self::whatwgPathSearch($raw);
        if ($r !== null) {
            return $r;
        }
        $rest = (string) preg_replace('/^https?:\/\/+/i', '', $raw);
        if (!preg_match('/[\/?#\\\\]/', $rest, $m, PREG_OFFSET_CAPTURE)) {
            return '/';
        }
        $i = $m[0][1];
        return ($rest[$i] === '?' || $rest[$i] === '#') ? '/' . substr($rest, $i) : substr($rest, $i);
    }

    private static function pctEncode(string $s, string $extra): string
    {
        $out = '';
        $n = strlen($s);
        for ($i = 0; $i < $n; $i++) {
            $o = ord($s[$i]);
            $out .= ($o < 0x20 || $o > 0x7e || strpos($extra, $s[$i]) !== false) ? sprintf('%%%02X', $o) : $s[$i];
        }
        return $out;
    }

    /** pathname + search of an http(s) URL; null where new URL(raw) throws */
    public static function whatwgPathSearch(string $raw): ?string
    {
        $s = trim($raw, "\x00..\x20");
        $s = str_replace(["\t", "\n", "\r"], '', $s);
        if (!preg_match('/^https?:/i', $s, $m)) {
            return null;
        }
        $s = substr($s, strlen($m[0]));
        $s = ltrim($s, '/\\');
        $end = strcspn($s, '/\\?#');
        if (self::whatwgAuthorityHost(substr($s, 0, $end)) === null) {
            return null;
        }
        $s = substr($s, $end);
        $h = strpos($s, '#');
        if ($h !== false) {
            $s = substr($s, 0, $h);
        }
        $q = strpos($s, '?');
        if ($q !== false) {
            $pathStr = substr($s, 0, $q);
            $query = substr($s, $q + 1);
        } else {
            $pathStr = $s;
            $query = null;
        }
        if ($pathStr !== '' && ($pathStr[0] === '/' || $pathStr[0] === '\\')) {
            $pathStr = substr($pathStr, 1);
        }
        $pieces = preg_split('/[\/\\\\]/', $pathStr);
        $path = [];
        $last = count($pieces) - 1;
        foreach ($pieces as $k => $piece) {
            $low = Js::lower($piece);
            if (in_array($low, ['..', '.%2e', '%2e.', '%2e%2e'], true)) {
                array_pop($path);
                if ($k === $last) {
                    $path[] = '';
                }
            } elseif ($low === '.' || $low === '%2e') {
                if ($k === $last) {
                    $path[] = '';
                }
            } else {
                $path[] = self::pctEncode($piece, ' "#<>?`{}');
            }
        }
        $search = ($query !== null && $query !== '') ? '?' . self::pctEncode($query, " \"#<>'") : '';
        return '/' . implode('/', $path) . $search;
    }

    // ---- the SSRF rule (rules.js ssrfUnits, ssrfHit) -------------------------------------------------------------

    private static function walkStrings($root, array &$units): void
    {
        $stack = [$root];
        while ($stack) {
            $v = array_pop($stack);
            if (is_string($v)) {
                $units[] = $v;
            } elseif (Js::isList($v)) {
                for ($i = count($v) - 1; $i >= 0; $i--) {
                    $stack[] = $v[$i];
                }
            } elseif (Js::isContainer($v)) {
                foreach (Js::entries($v) as [$k, $x]) {
                    $units[] = $k;
                    $stack[] = $x;
                }
            }
        }
    }

    private static function ssrfUnits(RequestContext $c): array
    {
        $units = [$c->path];
        foreach ($c->params as [$k, $v]) {
            $units[] = $k;
            if ($v !== null) {
                $units[] = $v;
            }
        }
        if (Js::isContainer($c->bodyObj)) {
            self::walkStrings($c->bodyObj, $units);
            return $units;
        }
        if ($c->body === '') {
            return $units;
        }
        [$ok, $doc] = Js::jsonParse($c->body);
        if ($ok) {
            self::walkStrings($doc, $units);
            return $units;
        }
        $t = preg_replace_callback(self::$P['jsonEscape'], static function ($m) {
            if (isset($m[1]) && $m[1] !== '') {
                $x = Js::chr((int) hexdec($m[1]));
                return $x === '"' ? self::QUOTE : $x;
            }
            if (isset($m[2]) && $m[2] !== '') {
                return ['"' => self::QUOTE, '\\' => '\\', '/' => '/', 'b' => "\x08", 'f' => "\x0c", 'n' => "\n", 'r' => "\r", 't' => "\t"][$m[2]];
            }
            return self::MARK;
        }, $c->body);
        if ($t === null) {
            throw new RegexError('xdefend: regex engine error ' . preg_last_error());
        }
        foreach (explode('"', $t) as $raw) {
            $piece = str_replace(self::QUOTE, '"', $raw);
            $units[] = $piece;
            if (strpos($piece, '%') !== false) {
                $units[] = Js::lenientDecode($piece);
            }
            if (strpos($piece, '&') !== false) {
                foreach (explode('&', $piece) as $part) {
                    $units[] = $part;
                    if (strpos($part, '%') !== false) {
                        $units[] = Js::lenientDecode($part);
                    }
                }
            }
        }
        return $units;
    }

    private static function markInUrl(string $u): bool
    {
        foreach (self::split(self::$P['wsRun'], $u) as $run) {
            $m = strrpos($run, self::MARK);
            if ($m !== false && $m > 0 && self::test('urlStart', substr($run, 0, $m))) {
                return true;
            }
        }
        return false;
    }

    private static function ssrfHit(RequestContext $c): bool
    {
        $parses = 0;
        foreach (self::ssrfUnits($c) as $raw) {
            if (self::bareHit($raw)) {
                return true;
            }
            if (Js::len($raw) < 3 || strcspn($raw, ':/\\') === strlen($raw)) {
                continue;
            }
            $u = str_replace(["\t", "\n", "\r"], '', $raw);
            if (strpos($u, self::MARK) !== false && self::markInUrl($u)) {
                return true;
            }
            foreach (self::all(self::$P['urlStart'], $u) as $m) {
                $frm = $m[0][1] + strlen($m[0][0]);
                $lastCh = substr($m[0][0], -1);
                if ($lastCh === '/' || $lastCh === '\\') {
                    $to = self::m(self::$P['authorityEnd'], $u, $e, PREG_OFFSET_CAPTURE, $frm) ? $e[0][1] : strlen($u);
                } else {
                    $to = self::m(self::$P['slashlessEnd'], $u, $e, PREG_OFFSET_CAPTURE, $frm) ? $e[0][1] : strlen($u);
                    if (Js::len(substr($u, $frm, $to - $frm)) > self::$C['slashlessMax']) {
                        return true;
                    }
                }
                $authority = self::stripHostIgnored(substr($u, $frm, $to - $frm));
                $at = strrpos($authority, '@');
                $host = $at === false ? $authority : substr($authority, $at + 1);
                if (!self::test('hostParseHint', $host) && !self::test('nonAscii', $host)) {
                    continue;
                }
                if (++$parses > self::$C['urlParseMax']) {
                    return true;
                }
                $h = self::whatwgAuthorityHost($authority);
                if ($h === null) {
                    if (($host === '' || $host[0] !== '[') && self::embeddedHit(Js::lower(self::sub(self::$P['portTail'], '', $host, 1)))) {
                        return true;
                    }
                    continue;
                }
                $h = Js::lower($h);
                if (substr($h, -1) === '.') {
                    $h = substr($h, 0, -1);
                }
                if (self::hostHit($h) || self::embeddedHit($h)) {
                    return true;
                }
            }
        }
        return false;
    }

    // ---- secret files, traversal, XSS, JWT ------------------------------------------------------------------------

    private static function lowerUnicode(string $s): string
    {
        return function_exists('mb_strtolower') ? mb_strtolower($s, 'UTF-8') : Js::lower($s);
    }

    private static function secretPath(string $p): bool
    {
        $twice = Js::lenientDecode($p);
        foreach ($twice === $p ? [$p] : [$p, $twice] as $v) {
            foreach (self::split('/[\/\\\\]/', $v) as $seg) { // a PCRE error throws RegexError, never a silent no-match
                if (substr($seg, 0, 1) === '.' && !in_array(self::lowerUnicode($seg), self::$C['dotSegmentOk'], true)) {
                    return true;
                }
                if (self::test('keyFile', $seg)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static function travelView(string $v): string
    {
        $segs = explode('/', str_replace('\\', '/', Js::lenientDecode($v)));
        $keep = [];
        foreach ($segs as $i => $x) {
            if (($x !== '' && $x !== '.') || $i === 0) {
                $keep[] = $x;
            }
        }
        return implode('/', $keep);
    }

    private static function isAlpha(string $s, int $i): bool
    {
        if ($i >= strlen($s)) {
            return false;
        }
        $o = ord($s[$i]);
        return ($o >= 65 && $o <= 90) || ($o >= 97 && $o <= 122);
    }

    /** the one-pass tag tokenizer of rules.js (HTML spec tag states); byte-wise, which on UTF-8 is the same walk */
    public static function hasEventHandler(string $s): bool
    {
        $handler = '~\G' . substr(self::$P['handler'], 1);
        $st = 0;
        $i = 0;
        $n = strlen($s);
        $sp = static fn (int $ch): bool => $ch === 32 || $ch === 9 || $ch === 10 || $ch === 12 || $ch === 13;
        while ($i < $n) {
            $ch = ord($s[$i]);
            switch ($st) {
                case 0: // TEXT
                    if ($ch === 60 && self::isAlpha($s, $i + 1)) {
                        $st = 1;
                        $i += 2;
                        continue 2;
                    }
                    break;
                case 1: // TAG_NAME
                    if ($sp($ch)) {
                        $st = 2;
                    } elseif ($ch === 47) {
                        $st = 10;
                    } elseif ($ch === 62) {
                        $st = 0;
                    }
                    break;
                case 2: // BEFORE_NAME
                    if ($sp($ch)) {
                        break;
                    }
                    if ($ch === 47 || $ch === 62) {
                        $st = 4;
                        continue 2;
                    }
                    if (self::m($handler, $s, $m, 0, $i)) {
                        return true;
                    }
                    $st = 3;
                    break;
                case 3: // NAME
                    if ($sp($ch) || $ch === 47 || $ch === 62) {
                        $st = 4;
                        continue 2;
                    }
                    if ($ch === 61) {
                        $st = 5;
                    }
                    break;
                case 4: // AFTER_NAME
                    if ($sp($ch)) {
                        break;
                    }
                    if ($ch === 47) {
                        $st = 10;
                    } elseif ($ch === 61) {
                        $st = 5;
                    } elseif ($ch === 62) {
                        $st = 0;
                    } else {
                        if (self::m($handler, $s, $m, 0, $i)) {
                            return true;
                        }
                        $st = 3;
                    }
                    break;
                case 5: // BEFORE_VALUE
                    if (!$sp($ch)) {
                        $st = $ch === 34 ? 6 : ($ch === 39 ? 7 : ($ch === 62 ? 0 : 8));
                    }
                    break;
                case 6: // DQ
                    if ($ch === 34) {
                        $st = 9;
                    }
                    break;
                case 7: // SQ
                    if ($ch === 39) {
                        $st = 9;
                    }
                    break;
                case 8: // UNQUOTED
                    if ($sp($ch)) {
                        $st = 2;
                    } elseif ($ch === 62) {
                        $st = 0;
                    }
                    break;
                case 9: // AFTER_QUOTED
                    if ($sp($ch)) {
                        $st = 2;
                    } elseif ($ch === 47) {
                        $st = 10;
                    } elseif ($ch === 62) {
                        $st = 0;
                    } else {
                        $st = 2;
                        continue 2;
                    }
                    break;
                default: // SELF_CLOSING
                    if ($ch === 62) {
                        $st = 0;
                    } else {
                        $st = 2;
                        continue 2;
                    }
            }
            $i++;
        }
        return false;
    }

    private static function handlerBackstop(string $s): bool
    {
        $i = strpos($s, '<');
        while ($i !== false) {
            if (!self::isAlpha($s, $i + 1)) {
                $i = strpos($s, '<', $i + 1);
                continue;
            }
            $end = strpos($s, '>', $i);
            if (self::test('backstop', $end === false ? substr($s, $i) : substr($s, $i, $end - $i))) {
                return true;
            }
            if ($end === false) {
                return false;
            }
            $i = strpos($s, '<', $end + 1);
        }
        return false;
    }

    private static function xssUnit(string $s): bool
    {
        return strpos($s, '<') !== false && (self::hasEventHandler($s) || self::handlerBackstop($s));
    }

    private static function jwtAlgNone(RequestContext $c): bool
    {
        $a = $c->header('authorization');
        if (!self::m(self::$P['bearerPrefix'], $a, $p)) {
            return false;
        }
        $start = strlen($p[0]);
        $segLen = strspn($a, '+-/0123456789=ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz', $start, self::$C['jwtHeaderMax'] + 1);
        $seg = substr($a, $start, $segLen);
        if (Js::len($p[0]) - 6 + $segLen > self::$C['jwtHeaderMax']) {
            return true;
        }
        $m1 = str_replace('=', '', $seg);
        $nxt = $start + $segLen;
        if (strlen($m1) < 2 || $nxt >= strlen($a) || $a[$nxt] !== '.') {
            return false;
        }
        $text = Js::atob(strtr($m1, '-_', '+/') . substr('===', (strlen($m1) + 3) % 4));
        if ($text === null) {
            return false;
        }
        if (self::test('jwtAlgNone', $text)) {
            return true;
        }
        [$ok, $h] = Js::jsonParse($text);
        if (!$ok || !($h instanceof \stdClass)) {
            return false;
        }
        $alg = get_object_vars($h)['alg'] ?? null;
        return is_string($alg) && self::lowerUnicode($alg) === 'none';
    }

    private static function tautology(string $s): bool
    {
        $i = strpos($s, "'");
        while ($i !== false) {
            if (self::m(self::$tautology, $s, $m, 0, $i)) {
                if ($m[1] === $m[3] && Js::lower($m[5]) === Js::lower($m[2])) {
                    return true;
                }
            }
            $i = strpos($s, "'", $i + 1);
        }
        return false;
    }

    /** does rule `id` fire on this request on its own */
    public static function fires(string $id, RequestContext $c): bool
    {
        $pq = $c->path . ' ' . $c->query;
        switch ($id) {
            case 'probe.secret-file':
                return self::secretPath($c->path);
            case 'sqli.tautology':
                return self::tautology($pq);
            case 'sqli.union-select':
                return self::test('sqliUnionSelect', $pq);
            case 'sqli.stacked-query':
                return self::test('sqliStackedQuery', $pq);
            case 'sqli.time-delay':
                return self::test('sqliTimeDelay', $pq);
            case 'traversal.parent-dir':
                if (self::test('traversal', self::travelView($c->path))) {
                    return true;
                }
                foreach ($c->params as [$k, $v]) {
                    if (self::test('traversal', self::travelView($v ?? $k))) {
                        return true;
                    }
                }
                return false;
            case 'ssrf.metadata-host':
                return self::bareHit($pq . ' ' . $c->body) || self::ssrfHit($c);
            case 'xss.script-tag':
                if (self::test('xssScriptOrJsUrl', $c->query)) {
                    return true;
                }
                foreach ($c->parts as $x) {
                    if (self::xssUnit($x)) {
                        return true;
                    }
                }
                foreach ($c->params as [$k, $v]) {
                    if (self::xssUnit($k) || ($v !== null && self::xssUnit($v))) {
                        return true;
                    }
                }
                return false;
            case 'authz.jwt-alg-none':
                return self::jwtAlgNone($c);
            case 'encoding.overlong':
                return $c->malformed;
            case 'money.negative-amount':
                return self::test('moneyNegativeBody', $c->body) || self::test('moneyNegativeQuery', $c->query);
            case 'probe.scanner-ua':
                return self::test('scannerUa', $c->header('user-agent'));
        }
        return false;
    }

    // ---- the request context --------------------------------------------------------------------------------------

    /** headers[name] or headers[lower(name)]; a list's first value; "" when missing (rules.js headerOf) */
    public static function headerOf(?array $headers, string $name): string
    {
        if (!$headers) {
            return '';
        }
        $v = $headers[$name] ?? $headers[Js::lower($name)] ?? null;
        if (is_array($v)) {
            $v = $v ? reset($v) : null;
        }
        if ($v === null) {
            return '';
        }
        if (is_string($v)) {
            return $v;
        }
        return (is_int($v) || is_float($v)) ? Js::number($v) : (is_bool($v) ? ($v ? 'true' : 'false') : '');
    }

    private static function dec(string $x): string
    {
        return Js::lenientDecode(str_replace('+', ' ', $x));
    }

    /**
     * the context the rules read (rules.js requestContext). info: [method, url, headers, body?]. whole: the body is one
     * of an adapter's views, already bounded by maxRead, and is read whole (never cut at maxBody).
     */
    public static function requestContext(array $info, bool $inspectBody = false, $maxBody = null, bool $whole = false): RequestContext
    {
        self::load();
        $mb = is_int($maxBody) || is_float($maxBody) ? (float) $maxBody : (is_numeric($maxBody) ? (float) $maxBody : NAN);
        $mb = (is_nan($mb) || $mb == 0.0) ? (float) self::$C['maxBodyDefault'] : $mb;
        $max = (int) max(0, min($mb, (float) self::$C['maxBodyCap']));
        $url = $info['url'] ?? null;
        $raw = (is_string($url) && $url !== '') ? $url : (!$url ? '/' : (string) $url);
        if (self::isAbsoluteTarget($raw)) {
            $raw = self::absolutePathSearch($raw);
        }
        $h = strpos($raw, '#');
        if ($h !== false) {
            $raw = substr($raw, 0, $h);
        }
        $q = strpos($raw, '?');
        $rawPath = Js::slice($q !== false ? substr($raw, 0, $q) : $raw, self::$C['pathMax']);
        $rawQuery = Js::slice($q !== false ? substr($raw, $q + 1) : '', self::$C['queryMax']);
        $body = '';
        $bodyObj = null;
        $b = $info['body'] ?? null;
        if ($inspectBody && $b !== null) {
            if (is_string($b)) {
                $body = $whole ? $b : Js::slice($b, $max);
            } elseif (Js::isContainer($b)) {
                $bodyObj = $b;
                $body = $whole ? Js::stringify($b) : Js::slice(Js::stringify($b), $max);
            }
        }
        $rawParts = $rawQuery === '' ? [] : explode('&', $rawQuery);
        $params = [];
        $parts = [];
        $qs = [];
        foreach ($rawParts as $p) {
            $i = strpos($p, '=');
            if ($i === false) {
                $params[] = [self::dec($p), null];
                $qs[] = self::dec($p);
            } else {
                $k = self::dec(substr($p, 0, $i));
                $v = self::dec(substr($p, $i + 1));
                $params[] = [$k, $v];
                $qs[] = $k . '=' . $v;
                $parts[] = self::dec($p);
            }
        }
        $c = new RequestContext();
        $m = $info['method'] ?? null;
        $c->method = Js::upper(is_string($m) && $m !== '' ? $m : 'GET');
        $path = Js::lenientDecode($rawPath);
        $c->path = $path === '' ? '/' : $path;
        $c->query = implode('&', $qs);
        $c->params = $params;
        $c->parts = $parts;
        $c->malformed = self::test('overlong', $rawPath) || self::test('overlong', $rawQuery);
        $hd = $info['headers'] ?? null;
        $c->headers = is_array($hd) ? $hd : null;
        $c->body = $body;
        $c->bodyObj = $bodyObj;
        return $c;
    }

    /** the first rule (of `ids`, in match order) the request matches, or null */
    public static function match(RequestContext $c, ?array $ids = null): ?string
    {
        foreach ($ids ?? self::$IDS as $id) {
            if (self::fires($id, $c)) {
                return $id;
            }
        }
        return null;
    }
}
