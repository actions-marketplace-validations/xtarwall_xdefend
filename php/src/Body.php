<?php

declare(strict_types=1);

namespace XDefend;

/**
 * Body views: the same policy as the Python and Go ports (conformance/http-cases.json), plus what PHP's own parser
 * hands the app. The guard runs once per VIEW, each whole and on its own (never joined to another view and cut).
 *
 * From the raw bytes (php://input, a PSR-7 stream, or a string a caller passes):
 *  - every raw text: UTF-8, UTF-8 without NULs, the UTF-16/32 text a JSON reader may detect, every declared charset;
 *  - each text parsed as JSON (an object or array; also the first value when bytes follow it) and as a form (a
 *    declared form type, or text that is strictly k=v(&k=v)*): the express-style flat form with the first and the
 *    last value of each repeated key, AND parse_str's reading (what $_POST and Symfony's PUT/PATCH parsing give the
 *    app: `a[b]` nested, `.` and space in a key turned into `_`, the last duplicate wins, max_input_vars);
 *  - a declared binary type is a hint only: the bytes are sniffed; real binary bytes are never inspected;
 *  - multipart/* in raw bytes (PUT/PATCH, enable_post_data_reading=Off, a PSR-7 stream): parsed strictly
 *    (MultipartScan), anything frameworks read differently is uninspectable;
 *  - gzip / x-gzip / deflate inflated first (at most maxRead bytes); any other Content-Encoding is "encoding".
 * From PHP's parser (Globals, PSR-15, Laravel, Symfony): every $_POST leaf and key path (postViews) and every
 * $_FILES entry's name, type and full_path, plus the content of text-looking files (fileViews).
 */
final class Body
{
    public const SNIFF = 4096;
    public const MAX_PARTS = 1000;
    public const MAX_CHARSETS = 4;
    private const HEADER_MAX = 16384;
    private const TOO_MANY = 'x-xdefend-too-many-charsets';
    private const JSON_CT = '~^application/(?:[!#$&^_.+0-9a-z-]*\+)?json\b~i';
    private const FORM_CT = '~^application/x-www-form-urlencoded\b~i';
    private const MULTIPART_CT = '~^multipart/~i';
    private const BINARY_CT = '~^(?:(?:image|audio|video|font|model)/|application/(?:octet-stream|pdf|zip|gzip|x-tar|x-7z-compressed|wasm)\b)~i';
    private const TEXT_CT = '~^(?:text/|application/(?:[!#$&^_.+0-9a-z-]*\+)?(?:json|xml)\b|application/x-www-form-urlencoded\b)~i';
    private const FORMISH = '~^[^\s&=]+=[^\s&]*(?:&[^\s&=]+=[^\s&]*)*$~D';
    private const CTL = '~[\x00-\x08\x0b\x0e-\x1f\x7f]~';

    // ---- the plan, before any byte is read ------------------------------------------------------------------------

    /** null (inspection off), "binary", "json", "form", "multipart" or "any" */
    public static function kind(XDefend $g, array $headers): ?string
    {
        if (!$g->inspectBody) {
            return null;
        }
        $ct = trim(Rules::headerOf($headers, 'content-type'));
        if (preg_match(self::BINARY_CT, $ct)) {
            return 'binary';
        }
        if (preg_match(self::JSON_CT, $ct)) {
            return 'json';
        }
        if (preg_match(self::FORM_CT, $ct)) {
            return 'form';
        }
        if (preg_match(self::MULTIPART_CT, $ct)) {
            return 'multipart';
        }
        return 'any';
    }

    /** [kind, encoding to inflate or null, unread or null] */
    public static function plan(XDefend $g, array $headers): array
    {
        $kind = self::kind($g, $headers);
        if ($kind === null) {
            return [null, null, null];
        }
        $enc = Js::lower(trim(Rules::headerOf($headers, 'content-encoding')));
        if ($enc === '' || $enc === 'identity') {
            return [$kind, null, null];
        }
        if (in_array($enc, ['gzip', 'x-gzip', 'deflate'], true) && $kind !== 'multipart') {
            return [$kind, $enc, null];
        }
        return [$kind, null, 'encoding'];
    }

    /** block mode answers a body declared past maxRead without reading it (413); binary and multipart are read */
    public static function skipRead(XDefend $g, string $kind, ?int $contentLength): bool
    {
        return !in_array($kind, ['binary', 'multipart'], true) && $contentLength !== null && $contentLength > $g->maxRead
            && $g->tooLargeOn() && $g->mode() === 'block';
    }

    public static function contentLength($v): ?int
    {
        $s = trim((string) $v);
        return preg_match('/^[0-9]{1,18}$/D', $s) ? (int) $s : null;
    }

    // ---- inflate --------------------------------------------------------------------------------------------------

    /** [bytes, whole] for a gzip / deflate body, at most cap bytes; [null, false] when the bytes do not inflate or hold
     *  more than one gzip member (the app may inflate the rest) */
    public static function inflate(string $data, string $enc, int $cap, bool $complete): array
    {
        if (!function_exists('inflate_init')) {
            return [null, false];
        }
        $ctx = @inflate_init($enc === 'deflate' ? ZLIB_ENCODING_DEFLATE : ZLIB_ENCODING_GZIP);
        if ($ctx === false) {
            return [null, false];
        }
        $out = '';
        $n = strlen($data);
        for ($i = 0; $i < $n; $i += 1024) {
            $o = @inflate_add($ctx, substr($data, $i, 1024), ZLIB_SYNC_FLUSH);
            if ($o === false) {
                return [null, false];
            }
            $out .= $o;
            if (strlen($out) > $cap) {
                return [substr($out, 0, $cap), false];
            }
            if (inflate_get_status($ctx) === ZLIB_STREAM_END) {
                if ($complete && inflate_get_read_len($ctx) !== $n) {
                    return [null, false]; // a second member or trailing bytes
                }
                return [$out, $complete];
            }
        }
        if ($complete) {
            return [null, false]; // the stream never ended
        }
        return [$out, false];
    }

    // ---- forms ----------------------------------------------------------------------------------------------------

    /** express.urlencoded() (querystring): a flat object, a repeated key becomes a list, '+' is a space */
    public static function parseForm(string $text): \stdClass
    {
        $out = new \stdClass();
        foreach (explode('&', $text) as $piece) {
            if ($piece === '') {
                continue;
            }
            $i = strpos($piece, '=');
            $k = Js::propKey(Js::lenientDecode(str_replace('+', ' ', $i === false ? $piece : substr($piece, 0, $i))));
            $v = Js::lenientDecode(str_replace('+', ' ', $i === false ? '' : substr($piece, $i + 1)));
            if (property_exists($out, $k)) {
                $cur = $out->{$k};
                $out->{$k} = is_array($cur) ? array_merge($cur, [$v]) : [$cur, $v];
            } else {
                $out->{$k} = $v;
            }
        }
        return $out;
    }

    private static function formViews(\stdClass $d): array
    {
        $out = [$d];
        $vars = get_object_vars($d);
        foreach ($vars as $v) {
            if (is_array($v)) {
                $first = new \stdClass();
                $last = new \stdClass();
                foreach ($vars as $k => $x) {
                    $first->{$k} = is_array($x) ? $x[0] : $x;
                    $last->{$k} = is_array($x) ? $x[count($x) - 1] : $x;
                }
                $out[] = $first;
                $out[] = $last;
                break;
            }
        }
        return $out;
    }

    /** parse_str's reading of a form (what $_POST, and Symfony's PUT / PATCH parsing, give the app) */
    public static function phpForm(string $text): array
    {
        $arr = [];
        if (strpos($text, '=') === false && strpos($text, '&') === false && $text === '') {
            return [];
        }
        @parse_str($text, $arr);
        return $arr;
    }

    /**
     * the views of what PHP's parser produced ($_POST, a PSR-7 parsed body, a Symfony request bag): the nested values
     * as the app reads them, the flat key paths (a[b][c] => leaf) when nested, and a Latin-1 reading when a leaf is not
     * valid UTF-8 (a %A0 the app's database may read as a space).
     */
    public static function postViews($post): array
    {
        if (!is_array($post) && !($post instanceof \stdClass)) {
            return [];
        }
        if (!$post) {
            return [];
        }
        $bad = false;
        $utf = self::mapLeaves($post, static function (string $s) use (&$bad): string {
            $u = Js::scrub($s);
            if ($u !== $s) {
                $bad = true;
            }
            return $u;
        });
        $views = [$utf];
        $flat = new \stdClass();
        $nested = false;
        self::flatten($utf, '', $flat, $nested);
        if ($nested) {
            $views[] = $flat;
        }
        if ($bad) {
            $views[] = self::mapLeaves($post, static fn (string $s): string => Js::latin1($s));
        }
        return $views;
    }

    /** bytes of every key and leaf value (the size PHP's parser handed the app) */
    public static function leafBytes($v): int
    {
        $n = 0;
        foreach (($v instanceof \stdClass ? get_object_vars($v) : (is_array($v) ? $v : [])) as $k => $x) {
            $n += strlen((string) $k) + (is_array($x) || $x instanceof \stdClass ? self::leafBytes($x) : (is_scalar($x) ? strlen((string) $x) : 0));
        }
        return $n;
    }

    private static function mapLeaves($v, callable $f)
    {
        if (is_string($v)) {
            return $f($v);
        }
        if ($v instanceof \stdClass || is_array($v)) {
            $isObj = $v instanceof \stdClass || !Js::isList($v);
            $out = $isObj ? new \stdClass() : [];
            foreach (($v instanceof \stdClass ? get_object_vars($v) : $v) as $k => $x) {
                $kk = Js::propKey($f((string) $k));
                if ($isObj) {
                    $out->{$kk} = self::mapLeaves($x, $f);
                } else {
                    $out[] = self::mapLeaves($x, $f);
                }
            }
            return $out;
        }
        return $v;
    }

    private static function flatten($v, string $prefix, \stdClass $out, bool &$nested): void
    {
        foreach (($v instanceof \stdClass ? get_object_vars($v) : $v) as $k => $x) {
            $key = $prefix === '' ? (string) $k : $prefix . '[' . $k . ']';
            if (is_array($x) || $x instanceof \stdClass) {
                $nested = true;
                self::flatten($x, $key, $out, $nested);
            } else {
                $out->{Js::propKey($key)} = $x;
            }
        }
    }

    // ---- charsets -------------------------------------------------------------------------------------------------

    /** every charset parameter, in order (a repeated one is read every way); more than MAX_CHARSETS = uninspectable */
    public static function declaredCharsets($contentType): array
    {
        if (!is_string($contentType)) {
            return [];
        }
        preg_match_all('~;\s*charset\s*=\s*"?([^";\s]*)~i', $contentType, $m);
        $out = [];
        $seen = [];
        foreach ($m[1] as $e) {
            $e = Js::lower(trim($e));
            $k = self::codecName($e) ?? $e;
            if (!isset($seen[$k])) {
                $seen[$k] = true;
                $out[] = $e;
            }
        }
        return count($out) <= self::MAX_CHARSETS ? $out : [self::TOO_MANY];
    }

    public static function codecName(string $enc): ?string
    {
        $e = str_replace('_', '-', Js::lower(trim($enc)));
        $map = ['utf-8' => 'utf-8', 'utf8' => 'utf-8', 'utf-8-sig' => 'utf-8', 'us-ascii' => 'ascii', 'ascii' => 'ascii',
            'iso-8859-1' => 'latin-1', 'iso8859-1' => 'latin-1', 'latin-1' => 'latin-1', 'latin1' => 'latin-1', 'l1' => 'latin-1',
            'cp819' => 'latin-1', 'iso-ir-100' => 'latin-1', 'windows-1252' => 'cp1252', 'cp1252' => 'cp1252',
            'utf-16' => 'utf-16', 'utf16' => 'utf-16', 'utf-16le' => 'utf-16-le', 'utf-16-le' => 'utf-16-le', 'utf-16be' => 'utf-16-be',
            'utf-16-be' => 'utf-16-be', 'utf-32' => 'utf-32', 'utf32' => 'utf-32', 'utf-32le' => 'utf-32-le', 'utf-32-le' => 'utf-32-le',
            'utf-32be' => 'utf-32-be', 'utf-32-be' => 'utf-32-be'];
        if (isset($map[$e])) {
            return $map[$e];
        }
        if ($e !== '' && function_exists('mb_list_encodings')) {
            foreach (mb_list_encodings() as $name) {
                if (Js::lower($name) === $e) {
                    return 'mb:' . $name;
                }
            }
        }
        return null;
    }

    private const CP1252 = [0x80 => 0x20ac, 0x82 => 0x201a, 0x83 => 0x192, 0x84 => 0x201e, 0x85 => 0x2026, 0x86 => 0x2020, 0x87 => 0x2021,
        0x88 => 0x2c6, 0x89 => 0x2030, 0x8a => 0x160, 0x8b => 0x2039, 0x8c => 0x152, 0x8e => 0x17d, 0x91 => 0x2018, 0x92 => 0x2019,
        0x93 => 0x201c, 0x94 => 0x201d, 0x95 => 0x2022, 0x96 => 0x2013, 0x97 => 0x2014, 0x98 => 0x2dc, 0x99 => 0x2122, 0x9a => 0x161,
        0x9b => 0x203a, 0x9c => 0x153, 0x9e => 0x17e, 0x9f => 0x178];

    private static function utf16(string $b, bool $be, bool $strict): ?string
    {
        if (strlen($b) % 2) {
            if ($strict) {
                return null;
            }
            $b = substr($b, 0, -1);
        }
        $u = array_values(unpack($be ? 'n*' : 'v*', $b) ?: []);
        $out = '';
        $n = count($u);
        for ($i = 0; $i < $n; $i++) {
            $c = $u[$i];
            if ($c >= 0xd800 && $c <= 0xdbff && $i + 1 < $n && $u[$i + 1] >= 0xdc00 && $u[$i + 1] <= 0xdfff) {
                $out .= Js::chr(0x10000 + (($c - 0xd800) << 10) + ($u[$i + 1] - 0xdc00));
                $i++;
            } elseif ($c >= 0xd800 && $c <= 0xdbff && $i + 1 === $n && !$strict) {
                break; // a high surrogate waiting for its pair
            } else {
                $out .= Js::chr($c); // a lone surrogate passes as U+FFFD
            }
        }
        return $out;
    }

    private static function utf32(string $b, bool $be, bool $strict): ?string
    {
        if (strlen($b) % 4) {
            if ($strict) {
                return null;
            }
            $b = substr($b, 0, strlen($b) - strlen($b) % 4);
        }
        $out = '';
        foreach (unpack($be ? 'N*' : 'V*', $b) ?: [] as $c) {
            if ($c > 0x10ffff) {
                if ($strict) {
                    return null;
                }
                $c = 0xfffd;
            }
            $out .= Js::chr($c);
        }
        return $out;
    }

    /** data decoded with enc as the app would: strictly when whole; a cut body ends on a code-unit boundary. null when
     *  enc is unknown or the bytes do not decode. */
    public static function decodeAs(string $enc, string $data, bool $complete): ?string
    {
        $name = self::codecName($enc);
        if ($name === null) {
            return null;
        }
        switch ($name) {
            case 'utf-8':
            case 'ascii':
                return Js::utf8($data);
            case 'latin-1':
                return Js::latin1($data);
            case 'cp1252':
                $bad = false;
                $s = (string) preg_replace_callback('/[\x80-\xff]/', static function ($m) use (&$bad) {
                    $o = ord($m[0]);
                    if ($o >= 0xa0) {
                        return Js::chr($o);
                    }
                    $c = self::CP1252[$o] ?? null;
                    if ($c === null) {
                        $bad = true;
                        return "\u{fffd}";
                    }
                    return Js::chr($c);
                }, $data);
                return ($bad && $complete) ? null : $s;
            case 'utf-16':
            case 'utf-32':
                $w = $name === 'utf-16' ? 2 : 4;
                $bomBe = $w === 2 ? "\xfe\xff" : "\x00\x00\xfe\xff";
                $bomLe = $w === 2 ? "\xff\xfe" : "\xff\xfe\x00\x00";
                $be = false;
                if (strncmp($data, $bomBe, $w) === 0) {
                    $be = true;
                    $data = substr($data, $w);
                } elseif (strncmp($data, $bomLe, $w) === 0) {
                    $data = substr($data, $w);
                }
                return $w === 2 ? self::utf16($data, $be, $complete) : self::utf32($data, $be, $complete);
            case 'utf-16-le':
            case 'utf-16-be':
                return self::utf16($data, $name === 'utf-16-be', $complete);
            case 'utf-32-le':
            case 'utf-32-be':
                return self::utf32($data, $name === 'utf-32-be', $complete);
        }
        $mb = substr($name, 3);
        if ($complete && !@mb_check_encoding($data, $mb)) {
            return null;
        }
        $s = @mb_convert_encoding($data, 'UTF-8', $mb);
        return is_string($s) ? Js::scrub($s) : null;
    }

    /** json.detect_encoding: the encoding a JSON reader may detect from the first bytes (BOM or null pattern) */
    private static function detectEncoding(string $b): string
    {
        if (strncmp($b, "\x00\x00\xfe\xff", 4) === 0 || strncmp($b, "\xff\xfe\x00\x00", 4) === 0) {
            return 'utf-32';
        }
        if (strncmp($b, "\xfe\xff", 2) === 0 || strncmp($b, "\xff\xfe", 2) === 0) {
            return 'utf-16';
        }
        if (strncmp($b, "\xef\xbb\xbf", 3) === 0) {
            return 'utf-8';
        }
        if (strlen($b) >= 4) {
            if ($b[0] === "\x00") {
                return $b[1] !== "\x00" ? 'utf-16-be' : 'utf-32-be';
            }
            if ($b[1] === "\x00") {
                return ($b[2] !== "\x00" || $b[3] !== "\x00") ? 'utf-16-le' : 'utf-32-le';
            }
        } elseif (strlen($b) === 2) {
            if ($b[0] === "\x00") {
                return 'utf-16-be';
            }
            if ($b[1] === "\x00") {
                return 'utf-16-le';
            }
        }
        return 'utf-8';
    }

    private static function addView(array &$views, $v): void
    {
        if ($v === null || $v === '' || $v === [] || ($v instanceof \stdClass && !get_object_vars($v))) {
            return;
        }
        foreach ($views as $x) {
            if ($x === $v || (!is_string($x) && !is_string($v) && Js::stringify($x) === Js::stringify($v))) {
                return;
            }
        }
        $views[] = $v;
    }

    /** the text every one of encs reads from data, or null (uninspectable) when two read differently or one cannot */
    private static function oneText(string $data, array $encs, bool $complete): ?string
    {
        $texts = [];
        foreach ($encs as $e) {
            $t = self::decodeAs($e, $data, $complete);
            if ($t === null) {
                return null;
            }
            $texts[$t] = true;
        }
        return count($texts) === 1 ? (string) array_key_first($texts) : null;
    }

    /** every text an app may read from these bytes, or null (uninspectable) */
    public static function textViews(string $kind, string $data, bool $complete, $contentType = null): ?array
    {
        $views = [];
        $u = Js::utf8($data);
        self::addView($views, $u);
        if (strpos($u, "\x00") !== false) {
            self::addView($views, str_replace("\x00", '', $u));
        }
        if ($kind !== 'form') {
            $det = self::detectEncoding($data);
            if ($det !== 'utf-8') {
                $t = self::decodeAs($det, $data, $complete);
                if ($t === null) {
                    return null;
                }
                self::addView($views, $t);
            }
        }
        foreach (self::declaredCharsets($contentType) as $e) {
            $name = self::codecName($e);
            if ($name === 'utf-8' || $name === 'ascii') {
                continue;
            }
            $t = self::decodeAs($e, $data, $complete);
            if ($t === null) {
                return null;
            }
            if ($kind === 'form' && preg_match('/%[89a-fA-F][0-9a-fA-F]/', $t)) {
                return null;
            }
            self::addView($views, $t);
        }
        return $views;
    }

    /** the views the guard checks for these body bytes (each whole, each on its own), or null (uninspectable) */
    public static function views(string $kind, string $data, bool $complete, $contentType = null): ?array
    {
        $texts = self::textViews($kind, $data, $complete, $contentType);
        if ($texts === null) {
            return null;
        }
        $views = $texts;
        if ($complete) {
            foreach ($texts as $t) {
                [$ok, $doc] = Js::jsonParse($t);
                if ($ok && Js::isContainer($doc)) {
                    self::addView($views, $doc);
                } elseif (!$ok) {
                    self::addView($views, self::firstValue($t));
                }
                if ($kind === 'form' || preg_match(self::FORMISH, $t)) {
                    foreach (self::formViews(self::parseForm($t)) as $v) {
                        self::addView($views, $v);
                    }
                    foreach (self::postViews(self::phpForm($t)) as $v) {
                        self::addView($views, $v);
                    }
                }
            }
        }
        return $views;
    }

    /** the first JSON object or array in t when bytes follow it (a streaming decoder reads it); null else */
    public static function firstValue(string $t)
    {
        $s = ltrim($t, " \t\r\n");
        if ($s === '' || ($s[0] !== '{' && $s[0] !== '[')) {
            return null;
        }
        $depth = 0;
        $in = false;
        $n = strlen($s);
        for ($i = 0; $i < $n; $i++) {
            $c = $s[$i];
            if ($in) {
                if ($c === '\\') {
                    $i++;
                } elseif ($c === '"') {
                    $in = false;
                }
                continue;
            }
            if ($c === '"') {
                $in = true;
            } elseif ($c === '{' || $c === '[') {
                $depth++;
            } elseif ($c === '}' || $c === ']') {
                $depth--;
                if ($depth === 0) {
                    [$ok, $doc] = Js::jsonParse(substr($s, 0, $i + 1));
                    return $ok && Js::isContainer($doc) ? $doc : null;
                }
            }
        }
        return null;
    }

    /** "json", "text" or null (binary) for the first bytes of a declared-binary body or a file part */
    public static function sniff(string $data): ?string
    {
        $det = self::detectEncoding($data);
        if ($det !== 'utf-8') {
            $t = self::decodeAs($det, $data, false);
            if ($t !== null) {
                $s = ltrim($t, " \t\r\n");
                if (strncmp($s, "\u{feff}", 3) === 0) {
                    $s = ltrim(substr($s, 3), " \t\r\n");
                }
                if ($s === '' || in_array($s[0], ['{', '[', '"'], true)) {
                    return 'json';
                }
                if (!preg_match(self::CTL, $t)) {
                    return 'text';
                }
            }
        }
        $d = strncmp($data, "\xef\xbb\xbf", 3) === 0 ? substr($data, 3) : $data;
        $s = ltrim($d, " \t\r\n");
        if ($s === '' || in_array($s[0], ['{', '[', '"'], true)) {
            return $s !== '' ? 'json' : 'text';
        }
        $ok = false;
        for ($k = 0; $k <= 3 && $k <= strlen($d); $k++) {
            $head = substr($d, 0, strlen($d) - $k);
            $tail = (string) substr($d, strlen($d) - $k);
            if (preg_match('//u', $head) && ($k === 0 || preg_match('/^[\xc2-\xf4][\x80-\xbf]*$/D', $tail))) {
                $ok = true;
                break;
            }
        }
        if (!$ok) {
            return null;
        }
        return preg_match(self::CTL, $d) ? null : 'text';
    }

    /** [views or null, unread or null, uninspectable, opaque?] for the first bytes of a non-multipart body (at most cap + 1) */
    public static function info(string $kind, ?string $enc, string $data, bool $complete, $contentType, int $cap): array
    {
        if ($enc !== null) {
            [$out, $ok] = self::inflate($data, $enc, $cap, $complete);
            if ($out === null) {
                return [null, 'encoding', false];
            }
            $data = $out;
            $complete = $ok;
        }
        $complete = $complete && strlen($data) <= $cap;
        $data = substr($data, 0, $cap);
        if ($data === '') {
            return [null, $complete ? null : 'too-large', false];
        }
        if ($kind === 'binary') {
            if (self::sniff($data) === null) {
                return [null, null, false, true]; // real binary bytes: never inspected, never size-limited (4th: opaque)
            }
            $kind = 'any';
        }
        if ($kind === 'multipart') {
            $kind = 'any'; // no boundary: read like any body
        }
        $v = self::views($kind, $data, $complete, $contentType);
        return [$v, $complete ? null : 'too-large', $v === null];
    }

    // ---- files PHP's parser already took apart ($_FILES, PSR-7 uploaded files, Symfony UploadedFile) ---------------

    /**
     * views of uploaded files: [views, too-large, unscanned]. unscanned = a binary file part the guard could not fully
     * inspect (strict uploads refuses it). $files: list of [field, name, type, fullPath, tmpPath|null, error].
     * Names, types and full paths are always inspected; a file's content when its type is text-like, its name is empty
     * (PHP keeps filename="dir/" as a file named "", Django reads it as a field) or its first bytes look like text or
     * JSON, at most `cap` bytes for all files together. Real binary uploads are never inspected nor size-limited.
     */
    public static function fileViews(array $files, int $cap): array
    {
        if (!$files) {
            return [[], false, false];
        }
        $meta = new \stdClass();
        $views = [];
        $used = 0;
        $tooLarge = false;
        $unscanned = false; // a file part the guard could not fully inspect (opaque binary): strict uploads can refuse it
        foreach ($files as [$field, $name, $type, $full, $tmp, $err]) {
            $m = new \stdClass();
            $m->name = Js::scrub((string) $name);
            $m->type = Js::scrub((string) $type);
            if ($full !== null && $full !== '') {
                $m->full_path = Js::scrub((string) $full);
            }
            $meta->{Js::propKey(Js::scrub((string) $field))} = $m;
            if ((int) $err !== 0 || $tmp === null || $tmp === '') {
                continue;
            }
            // $tmp: a file path, or a reader fn(int $max): ?string (a PSR-7 / Symfony upload's stream)
            $read = $tmp instanceof \Closure ? $tmp : static function (int $max) use ($tmp): ?string {
                if (!is_string($tmp) || !is_file($tmp) || !is_readable($tmp)) {
                    return null;
                }
                $fh = @fopen($tmp, 'rb');
                if (!$fh) {
                    return null;
                }
                $d = '';
                while (strlen($d) < $max && !feof($fh)) {
                    $c = fread($fh, min(65536, $max - strlen($d)));
                    if ($c === false || $c === '') {
                        break;
                    }
                    $d .= $c;
                }
                fclose($fh);
                return $d;
            };
            $head = $read(self::SNIFF);
            if ($head === null) {
                continue;
            }
            $nameless = !self::fileName((string) $name); // "", "." or "..": Django reads it as a text field
            if (!$nameless && !preg_match(self::TEXT_CT, trim((string) $type)) && self::sniff($head) === null) {
                $unscanned = true; // opaque binary bytes: a scanning blind spot (strict uploads can refuse it)
                continue; // a real binary upload
            }
            $room = $cap - $used;
            if ($room <= 0) {
                $tooLarge = true;
                break;
            }
            $data = (string) $read($room + 1);
            $whole = strlen($data) <= $room;
            if (!$whole) {
                $tooLarge = true;
            }
            $data = substr($data, 0, $room);
            $used += strlen($data);
            $v = self::views('any', $data, $whole, (string) $type);
            if ($v === null) {
                return [null, $tooLarge, $unscanned];
            }
            foreach ($v as $x) {
                self::addView($views, $x);
            }
        }
        array_unshift($views, $meta);
        return [$views, $tooLarge, $unscanned];
    }

    /** $_FILES (the transposed nested shape) as a flat list of [field, name, type, fullPath, tmp, error] */
    public static function flattenFiles(array $files): array
    {
        $out = [];
        foreach ($files as $field => $f) {
            if (!is_array($f) || !array_key_exists('name', $f)) {
                continue;
            }
            self::walkFile((string) $field, $f['name'], $f['type'] ?? null, $f['full_path'] ?? null, $f['tmp_name'] ?? null, $f['error'] ?? 0, $out);
        }
        return $out;
    }

    private static function walkFile(string $field, $name, $type, $full, $tmp, $err, array &$out): void
    {
        if (is_array($name)) {
            foreach ($name as $k => $n) {
                self::walkFile($field . '[' . $k . ']', $n, is_array($type) ? ($type[$k] ?? null) : null, is_array($full) ? ($full[$k] ?? null) : null,
                    is_array($tmp) ? ($tmp[$k] ?? null) : null, is_array($err) ? ($err[$k] ?? 0) : 0, $out);
            }
            return;
        }
        $out[] = [$field, (string) $name, (string) $type, $full === null ? null : (string) $full, (is_string($tmp) || $tmp instanceof \Closure) ? $tmp : null, (int) $err];
    }

    /** merge views lists, never twice the same view */
    public static function merge(array ...$lists): array
    {
        $out = [];
        foreach ($lists as $l) {
            foreach ($l as $v) {
                self::addView($out, $v);
            }
        }
        return $out;
    }

    // ---- raw multipart bytes: one strict streaming parser -------------------------------------------------------

    /** a MultipartScan for this Content-Type, null when it names no boundary (read like any body), false when it names
     *  two (uninspectable) */
    public static function startMultipart($contentType, int $cap, ?int $limit = null)
    {
        preg_match_all('~;\s*boundary\s*=\s*(?:"([^"]{1,200})"|([^";\s]{1,200}))~i', (string) $contentType, $m, PREG_SET_ORDER);
        if (!$m) {
            return null;
        }
        if (count($m) > 1) {
            return false;
        }
        $b = ($m[0][1] ?? '') !== '' ? $m[0][1] : ($m[0][2] ?? '');
        return new MultipartScan($b, (string) $contentType, $cap, $limit);
    }

    /** the file name Django keeps (sanitize_file_name); "", "." and ".." are not names */
    public static function fileName(string $v): bool
    {
        if (strpos($v, "''") !== false) {
            $v = Js::lenientDecode(explode("''", $v, 2)[1]);
        }
        $v = html_entity_decode($v, ENT_QUOTES | ENT_HTML5, 'UTF-8');
        $v = str_replace('\\', '/', $v);
        $p = strrpos($v, '/');
        if ($p !== false) {
            $v = substr($v, $p + 1);
        }
        $v = (string) preg_replace('/[\p{Cc}\p{Cf}\p{Cs}\p{Co}\p{Cn}\p{Zl}\p{Zp}]|(?! )\p{Zs}/u', '', Js::scrub($v));
        $v = trim($v);
        return !in_array($v, ['', '.', '..'], true);
    }

    /** a filename* every reader decodes the same way (RFC 2231/5987: utf-8 or us-ascii, clean %XX escapes) */
    public static function rfc2231Clean(string $v): bool
    {
        if (!preg_match("/^(?i:utf-8|us-ascii)'[A-Za-z0-9-]*'(?:[A-Za-z0-9!#$&+.^_`|~-]|%[0-9A-Fa-f]{2})*$/D", $v)) {
            return false;
        }
        [$charset, , $value] = explode("'", $v, 3);
        $raw = (string) preg_replace_callback('/%([0-9A-Fa-f]{2})/', static fn ($m) => \chr((int) hexdec($m[1])), $value);
        return Js::lower($charset) === 'us-ascii' ? !preg_match('/[\x80-\xff]/', $raw) : preg_match('//u', $raw) === 1;
    }

    /** [name, isFile] from a part's Content-Disposition, or null when frameworks may read it differently */
    public static function disposition(string $v): ?array
    {
        if (!preg_match('/^[ \t]*form-data[ \t]*/i', $v, $m)) {
            return null;
        }
        $pos = strlen($m[0]);
        $params = [];
        $tok = "[!#$%&'*+.^_`|~0-9A-Za-z-]+";
        while ($pos < strlen($v)) {
            if (!preg_match('/\G;[ \t]*(' . $tok . ')[ \t]*=[ \t]*(?:"([^"\\\\]*)"|(' . $tok . '))[ \t]*/', $v, $p, 0, $pos)) {
                return null;
            }
            $k = Js::lower($p[1]);
            if (isset($params[$k])) {
                return null;
            }
            $params[$k] = isset($p[3]) && $p[3] !== '' ? $p[3] : $p[2];
            $pos += strlen($p[0]);
        }
        if (!isset($params['name'])) {
            return null;
        }
        if (isset($params['filename*']) && !self::rfc2231Clean($params['filename*'])) {
            return null;
        }
        $names = [];
        foreach (['filename', 'filename*'] as $k) {
            if (isset($params[$k])) {
                $names[] = $params[$k];
            }
        }
        $isFile = (bool) $names;
        foreach ($names as $n) {
            $isFile = $isFile && self::fileName($n);
        }
        return [$params['name'], $isFile];
    }

    /** text is checked against TEXT_CT (used by MultipartScan) */
    public static function textType(string $ct): bool
    {
        return preg_match(self::TEXT_CT, trim($ct)) === 1;
    }

    /** add a view (dedupe); for MultipartScan */
    public static function add(array &$views, $v): void
    {
        self::addView($views, $v);
    }

    public static function oneTextOf(string $data, array $encs, bool $complete): ?string
    {
        return self::oneText($data, $encs, $complete);
    }

    public const HEADER_LIMIT = self::HEADER_MAX;
}
