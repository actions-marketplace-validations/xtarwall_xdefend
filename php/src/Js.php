<?php

declare(strict_types=1);

namespace XDefend;

/**
 * JavaScript behaviour the rules depend on, kept on purpose (rules/README.md): lengths in UTF-16 code units, the WHATWG
 * UTF-8 decoder, lenient percent decoding, String.prototype.trim, JSON.parse keeping objects apart from arrays,
 * JSON.stringify with JS key order and number output, and forgiving base64 (atob).
 *
 * Strings are PHP UTF-8 byte strings, always valid UTF-8 once they reach a rule (Js::utf8 / Js::latin1 make them so).
 * A lone surrogate, which JS can hold and UTF-8 cannot, is written as U+FFFD (as the Go port does).
 */
final class Js
{
    /** the JS whitespace set (\s and String.prototype.trim), as a PCRE class body */
    public const WS_CLASS = "\\x09-\\x0d \u{a0}\u{1680}\u{2000}-\u{200a}\u{2028}\u{2029}\u{202f}\u{205f}\u{3000}\u{feff}";

    /** the length JavaScript reports: UTF-16 code units (an astral character counts 2) */
    public static function len(string $s): int
    {
        $n = strlen($s);
        if ($n === 0 || !preg_match('/[\x80-\xff]/', $s)) {
            return $n;
        }
        return $n - (int) preg_match_all('/[\x80-\xbf]/', $s) + (int) preg_match_all('/[\xf0-\xf7]/', $s);
    }

    /** s.slice(0, n) in UTF-16 code units; a pair cut in two leaves U+FFFD (JS keeps a lone high surrogate) */
    public static function slice(string $s, int $n): string
    {
        if ($n <= 0) {
            return '';
        }
        if (strlen($s) <= $n) {
            return $s; // a character never has more UTF-16 code units than UTF-8 bytes
        }
        $units = 0;
        $len = strlen($s);
        for ($i = 0; $i < $len;) {
            $b = ord($s[$i]);
            $size = $b < 0x80 ? 1 : ($b >= 0xf0 ? 4 : ($b >= 0xe0 ? 3 : 2));
            $w = $size === 4 ? 2 : 1;
            if ($units + $w > $n) {
                if ($w === 2 && $units + 1 === $n) {
                    return substr($s, 0, $i) . "\u{fffd}";
                }
                return substr($s, 0, $i);
            }
            $units += $w;
            $i += $size;
        }
        return $s;
    }

    /** TextDecoder("utf-8").decode(bytes): a leading BOM dropped, each maximal invalid subpart becomes U+FFFD */
    public static function utf8(string $b): string
    {
        if (strncmp($b, "\xef\xbb\xbf", 3) === 0) {
            $b = substr($b, 3);
        }
        return self::scrub($b);
    }

    /** bytes as UTF-8 with every maximal invalid subpart replaced by U+FFFD (no BOM handling) */
    public static function scrub(string $b): string
    {
        if (preg_match('//u', $b) === 1) {
            return $b;
        }
        $out = '';
        $n = strlen($b);
        $i = 0;
        while ($i < $n) {
            $c = ord($b[$i]);
            if ($c < 0x80) {
                $out .= $b[$i];
                $i++;
                continue;
            }
            if ($c >= 0xc2 && $c <= 0xdf) {
                $need = 1;
                $lo = 0x80;
                $hi = 0xbf;
            } elseif ($c >= 0xe0 && $c <= 0xef) {
                $need = 2;
                $lo = $c === 0xe0 ? 0xa0 : 0x80;
                $hi = $c === 0xed ? 0x9f : 0xbf;
            } elseif ($c >= 0xf0 && $c <= 0xf4) {
                $need = 3;
                $lo = $c === 0xf0 ? 0x90 : 0x80;
                $hi = $c === 0xf4 ? 0x8f : 0xbf;
            } else {
                $out .= "\u{fffd}";
                $i++;
                continue;
            }
            $j = $i + 1;
            $ok = true;
            for ($k = 0; $k < $need; $k++, $j++) {
                if ($j >= $n) {
                    $ok = false;
                    break;
                }
                $d = ord($b[$j]);
                if ($d < $lo || $d > $hi) {
                    $ok = false;
                    break;
                }
                $lo = 0x80;
                $hi = 0xbf;
            }
            if ($ok) {
                $out .= substr($b, $i, $need + 1);
                $i += $need + 1;
            } else {
                $out .= "\u{fffd}";
                $i = $j; // the maximal subpart ends where the sequence broke
            }
        }
        return $out;
    }

    /** bytes read as Latin-1 (how Node reads header and request-target bytes), as UTF-8 */
    public static function latin1(string $b): string
    {
        if (!preg_match('/[\x80-\xff]/', $b)) {
            return $b;
        }
        return (string) preg_replace_callback('/[\x80-\xff]/', static fn ($m) => self::chr(ord($m[0])), $b);
    }

    /** the UTF-8 bytes of a code point (a surrogate becomes U+FFFD) */
    public static function chr(int $cp): string
    {
        if ($cp < 0x80) {
            return \chr($cp);
        }
        if ($cp < 0x800) {
            return \chr(0xc0 | ($cp >> 6)) . \chr(0x80 | ($cp & 0x3f));
        }
        if ($cp >= 0xd800 && $cp <= 0xdfff) {
            return "\u{fffd}";
        }
        if ($cp < 0x10000) {
            return \chr(0xe0 | ($cp >> 12)) . \chr(0x80 | (($cp >> 6) & 0x3f)) . \chr(0x80 | ($cp & 0x3f));
        }
        return \chr(0xf0 | ($cp >> 18)) . \chr(0x80 | (($cp >> 12) & 0x3f)) . \chr(0x80 | (($cp >> 6) & 0x3f)) . \chr(0x80 | ($cp & 0x3f));
    }

    /** the code points of a valid UTF-8 string */
    public static function codePoints(string $s): array
    {
        $out = [];
        $n = strlen($s);
        for ($i = 0; $i < $n;) {
            $c = ord($s[$i]);
            if ($c < 0x80) {
                $out[] = $c;
                $i++;
            } elseif ($c < 0xe0) {
                $out[] = (($c & 0x1f) << 6) | (ord($s[$i + 1]) & 0x3f);
                $i += 2;
            } elseif ($c < 0xf0) {
                $out[] = (($c & 0x0f) << 12) | ((ord($s[$i + 1]) & 0x3f) << 6) | (ord($s[$i + 2]) & 0x3f);
                $i += 3;
            } else {
                $out[] = (($c & 0x07) << 18) | ((ord($s[$i + 1]) & 0x3f) << 12) | ((ord($s[$i + 2]) & 0x3f) << 6) | (ord($s[$i + 3]) & 0x3f);
                $i += 4;
            }
        }
        return $out;
    }

    public static function fromCodePoints(array $cps): string
    {
        $s = '';
        foreach ($cps as $c) {
            $s .= self::chr($c);
        }
        return $s;
    }

    public static function isAscii(string $s): bool
    {
        return !preg_match('/[\x80-\xff]/', $s);
    }

    /** ASCII lower case (strtolower is locale-dependent before PHP 8.2) */
    public static function lower(string $s): string
    {
        return strtr($s, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz');
    }

    public static function upper(string $s): string
    {
        return strtr($s, 'abcdefghijklmnopqrstuvwxyz', 'ABCDEFGHIJKLMNOPQRSTUVWXYZ');
    }

    /** String.prototype.trim. Invalid UTF-8 (or any PCRE error) throws RegexError, never a silent '' */
    public static function trim(string $s): string
    {
        $r = preg_replace('/^[' . self::WS_CLASS . ']+|[' . self::WS_CLASS . ']+$/uD', '', $s);
        if ($r === null) {
            throw new RegexError('trim: ' . preg_last_error_msg());
        }
        return $r;
    }

    /**
     * a request key made safe as a \stdClass property name (PHP throws on a name starting with "\0"), one to one: a
     * leading "\0" becomes the two characters \0 and a leading backslash is doubled, every other key is unchanged
     */
    public static function propKey(string $k): string
    {
        $c = $k[0] ?? '';
        if ($c === "\0") {
            return '\\0' . substr($k, 1);
        }
        if ($c === '\\') {
            return '\\\\' . substr($k, 1);
        }
        return $k;
    }

    /** every run of %XX decoded as UTF-8 with the WHATWG decoder; anything else stays literal */
    public static function lenientDecode(string $s): string
    {
        if (strpos($s, '%') === false) {
            return $s;
        }
        return (string) preg_replace_callback('/(?:%[0-9A-Fa-f]{2})+/', static fn ($m) => self::utf8((string) hex2bin(str_replace('%', '', $m[0]))), $s);
    }

    // ---- JSON.parse / JSON.stringify ------------------------------------------------------------------------------

    /** JSON.parse(text): [true, value] (objects as \stdClass, arrays as lists) or [false, null] where JS throws */
    public static function jsonParse(string $text): array
    {
        try {
            $v = json_decode($text, false, 10000, JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            if ($e->getCode() === JSON_ERROR_INVALID_PROPERTY_NAME) {
                // a key starting with "\0": JS parses it, PHP objects cannot hold it; never read as "not JSON"
                throw new \UnexpectedValueException('JSON key starting with NUL: uninspectable');
            }
            return [false, null];
        }
        return [true, $v];
    }

    /** true when v is a JS object or array (a \stdClass, or a PHP array) */
    public static function isContainer($v): bool
    {
        return $v instanceof \stdClass || is_array($v);
    }

    /** a PHP array is a JS array when it is a list, else an object */
    public static function isList($v): bool
    {
        return is_array($v) && ($v === [] || array_keys($v) === range(0, count($v) - 1));
    }

    /** [key, value] pairs of a JS object (a \stdClass or an associative array), keys as strings */
    public static function entries($v): array
    {
        $out = [];
        foreach (($v instanceof \stdClass ? get_object_vars($v) : $v) as $k => $x) {
            $out[] = [(string) $k, $x];
        }
        return $out;
    }

    private static function isIndexKey(string $k): bool
    {
        return preg_match('/^(?:0|[1-9][0-9]*)$/D', $k) === 1 && (strlen($k) < 10 || (float) $k < 4294967295.0);
    }

    public static function quote(string $s): string
    {
        return '"' . preg_replace_callback('/["\\\\\x00-\x1f]/', static function ($m) {
            $c = $m[0];
            $short = ['"' => '\\"', '\\' => '\\\\', "\x08" => '\\b', "\x0c" => '\\f', "\n" => '\\n', "\r" => '\\r', "\t" => '\\t'];
            return $short[$c] ?? sprintf('\\u%04x', ord($c));
        }, $s) . '"';
    }

    /** JSON.stringify(v) (no spaces), iterative: a body nested thousands deep is still written out */
    public static function stringify($v): string
    {
        $out = [];
        $todo = [[0, $v]];
        while ($todo) {
            [$op, $x] = array_pop($todo);
            if ($op === 1) {
                $out[] = $x;
                continue;
            }
            if ($x === null) {
                $out[] = 'null';
            } elseif (is_bool($x)) {
                $out[] = $x ? 'true' : 'false';
            } elseif (is_string($x)) {
                $out[] = self::quote($x);
            } elseif (is_int($x) || is_float($x)) {
                $out[] = self::number($x);
            } elseif (self::isList($x)) {
                $seq = [[1, '[']];
                foreach ($x as $i => $item) {
                    if ($i) {
                        $seq[] = [1, ','];
                    }
                    $seq[] = [0, $item];
                }
                $seq[] = [1, ']'];
                for ($i = count($seq) - 1; $i >= 0; $i--) {
                    $todo[] = $seq[$i];
                }
            } elseif (self::isContainer($x)) {
                $idx = [];
                $rest = [];
                foreach (self::entries($x) as $e) {
                    if (self::isIndexKey($e[0])) {
                        $idx[] = $e;
                    } else {
                        $rest[] = $e;
                    }
                }
                usort($idx, static fn ($a, $b) => (float) $a[0] <=> (float) $b[0]);
                $seq = [[1, '{']];
                $i = 0;
                foreach (array_merge($idx, $rest) as [$k, $val]) {
                    $seq[] = [1, ($i++ ? ',' : '') . self::quote($k) . ':'];
                    $seq[] = [0, $val];
                }
                $seq[] = [1, '}'];
                for ($i = count($seq) - 1; $i >= 0; $i--) {
                    $todo[] = $seq[$i];
                }
            } else {
                $out[] = 'null';
            }
        }
        return implode('', $out);
    }

    /** Number.prototype.toString for a number (NaN and the infinities are written null, as JSON.stringify does) */
    public static function number($x): string
    {
        if (is_int($x)) {
            if (abs($x) <= 9007199254740992) {
                return (string) $x;
            }
            $x = (float) $x;
        }
        if (!is_finite($x)) {
            return 'null';
        }
        if ($x == 0.0) {
            return '0';
        }
        $sign = $x < 0 ? '-' : '';
        $a = abs($x);
        for ($p = 1; $p <= 17; $p++) {
            $t = sprintf('%.' . ($p - 1) . 'e', $a);
            if ((float) $t === $a) {
                break;
            }
        }
        [$mant, $exp] = explode('e', $t);
        $digits = rtrim(str_replace('.', '', $mant), '0');
        if ($digits === '') {
            $digits = '0';
        }
        $k = strlen($digits);
        $n = (int) $exp + 1;
        if ($k <= $n && $n <= 21) {
            return $sign . $digits . str_repeat('0', $n - $k);
        }
        if (0 < $n && $n <= 21) {
            return $sign . substr($digits, 0, $n) . '.' . substr($digits, $n);
        }
        if (-6 < $n && $n <= 0) {
            return $sign . '0.' . str_repeat('0', -$n) . $digits;
        }
        $e = $n - 1;
        return $sign . ($k === 1 ? $digits : $digits[0] . '.' . substr($digits, 1)) . 'e' . ($e > 0 ? '+' : '-') . abs($e);
    }

    /** a JS object key for a PHP scalar */
    public static function key($k): string
    {
        return is_string($k) ? $k : (is_int($k) || is_float($k) ? self::number($k) : (string) $k);
    }

    /** window.atob: the bytes as a Latin-1 string (UTF-8 encoded here); null where atob throws */
    public static function atob(string $s): ?string
    {
        $s = (string) preg_replace('/[\t\n\f\r ]/', '', $s);
        if (strlen($s) % 4 === 0) {
            if (substr($s, -2) === '==') {
                $s = substr($s, 0, -2);
            } elseif (substr($s, -1) === '=') {
                $s = substr($s, 0, -1);
            }
        }
        if (strlen($s) % 4 === 1 || !preg_match('/^[A-Za-z0-9+\/]*$/D', $s)) {
            return null;
        }
        $alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
        $out = '';
        $buf = 0;
        $bits = 0;
        $n = strlen($s);
        for ($i = 0; $i < $n; $i++) {
            $buf = (($buf << 6) | strpos($alpha, $s[$i])) & 0xffffff;
            $bits += 6;
            if ($bits >= 8) {
                $bits -= 8;
                $out .= \chr(($buf >> $bits) & 0xff);
            }
        }
        return self::latin1($out);
    }
}
