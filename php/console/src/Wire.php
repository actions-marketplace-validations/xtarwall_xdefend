<?php

declare(strict_types=1);

namespace XDefend\Console;

use XDefend\Js;

/** the wire contract shared by both reporters (console/console.js; CONSOLE-PORTS-DESIGN "Wire contract") */
final class Wire
{
    public const DEFEND_KEY_CONTEXT = 'dh-defend-v1';
    public const DEFEND_SIGNATURE_HEADER = 'x-xtarwall-defend-signature';
    public const DECOY_SIGNATURE_HEADER = 'x-xtarwall-signature';
    public const TOLERANCE_S = 300;
    public const MAX_ANSWER = 1000000;
    public const UUID = '/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/D';
    public const SIG = '/^t=(\d{1,12}),v1=([0-9a-f]{64})$/D';
    public const CAPS = ['ip' => 64, 'country' => 8, 'userAgent' => 512, 'method' => 16, 'path' => 512];
    public const MAX_SOURCES = 5000;
    public const NET_SHARE = 312; // MAX_SOURCES / 16
    public const WIDE_SHARE = 500;
    private const LOOPBACK = ['localhost', '127.0.0.1', '::1', '[::1]'];

    /** retry waits are multiplied by this (tests shrink it; the computed waits, budgets and caps are the JS ones) */
    public static float $delayScale = 1.0;

    public static function clamp($v, float $d, float $lo, float $hi): float
    {
        if (!(is_int($v) || is_float($v)) || !is_finite((float) $v)) {
            return $d;
        }
        return max($lo, min((float) $v, $hi));
    }

    /** base64url (padding optional) -> bytes; '' when unreadable */
    public static function b64url($s): string
    {
        if (!is_string($s)) {
            return '';
        }
        $t = strtr(trim($s), '-_', '+/');
        if (preg_match('~^[A-Za-z0-9+/]*={0,2}$~D', $t) !== 1) {
            return '';
        }
        $r = base64_decode($t . str_repeat('=', (4 - strlen($t) % 4) % 4), true);
        return $r === false ? '' : $r;
    }

    /** https only, except plain http to this machine's loopback names; no user-info */
    public static function secureUrl($raw, string $who, string $field): string
    {
        if (!is_string($raw) || preg_match('~^https?://[^\s/]+(/\S*)?$~D', $raw) !== 1) {
            throw new \InvalidArgumentException("$who: $field must be https://<your console>");
        }
        $u = parse_url($raw);
        if (!is_array($u) || !isset($u['host'], $u['scheme'])) {
            throw new \InvalidArgumentException("$who: $field must be https://<your console> (not a valid URL)");
        }
        if (isset($u['user']) || isset($u['pass']) || strpos(explode('/', $raw, 4)[2] ?? '', '@') !== false) {
            throw new \InvalidArgumentException("$who: $field must not carry a user name or password (user@host)");
        }
        $scheme = strtolower($u['scheme']);
        if ($scheme === 'https' || ($scheme === 'http' && in_array(strtolower($u['host']), self::LOOPBACK, true))) {
            return $raw;
        }
        throw new \InvalidArgumentException("$who: $field must be https:// (plain http:// only for localhost, 127.0.0.1 or [::1] in development)");
    }

    /** JS Date.prototype.toISOString of epoch ms */
    public static function iso(float $ms): string
    {
        $ms = (int) floor($ms);
        $s = intdiv($ms, 1000) - ($ms % 1000 < 0 ? 1 : 0);
        return gmdate('Y-m-d\TH:i:s', $s) . sprintf('.%03dZ', (($ms % 1000) + 1000) % 1000);
    }

    /** the source object: a missing field (JS undefined) left out, every string a non-empty string cut to its cap */
    public static function src(array $i): array
    {
        $out = [];
        foreach (['ip', 'asn', 'country', 'userAgent', 'method', 'path'] as $k) {
            $v = $i[$k] ?? null;
            if ($k === 'asn') {
                if ((is_int($v) || is_float($v)) && is_finite((float) $v)) {
                    $out[$k] = $v;
                }
            } elseif (is_string($v) && $v !== '') {
                if (preg_match('//u', $v) !== 1) {
                    $v = (string) preg_replace('/[\x80-\xFF]/', '?', $v);
                }
                $out[$k] = Js::slice($v, self::CAPS[$k]);
            }
        }
        return $out;
    }

    /** JSON.stringify of a wire body */
    public static function json(array $o): string
    {
        return (string) json_encode($o, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR);
    }

    public static function sign(string $key, int $t, string $body): string
    {
        return hash_hmac('sha256', $t . '.' . $body, $key);
    }

    public static function retryable(int $status): bool
    {
        return $status === 429 || $status <= 0 || $status >= 500;
    }

    public static function uuid4(): string
    {
        $b = random_bytes(16);
        $b[6] = chr((ord($b[6]) & 0x0f) | 0x40);
        $b[8] = chr((ord($b[8]) & 0x3f) | 0x80);
        return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($b), 4));
    }

    /** [source key, /24|/48 net, /16|/32 wide], each non-IP source in one '-' bucket */
    public static function keys($ip): array
    {
        $k = \XDefend\XDefend::sourceKeys($ip);
        return $k ?? ['-', '-', '-'];
    }

    /**
     * a signed answer: the verified JSON object, or null. Header ^t=..,v1=<64 hex>$, |now - t| <= 300 s, declared and
     * actual length <= 1 MB, HMAC (K) over the EXACT body bytes (constant time), a JSON object naming our org.
     * @return array{0:int,1:array}|null [t, answer]
     */
    public static function verify(array $headers, ?string $body, string $key, string $org, float $nowMs): ?array
    {
        $sig = $headers[self::DEFEND_SIGNATURE_HEADER] ?? null;
        if ($body === null || !is_string($sig) || preg_match(self::SIG, $sig, $m) !== 1) {
            return null;
        }
        $t = (int) $m[1];
        if (abs($nowMs / 1000 - $t) > self::TOLERANCE_S) {
            return null;
        }
        $declared = (string) ($headers['content-length'] ?? '');
        if ((preg_match('/^\d+$/D', $declared) === 1 && (float) $declared > self::MAX_ANSWER) || strlen($body) > self::MAX_ANSWER) {
            return null;
        }
        if (!hash_equals(self::sign($key, $t, $body), $m[2])) {
            return null;
        }
        $j = json_decode($body, true, 512, JSON_BIGINT_AS_STRING);
        if (!is_array($j) || ($j !== [] && array_is_list($j)) || ($j['orgId'] ?? null) !== $org) {
            return null;
        }
        return [$t, $j];
    }

    /** the store's error handling in one place: a store that cannot be used turns into the in-memory one */
    public static function storeOf($opt, \Closure $tell): Store
    {
        try {
            $s = \XDefend\SharedState::fromOption($opt);
        } catch (\InvalidArgumentException $e) {
            throw $e;
        }
        return new Store($s, $tell);
    }
}
