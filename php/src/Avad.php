<?php

declare(strict_types=1);

namespace XDefend;

/**
 * XDefend avad: a PURE mapper, ported from avad.js, from one guard event (the array the guard hands your onEvent
 * callback) to an AVAD event, the open agent-defence spec's wire format (github.com/xtarwall/agent-defence-spec, DRAFT
 * 0.2, wire identifier "avad/0.2", section 4.1). No dependencies (no mbstring), no network code, no I/O, not used by
 * the guard itself.
 *
 * Every port gives the answers in conformance/avad-cases.json (generated from avad.js): the required fields (spec, id,
 * time as YYYY-MM-DDTHH:MM:SS.mmmZ, signal, class; decoy.kind + decoy.id on decoy signals; identity.kind +
 * identity.hash + identity.hash_key_id when known), the identity ONLY as a keyed hash (64 lower-case hex plus a kind
 * and a key id, else dropped), no query string, fragment or path parameter (the event's `reportPath`, cut from the RAW
 * target, wins over `path`; each segment is cut at ';' and '%3B' again here), every copied string made inert (controls,
 * line/paragraph separators and text-direction characters removed, then capped by code points), and signals outside the
 * closed list prefixed "x-xtarwall." (class "context"; x-xtarwall.decoy_touched, a decoy hit of unnamed kind, is
 * near-certain).
 *
 *   $guard = XDefend::create(['onEvent' => fn (array $ev) => error_log(json_encode(Avad::toAvad($ev)))]);
 */
final class Avad
{
    public const SPEC = 'avad/0.2';
    /** caps, in Unicode code points, for each copied string (section 4.1 "its length capped") */
    public const CAPS = ['path' => 512, 'user_agent' => 256, 'method' => 16, 'ip' => 64, 'country' => 8, 'label' => 128];

    // C0 + DEL + C1 controls, the Arabic letter mark, LRM/RLM, the line and paragraph separators, the bidi embeddings /
    // overrides (U+202A-U+202E) and isolates (U+2066-U+2069): the same class as avad.js
    private const NOT_INERT = '/[\x{0000}-\x{001f}\x{007f}-\x{009f}\x{061c}\x{200e}\x{200f}\x{2028}\x{2029}\x{202a}-\x{202e}\x{2066}-\x{2069}]/u';
    private const HASH_RE = '/\A[0-9a-f]{64}\z/';
    private const UUID_RE = '/\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z/i';
    /** the closed canary location list (DecoyGuard::CANARY_LOCATIONS), exported as the spec's optional decoy.placement */
    /** the closed section 6 response list (AVAD 0.2): an action outside it goes out as x-xtarwall.response_<name> (context) */
    public const RESPONSES = ['session_kill', 'key_rotate', 'component_isolate', 'identity_quarantine', 'serve_decoys', 'path_slam', 'request_refuse', 'source_refuse'];
    public const PLACEMENTS = ['env_file', 'client_bundle', 'html_comment', 'api_response', 'db_row', 'log_line', 'config_repo', 'ci_secret'];
    private const DECOY_SIGNAL = ['route' => 'decoy.route_touched', 'canary' => 'decoy.canary_used', 'honey' => 'decoy.honey_read'];

    /** make one copied string inert (section 4.1): drop control, line-break and text-direction characters, cap by code
     *  points. A non-string becomes "". Invalid UTF-8 bytes become "?" first (a PHP string can hold them; JSON cannot). */
    public static function inert($s, int $cap): string
    {
        if (!is_string($s) || $s === '' || $cap <= 0) {
            return '';
        }
        if (preg_match('//u', $s) !== 1) {
            $s = (string) preg_replace('/[\x80-\xFF]/', '?', $s);
        }
        $s = (string) preg_replace(self::NOT_INERT, '', $s);
        if (strlen($s) <= $cap) {
            return $s; // at most $cap bytes = at most $cap code points
        }
        preg_match_all('/./su', $s, $m);
        return implode('', array_slice($m[0], 0, $cap));
    }

    /** the identity block, or null: only a keyed hash (64 lower-case hex) with a non-empty kind and key id is kept. */
    public static function identityBlock($id): ?array
    {
        if (!is_array($id)) {
            return null;
        }
        $hash = $id['hash'] ?? null;
        if (!is_string($hash) || preg_match(self::HASH_RE, $hash) !== 1) {
            return null;
        }
        $kind = self::inert($id['kind'] ?? null, self::CAPS['label']);
        $keyId = self::inert($id['hash_key_id'] ?? null, self::CAPS['label']);
        if ($kind === '' || $keyId === '') {
            return null;
        }
        return ['kind' => $kind, 'hash' => $hash, 'hash_key_id' => $keyId];
    }

    /** [signal, class, decoy block or null] for one guard event */
    public static function signal(array $ev): array
    {
        $type = is_string($ev['type'] ?? null) ? $ev['type'] : '';
        if ($type === 'decoy_hit') {
            $kind = $ev['decoyKind'] ?? null;
            $id = self::inert(self::jsString($ev['ref'] ?? null), self::CAPS['label']);
            $id = $id === '' ? 'unknown' : $id;
            if (is_string($kind) && isset(self::DECOY_SIGNAL[$kind])) {
                $decoy = ['kind' => $kind, 'id' => $id];
                $loc = $ev['decoyLocation'] ?? null;
                // decoy.placement only for a canary whose location is on the closed list; absent otherwise (never null)
                if ($kind === 'canary' && is_string($loc) && in_array($loc, self::PLACEMENTS, true)) {
                    $decoy['placement'] = $loc;
                }
                return [self::DECOY_SIGNAL[$kind], 'near_certain', $decoy];
            }
            return ['x-xtarwall.decoy_touched', 'near_certain', ['kind' => 'unknown', 'id' => $id]];
        }
        if ($type === 'rule_match') {
            return ['rule.signature_match', 'context', null];
        }
        if ($type === 'response_tripwire') {
            // a planted marker seen in an outgoing response; a response that could not be scanned is a warning, never a detection
            $action = $ev['action'] ?? null;
            if (($action === 'observed' || $action === 'blocked') && ($ev['reason'] ?? null) === null) {
                return ['decoy.marker_in_response', 'near_certain', ['kind' => 'marker', 'id' => 'response-tripwire']];
            }
            return ['x-xtarwall.response_unscanned', 'context', null];
        }
        if ($type === 'slam_blocked') {
            return ['x-xtarwall.slam_blocked', 'context', null];
        }
        if ($type === 'identity_denied') {
            return ['x-xtarwall.identity_denied', 'context', null];
        }
        if ($type === 'response') {
            $a = $ev['action'] ?? null;
            if (is_string($a) && in_array($a, self::RESPONSES, true)) {
                return ['response.' . $a, 'response', null];
            }
            $s = $a === null ? '' : (is_bool($a) ? ($a ? 'true' : 'false') : (is_scalar($a) ? (string) $a : ''));
            $c = (string) preg_replace('/[^a-z0-9_]/', '', self::inert($s, self::CAPS['label']));
            return ['x-xtarwall.response_' . ($c === '' ? 'unknown' : $c), 'context', null];
        }
        $t = (string) preg_replace('/[^a-z0-9_]/', '', self::inert($type, self::CAPS['label']));
        return ['x-xtarwall.' . ($t === '' ? 'unknown' : $t), 'context', null];
    }

    /** RFC 3339 UTC with milliseconds (the one shape every port writes); a non-number is "now" */
    public static function time($ms): string
    {
        $t = ((is_int($ms) || is_float($ms)) && is_finite((float) $ms)) ? (int) $ms : (int) floor(microtime(true) * 1000);
        $secs = intdiv($t, 1000);
        $milli = $t % 1000;
        if ($milli < 0) {
            $secs -= 1;
            $milli += 1000;
        }
        return gmdate('Y-m-d\TH:i:s', $secs) . sprintf('.%03dZ', $milli);
    }

    /** the path with no query string, fragment or path parameter (each segment cut at its first ';' or '%3B', any
     *  case), inert and capped; "/" when nothing is left (avad.js avadPath) */
    public static function path($p): string
    {
        $s = '';
        if (is_string($p)) {
            $s = preg_split('/[?#]/', $p, 2)[0];
            $s = implode('/', array_map(static fn (string $seg): string => preg_split('/;|%3[bB]/', $seg, 2)[0], explode('/', $s)));
        }
        $out = self::inert($s, self::CAPS['path']);
        return $out === '' ? '/' : $out;
    }

    /**
     * One guard event -> one AVAD 0.2 event (an array; json_encode it to ship). $opts: 'id' (a UUID to use, else a random
     * one), 'identity' (['kind', 'hash', 'hash_key_id'], wins over $ev['identity'], even when null).
     */
    public static function toAvad(array $ev, array $opts = []): array
    {
        [$signal, $class, $decoy] = self::signal($ev);
        $oid = $opts['id'] ?? null;
        $id = is_string($oid) && preg_match(self::UUID_RE, $oid) === 1 ? strtolower($oid) : self::uuid4();
        $out = ['spec' => self::SPEC, 'id' => $id, 'time' => self::time($ev['timestamp'] ?? null), 'signal' => $signal, 'class' => $class];
        $identity = self::identityBlock(array_key_exists('identity', $opts) ? $opts['identity'] : ($ev['identity'] ?? null));
        if ($identity !== null) {
            $out['identity'] = $identity;
        }
        if ($decoy !== null) {
            $out['decoy'] = $decoy;
        }
        if ($class === 'response') {
            // action.taken + action.mode (section 4.1, required for class response); the guard acts on its own ("auto");
            // action.expires (optional) when the action has a time limit
            $out['action'] = ['taken' => $ev['action'] ?? null, 'mode' => 'auto'];
            $x = $ev['expires'] ?? null;
            if (is_int($x) || (is_float($x) && is_finite($x))) {
                $out['action']['expires'] = self::time($x);
            }
        }
        $method = strtr(self::inert($ev['method'] ?? null, self::CAPS['method']), 'abcdefghijklmnopqrstuvwxyz', 'ABCDEFGHIJKLMNOPQRSTUVWXYZ');
        $http = $method !== '' ? ['method' => $method] : [];
        $rp = $ev['reportPath'] ?? null;
        $http['path'] = self::path(is_string($rp) ? $rp : ($ev['path'] ?? null)); // the raw-cut path wins (no path parameter)
        $out['http'] = $http;
        $source = [];
        $ip = self::inert($ev['ip'] ?? null, self::CAPS['ip']);
        if ($ip !== '') {
            $source['ip'] = $ip;
        }
        $asn = $ev['asn'] ?? null;
        if ((is_int($asn) || (is_float($asn) && is_finite($asn) && floor($asn) === $asn)) && $asn >= 0) {
            $source['asn'] = (int) $asn;
        }
        $country = self::inert($ev['country'] ?? null, self::CAPS['country']);
        if ($country !== '') {
            $source['country'] = $country;
        }
        $ua = self::inert($ev['userAgent'] ?? null, self::CAPS['user_agent']);
        if ($ua !== '') {
            $source['user_agent'] = $ua;
        }
        if ($source !== []) {
            $out['source'] = $source;
        }
        return $out;
    }

    /** JS String(v) for the scalar shapes an event ref can take; null = "" */
    private static function jsString($v): string
    {
        if ($v === null) {
            return '';
        }
        if (is_bool($v)) {
            return $v ? 'true' : 'false';
        }
        return is_scalar($v) ? (string) $v : '';
    }

    /** a random RFC 4122 version-4 UUID */
    private static function uuid4(): string
    {
        $b = random_bytes(16);
        $b[6] = chr((ord($b[6]) & 0x0F) | 0x40);
        $b[8] = chr((ord($b[8]) & 0x3F) | 0x80);
        $h = bin2hex($b);
        return substr($h, 0, 8) . '-' . substr($h, 8, 4) . '-' . substr($h, 12, 4) . '-' . substr($h, 16, 4) . '-' . substr($h, 20);
    }
}
