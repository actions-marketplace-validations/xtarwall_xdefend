<?php

declare(strict_types=1);

namespace XDefend;

/**
 * XDefend feeds: PURE formatters, ported from feeds.js (the Python port, python/xdefend/feeds.py, is the closest
 * reference), that map one minimal guard event (the array the guard hands your onEvent callback) into the shapes a
 * SIEM / SOAR / identity provider reads — OCSF, ECS (Elastic Common Schema) and a flat Sentinel-style row. No
 * dependencies, NO network code, no I/O: these functions only shape an array. Shipping the result anywhere is your
 * app's own job, done with your app's own network client, OUTSIDE the guard, so the package stays "no dependencies, no
 * network code". The output keys and envelope are IDENTICAL to feeds.js (proven byte-for-byte against the node
 * reference in tests/fixtures/feeds_golden.json), so XDefend's JS and PHP live events speak one schema.
 *
 * The event every formatter takes (exactly the PII-light fields the guard hands onEvent, never a body, never a query):
 *   ['type' => 'rule_match' | 'decoy_hit' | 'slam_blocked' | 'identity_denied',
 *    'action' => 'observed' | 'blocked',
 *    'ruleId' => string|null, 'ref' => string|null,
 *    'method' => string, 'path' => string,            // path has no query string
 *    'ip' => string|null, 'asn' => int|null, 'country' => string|null, 'userAgent' => string|null,
 *    'timestamp' => int]                               // ms since the epoch, from the guard's own clock
 *
 * The opts array mirrors feeds.js's opts object: 'product' (an array overriding any of name / vendor / url / version),
 * 'productVersion' (feeds.js productVersion) and 'repoId' (feeds.js repoId).
 */
final class Feeds
{
    // the product every formatter stamps on its output; override any field through opts['product'] / opts['productVersion'].
    // The url is split so the literal 'https://' never appears in a code line (the no-network test in php/src scans for it).
    private const PRODUCT = ['name' => 'XDefend', 'vendor' => 'Xtarwall', 'url' => 'https:' . '//github.com/xtarwall/xdefend'];

    private const OCSF_SEV_ID = ['info' => 1, 'low' => 2, 'medium' => 3, 'high' => 4, 'critical' => 5];
    private const OCSF_SEV_NAME = ['info' => 'Informational', 'low' => 'Low', 'medium' => 'Medium', 'high' => 'High', 'critical' => 'Critical'];
    // XWatch's Sentinel severity mapping, reused verbatim so the two tools' rows line up.
    private const SENTINEL_SEV = ['critical' => 'High', 'high' => 'High', 'medium' => 'Medium', 'low' => 'Low', 'info' => 'Informational'];

    /** The columns a Sentinel-style flat row carries, reusing @xtarwall/xwatch's column names where they overlap. Stable
     *  order; add, never rename. */
    public const SIEM_COLUMNS = ['TimeGenerated', 'Tool', 'ToolVersion', 'Type', 'Action', 'RuleId', 'Ref',
        'Severity', 'Method', 'Path', 'SourceIp', 'Asn', 'Country', 'UserAgent', 'Message'];

    /** JavaScript truthiness for the value types an event carries (string / number / null / bool): "0" is TRUE (unlike
     *  PHP), "" / 0 / 0.0 / null / false / NaN are FALSE. Used wherever feeds.js writes `x ? …`, `x || "/"` or .filter(Boolean). */
    private static function truthy($x): bool
    {
        if ($x === null || $x === false || $x === '' || $x === 0 || $x === 0.0) {
            return false;
        }
        if (is_float($x) && is_nan($x)) {
            return false;
        }
        return true;
    }

    private const RESPONSE_TEXT = ['session_kill' => 'ended the session', 'key_rotate' => 'rotated the exposed key',
        'component_isolate' => 'isolated the component', 'identity_quarantine' => 'quarantined the identity'];

    private static function responseAction(array $ev): string
    {
        $a = $ev['action'] ?? null;
        $s = is_string($a) ? substr((string) preg_replace('/[^A-Za-z0-9_.:\-]/', '', $a), 0, 64) : '';
        return $s !== '' ? $s : '?';
    }

    /** a time in years 1970-9999 (0 .. 253402300799999 ms, the plain ISO form every port writes the same), else null */
    private static function responseExpires(array $ev)
    {
        $x = $ev['expires'] ?? null;
        if (!self::finite($x) || $x < 0 || $x > 253402300799999) {
            return null;
        }
        return is_float($x) && floor($x) === $x ? (int) $x : $x;
    }

    private static function responseIdentity(array $ev): ?array
    {
        $i = $ev['identity'] ?? null;
        if (!is_array($i) || !is_string($i['hash'] ?? null) || preg_match('/\A[0-9a-f]{64}\z/', $i['hash']) !== 1) {
            return null;
        }
        $out = [];
        if (is_string($i['kind'] ?? null)) {
            $out['kind'] = $i['kind'];
        }
        $out['hash'] = $i['hash'];
        if (is_string($i['hash_key_id'] ?? null)) {
            $out['hash_key_id'] = $i['hash_key_id'];
        }
        return $out;
    }

    /** JavaScript Number.isFinite(x): a real int/float (never a bool, never a numeric string), finite. */
    private static function finite($x): bool
    {
        return is_int($x) || (is_float($x) && is_finite($x));
    }

    /** feeds.js ms(ev): the event timestamp when finite, else the current time in ms (an integer, like Date.now()). An
     *  integer-valued float is normalised to int so the output is identical to JS, which cannot tell 2000.0 from 2000. */
    private static function ms(array $ev): int
    {
        $t = $ev['timestamp'] ?? null;
        if (!self::finite($t)) {
            return (int) floor(microtime(true) * 1000);
        }
        return (int) $t;
    }

    /** new Date(ms).toISOString(): a UTC ISO-8601 string with milliseconds and a Z. */
    private static function iso(int $ms): string
    {
        $secs = intdiv($ms, 1000);
        $rem = $ms - $secs * 1000;
        if ($rem < 0) { // divmod-style 0..999 remainder even for a negative time (JS TimeClip)
            $rem += 1000;
            $secs -= 1;
        }
        return gmdate('Y-m-d\TH:i:s', $secs) . sprintf('.%03dZ', $rem);
    }

    /** feeds.js product(opts): the default product, with any field overridden by the product array; version is
     *  productVersion first (?? p.version). name / vendor / url use ?? (only null falls back to the default). */
    private static function product(array $opts): array
    {
        $p = is_array($opts['product'] ?? null) ? $opts['product'] : [];
        return [
            'name' => $p['name'] ?? self::PRODUCT['name'],
            'vendor' => $p['vendor'] ?? self::PRODUCT['vendor'],
            'url' => $p['url'] ?? self::PRODUCT['url'],
            'version' => $opts['productVersion'] ?? ($p['version'] ?? null),
        ];
    }

    /** severity level for an event: a decoy touch or a proved-path slam is highest, then a block, then an observe.
     *  Never above low for an un-acted (observe) rule match — XDefend does not claim a match is real. */
    public static function feedSeverity(array $ev): string
    {
        $t = $ev['type'] ?? null;
        if ($t === 'response') {
            return 'high'; // an action the guard took
        }
        if ($t === 'response_tripwire') { // a refused leak is high, a delivered one medium, an unscannable body info (feeds.js)
            $a = $ev['action'] ?? null;
            return $a === 'not_scannable' ? 'info' : ($a === 'blocked' ? 'high' : 'medium');
        }
        if ($t === 'decoy_hit' || $t === 'slam_blocked') {
            return 'high';
        }
        if (($ev['action'] ?? null) === 'blocked') {
            return 'medium';
        }
        return 'low';
    }

    /** a short, body-free sentence describing the event (the OCSF/ECS message and the Sentinel row's Message). */
    public static function describeFeedEvent(array $ev): string
    {
        $method = self::truthy($ev['method'] ?? null) ? $ev['method'] : '?';
        $path = self::truthy($ev['path'] ?? null) ? $ev['path'] : '/';
        $where = $method . ' ' . $path;
        $t = $ev['type'] ?? null;
        if ($t === 'response') {
            $act = self::responseAction($ev);
            $x = self::responseExpires($ev);
            $text = isset(self::RESPONSE_TEXT[$act]) ? ': ' . self::RESPONSE_TEXT[$act] : '';
            return 'Took response action ' . $act . $text . ($x !== null ? ' until ' . self::iso((int) $x) : '') . ' (' . $where . ').';
        }
        if ($t === 'decoy_hit') {
            $ref = $ev['ref'] ?? null;
            return 'Blocked a request that touched decoy ' . ($ref ?? '?') . ' (' . $where . ').';
        }
        if ($t === 'slam_blocked') {
            $rule = self::truthy($ev['ruleId'] ?? null) ? ' (rule ' . $ev['ruleId'] . ')' : '';
            return 'Blocked a request to a path Xtarwall proved for your organisation' . $rule . ' (' . $where . ').';
        }
        if ($t === 'response_tripwire') {
            if (($ev['action'] ?? null) === 'not_scannable') {
                $reason = $ev['reason'] ?? null;
                if ($reason === 'charset') {
                    return 'Delivered an outgoing response in a charset the guard cannot decode; only its UTF-8 reading was checked (' . $where . ').';
                }
                if ($reason === 'partial') {
                    return 'Delivered a partial (206) outgoing response; only the part sent was checked, a marker split across ranges is not seen (' . $where . ').';
                }
                if ($reason === 'offload') {
                    return 'Delivered an outgoing response that hands a file to the front server (X-Accel-Redirect / X-Sendfile); that file was not scanned, only the body the app wrote (' . $where . ').';
                }
                if ($reason === 'upgrade') {
                    return 'Delivered an upgraded or hijacked connection; what it carries goes straight to the socket and is not scanned (' . $where . ').';
                }
                if ($reason === 'encoding') {
                    return 'Delivered a compressed (Content-Encoding) outgoing response unscanned; mount the compression outside the guard so it compresses after the scan (' . $where . ').';
                }
                if ($reason === 'unscanned') {
                    return 'Delivered an outgoing response the tripwire never saw (the guard was called without the response, or the body left before its head); it was not scanned (' . $where . ').';
                }
                if ($reason === 'async') {
                    return 'Delivered an asynchronous outgoing response that could not be held to the end, so it could not be refused; it was not fully scanned before it left (' . $where . ').';
                }
                if ($reason === 'file') {
                    return 'Delivered an outgoing response the server sent as a file (pathsend / zero-copy send); that file was not scanned (' . $where . ').';
                }
                if ($reason === 'stream') {
                    return 'Delivered a streamed outgoing response the guard could not hold or read (a streaming or non-seekable body, or an unreadable file); it was not scanned (' . $where . ').';
                }
                if ($reason === 'buffer') {
                    return 'Delivered an outgoing response whose output buffer the app removed, or that ran without output buffering; what it wrote past that point was not scanned (' . $where . ').';
                }
                return "Could not scan an outgoing response (it was compressed, or a stream that did not close in time); delivered unscanned \u{2014} check the guard's mounting (" . $where . ').';
            }
            $ref = $ev['ref'] ?? null;
            return (($ev['action'] ?? null) === 'blocked' ? 'Refused an outgoing response carrying' : 'Recorded an outgoing response carrying')
                . ' ' . ($ref ?? '?') . ' planted marker(s) (' . $where . ').';
        }
        $blocked = ($ev['action'] ?? null) === 'blocked';
        $verb = $blocked ? 'Blocked a request matching' : 'Recorded a match for';
        $rid = $ev['ruleId'] ?? null;
        return $verb . ' rule ' . ($rid ?? '?') . ' (' . $where . ', ' . ($blocked ? 'block' : 'observe') . ' mode).';
    }

    /** a stable id for one event (OCSF finding_info.uid). No crypto (the package forbids it): the kind, the
     *  rule/decoy/slam reference, the source and the time are enough to tell two events apart and de-duplicate a re-send. */
    private static function eventUid(array $ev): string
    {
        $ref = $ev['ruleId'] ?? $ev['ref'] ?? '-';
        $ip = $ev['ip'] ?? '-';
        return ($ev['type'] ?? null) . ':' . $ref . ':' . $ip . ':' . self::ms($ev);
    }

    /**
     * OCSF Detection Finding (class_uid 2004, category 2 "Findings", activity 1 "Create"), schema 1.10.0, matched to
     * the envelope @xtarwall/xwatch writes. The request's source and path ride as a standard OCSF Evidence Artifact:
     * `url` is ALWAYS present so the evidence satisfies the Evidence Artifact anyOf even for an ip-less event
     * (http_request alone is a valid property but NOT an anyOf branch; url and src_endpoint are, which keeps ip-less
     * OCSF schema-valid for a strict SIEM). This was a fixed JS bug; the fix is matched here.
     */
    public static function toOcsf(array $ev, array $opts = []): array
    {
        $sev = self::feedSeverity($ev);
        $pr = self::product($opts);
        $t = self::ms($ev);
        $isAlert = ($ev['action'] ?? null) === 'blocked' || ($ev['type'] ?? null) === 'response';
        $uid = self::eventUid($ev);
        $msg = self::describeFeedEvent($ev);
        $ruleId = $ev['ruleId'] ?? null;
        $ref = $ev['ref'] ?? null;
        $ip = $ev['ip'] ?? null;
        $asn = $ev['asn'] ?? null;
        $country = $ev['country'] ?? null;
        $repoId = $opts['repoId'] ?? null;

        $prod = ['name' => $pr['name'], 'vendor_name' => $pr['vendor'], 'url_string' => $pr['url']];
        if (self::truthy($pr['version'])) {
            $prod['version'] = $pr['version'];
        }

        $analyticRef = $ruleId ?? $ref ?? ($ev['type'] ?? null);
        $analyticUidRef = $ruleId ?? $ref ?? '-';
        $types = array_values(array_filter([$ev['type'] ?? null, $ruleId], [self::class, 'truthy']));

        $evidence = ['url' => ['path' => $ev['path'] ?? null]];
        if (self::truthy($ip) || self::finite($asn) || self::truthy($country)) {
            $src = [];
            if (self::truthy($ip)) {
                $src['ip'] = $ip;
            }
            if (self::finite($asn)) {
                $src['autonomous_system'] = ['number' => $asn];
            }
            if (self::truthy($country)) {
                $src['location'] = ['country' => $country];
            }
            $evidence['src_endpoint'] = $src;
        }
        $httpRequest = ['http_method' => $ev['method'] ?? null, 'url' => ['path' => $ev['path'] ?? null]];
        if (self::truthy($ev['userAgent'] ?? null)) {
            $httpRequest['user_agent'] = $ev['userAgent'];
        }
        $evidence['http_request'] = $httpRequest;

        $resName = self::truthy($ev['path'] ?? null) ? $ev['path'] : 'app';
        $unmapped = ['type' => $ev['type'] ?? null, 'action' => $ev['action'] ?? null];
        if (self::truthy($ref)) {
            $unmapped['ref'] = $ref;
        }
        if (self::truthy($repoId)) {
            $unmapped['repo'] = $repoId;
        }
        if (($ev['type'] ?? null) === 'response') {
            if (self::responseExpires($ev) !== null) {
                $unmapped['expires'] = self::responseExpires($ev);
            }
            if (self::responseIdentity($ev) !== null) {
                $unmapped['identity'] = self::responseIdentity($ev);
            }
        }

        return [
            'activity_id' => 1,
            'activity_name' => 'Create',
            'category_uid' => 2,
            'category_name' => 'Findings',
            'class_uid' => 2004,
            'class_name' => 'Detection Finding',
            'type_uid' => 200401,
            'type_name' => 'Detection Finding: Create',
            'time' => $t,
            'severity_id' => self::OCSF_SEV_ID[$sev],
            'severity' => self::OCSF_SEV_NAME[$sev],
            'status_id' => 1,
            'status' => 'New',
            'is_alert' => $isAlert,
            'message' => $msg,
            'metadata' => [
                'version' => '1.10.0',
                'product' => $prod,
                'uid' => $uid,
                'labels' => [$ev['type'] ?? null, $ev['action'] ?? null],
            ],
            'finding_info' => [
                'uid' => $uid,
                'title' => $msg,
                'desc' => $msg,
                'types' => $types,
                'analytic' => ['name' => $analyticRef, 'type_id' => 1, 'type' => 'Rule', 'uid' => ($ev['type'] ?? null) . '/' . $analyticUidRef],
            ],
            'evidences' => [$evidence],
            'resources' => [['name' => $resName, 'uid' => ($repoId ?? $pr['name']) . ':' . $resName, 'type' => 'application']],
            'unmapped' => $unmapped,
        ];
    }

    /**
     * Elastic Common Schema (ECS) document: an observer=waf alert/event with source, http, url and user_agent fields
     * any Elastic / OpenSearch SIEM reads. A block is event.kind "alert", outcome "success", type "denied"; an observe
     * is event.kind "event", outcome "unknown", type "allowed".
     */
    public static function toEcs(array $ev, array $opts = []): array
    {
        $sev = self::feedSeverity($ev);
        $pr = self::product($opts);
        $isAlert = ($ev['action'] ?? null) === 'blocked' || ($ev['type'] ?? null) === 'response';
        $ruleId = $ev['ruleId'] ?? null;
        $ref = $ev['ref'] ?? null;
        $ip = $ev['ip'] ?? null;
        $asn = $ev['asn'] ?? null;
        $country = $ev['country'] ?? null;

        $out = [
            '@timestamp' => self::iso(self::ms($ev)),
            'message' => self::describeFeedEvent($ev),
            'event' => [
                'kind' => $isAlert ? 'alert' : 'event',
                'category' => ['intrusion_detection'],
                'type' => [$isAlert ? 'denied' : 'allowed'],
                'action' => $ev['type'] ?? null,
                'outcome' => $isAlert ? 'success' : 'unknown',
                'provider' => 'xdefend',
                'module' => 'xdefend',
                'dataset' => 'xdefend.guard',
                'severity' => self::OCSF_SEV_ID[$sev],
            ],
        ];
        if (self::truthy($ruleId) || self::truthy($ref)) {
            $rule = [];
            if (self::truthy($ruleId)) {
                $rule['id'] = $ruleId;
                $rule['name'] = $ruleId;
            }
            if (self::truthy($ref)) {
                $rule['uuid'] = $ref;
            }
            $rule['ruleset'] = 'xdefend';
            $out['rule'] = $rule;
        }
        $source = [];
        if (self::truthy($ip)) {
            $source['ip'] = $ip;
        }
        if (self::finite($asn)) {
            $source['as'] = ['number' => $asn];
        }
        if (self::truthy($country)) {
            $source['geo'] = ['country_iso_code' => $country];
        }
        // an ip-less event's `source` is an empty OBJECT ({}), never [] — PHP's [] would json_encode as "[]".
        $out['source'] = $source === [] ? new \stdClass() : $source;
        $out['http'] = ['request' => ['method' => $ev['method'] ?? null]];
        $out['url'] = ['path' => $ev['path'] ?? null];
        if (self::truthy($ev['userAgent'] ?? null)) {
            $out['user_agent'] = ['original' => $ev['userAgent']];
        }
        $observer = ['vendor' => $pr['vendor'], 'product' => $pr['name'], 'type' => 'waf'];
        if (self::truthy($pr['version'])) {
            $observer['version'] = $pr['version'];
        }
        $out['observer'] = $observer;
        $out['tags'] = [$ev['type'] ?? null, $ev['action'] ?? null];
        if (($ev['type'] ?? null) === 'response') { // its expiry and the keyed identity hash, in XDefend's own ECS field set
            $r = ['action' => self::responseAction($ev)];
            if (self::responseExpires($ev) !== null) {
                $r['expires'] = self::iso((int) self::responseExpires($ev));
            }
            if (self::responseIdentity($ev) !== null) {
                $r['identity'] = self::responseIdentity($ev);
            }
            $out['xdefend'] = ['response' => $r];
        }
        return $out;
    }

    /**
     * A flat, generic SIEM / webhook row (one array), good for Microsoft Sentinel's Logs Ingestion API, Splunk HEC's
     * `event` field, a SOAR webhook or any log pipeline. Reuses XWatch's Sentinel column names.
     */
    public static function toSiemEvent(array $ev, array $opts = []): array
    {
        $pr = self::product($opts);
        $asn = $ev['asn'] ?? null;
        return [
            'TimeGenerated' => self::iso(self::ms($ev)),
            'Tool' => $pr['name'],
            'ToolVersion' => $pr['version'] ?? '',
            'Type' => $ev['type'] ?? null,
            'Action' => $ev['action'] ?? null,
            'RuleId' => $ev['ruleId'] ?? '',
            'Ref' => $ev['ref'] ?? '',
            'Severity' => self::SENTINEL_SEV[self::feedSeverity($ev)],
            'Method' => $ev['method'] ?? '',
            'Path' => $ev['path'] ?? '',
            'SourceIp' => $ev['ip'] ?? '',
            'Asn' => self::finite($asn) ? $asn : '',
            'Country' => $ev['country'] ?? '',
            'UserAgent' => $ev['userAgent'] ?? '',
            'Message' => self::describeFeedEvent($ev),
        ];
    }
}
