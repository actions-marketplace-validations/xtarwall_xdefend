<?php

declare(strict_types=1);

namespace XDefend;

/**
 * The RESPONSE TRIPWIRE (opt-in, default OFF; option `responseTripwire`), ported from guard.js: the guard inspects the
 * OUTGOING response for operator-planted honey-markers (a canary API key, a secret-file sentinel). Block mode refuses a
 * response that carries one (403 Forbidden text/plain, the original body and every staged header discarded) so a data
 * dump never leaves the app; observe mode delivers the body unchanged and records a `response_tripwire` event. Same
 * limits as the JS guard (conformance/tripwire-cases.json): each marker 8-512 characters (UTF-16 code units, as JS
 * counts), at most 256 distinct, the first maxScan bytes (default 65536, clamped to [256, 262144]) searched as UTF-8
 * AND, when the response names another charset (Content-Type charset=), decoded from that charset too. Never held past
 * maxScan. FAIL OPEN: an error in the tripwire delivers the original response (onError told).
 *
 * Never silent: a response that cannot be scanned (a Content-Encoding other than identity, a streamed framework
 * response, a CLEAN non-empty body in a charset PHP cannot decode: such a body is still searched as UTF-8, so a marker
 * written in UTF-8 is refused / recorded) gets a `not_scannable` event EVERY time (only the onError warning is once per guard);
 * a response that had to go live in block mode (text/event-stream, after a clean flush) keeps being counted up to
 * maxScan and a delivered marker is recorded as `observed`. The event carries method, path without query, ip and
 * user-agent, and the count of markers found as its ref; never a marker or a body byte.
 *
 * This class is the scanning core; Globals (plain PHP / auto_prepend_file, via TripBuffer), the PSR-15 middleware, the
 * Laravel middleware and the Symfony subscriber drive it.
 */
final class Tripwire
{
    public const MARKER_MIN = 8;
    public const MARKER_MAX = 512;
    public const MARKER_COUNT = 256;
    public const MAX_SCAN = ['default' => 65536, 'min' => 256, 'max' => 262144];
    /** request headers a block-mode app never sees (a partial or re-charset response could hide or split a marker);
     *  a charset parameter in Accept is dropped too (stripAcceptCharset) */
    public const STRIP = ['Range', 'If-Range', 'Accept-Charset'];
    /** response headers that hand the body to the front server (nginx, Apache, LiteSpeed, lighttpd): the file it sends is
     *  never seen here, so a non-empty one makes the response not_scannable ("offload"); a body the guard holds is still
     *  scanned and refused on a hit */
    public const OFFLOAD = ['x-accel-redirect', 'x-sendfile', 'x-litespeed-location', 'x-lighttpd-send-file'];
    /** a leading byte-order mark and the encoding it names: browsers let a BOM win over the declared charset, so the
     *  body is read in it too (UTF-32 first: FF FE 00 00 also starts like UTF-16LE) */
    private const BOMS = ["\xFF\xFE\x00\x00" => 'UTF-32LE', "\x00\x00\xFE\xFF" => 'UTF-32BE', "\xEF\xBB\xBF" => 'UTF-8',
        "\xFF\xFE" => 'UTF-16LE', "\xFE\xFF" => 'UTF-16BE'];
    private const UTF8_LIKE = ['utf-8', 'utf8', 'us-ascii', 'ascii'];
    /** windows-1252 bytes 0x80-0x9F as code points (WHATWG index; the five unassigned bytes map to the C1 control itself) */
    private const CP1252 = [0x20AC, 0x81, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039,
        0x0152, 0x8D, 0x017D, 0x8F, 0x90, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161,
        0x203A, 0x0153, 0x9D, 0x017E, 0x0178];

    /** labels WHATWG reads as UTF-16 without naming the byte order: read both little- and big-endian (guard.js) */
    private const UTF16_EITHER = ['utf-16', 'utf16', 'ucs-2', 'unicode', 'csunicode', 'iso-10646-ucs-2', 'unicodefeff'];

    private XDefend $guard;
    /** @var list<string> */
    private array $markers;
    private int $maxScan;
    /** @var array<string, true> the not_scannable reasons onError was already warned about (once per guard per reason) */
    private array $warned = [];

    /** @param list<string> $markers */
    private function __construct(XDefend $guard, array $markers, int $maxScan)
    {
        $this->guard = $guard;
        $this->markers = $markers;
        $this->maxScan = $maxScan;
    }

    /** guard.js order: onTimeout checked first, then the markers; throws where guard.js throws; null = off */
    public static function create(XDefend $guard, $rt): ?self
    {
        if ($rt === null || $rt === false) {
            return null;
        }
        if (is_object($rt)) {
            $rt = get_object_vars($rt);
        }
        if (!is_array($rt)) {
            throw new \InvalidArgumentException('live guard: responseTripwire must be { markers, maxScan?, onTimeout? } or false');
        }
        $t = $rt['onTimeout'] ?? null;
        if ($t !== null && $t !== 'open' && $t !== 'closed') {
            $s = is_bool($t) ? ($t ? 'true' : 'false') : (is_scalar($t) ? (string) $t : gettype($t));
            throw new \InvalidArgumentException('live guard: responseTripwire.onTimeout must be "open" or "closed" (got '
                . substr((string) json_encode($s, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE), 0, 40) . ')');
        }
        $mk = $rt['markers'] ?? null;
        if ($mk === null) {
            return null;
        }
        if (is_string($mk) || !is_iterable($mk)) {
            throw new \InvalidArgumentException('live guard: responseTripwire.markers must be an iterable of opaque string markers (not a string)');
        }
        $keep = [];
        $set = [];
        $seen = 0;
        foreach ($mk as $x) {
            $seen++;
            if (count($keep) >= self::MARKER_COUNT) {
                break;
            }
            if (is_string($x) && !isset($set['s' . $x])) {
                $n = Js::len($x);
                if ($n >= self::MARKER_MIN && $n <= self::MARKER_MAX) {
                    $set['s' . $x] = true;
                    $keep[] = $x;
                }
            }
        }
        if ($seen > 0 && !$keep) {
            throw new \InvalidArgumentException('live guard: responseTripwire.markers had no usable marker (each must be a string of 8-512 characters)');
        }
        if (!$keep) {
            return null;
        }
        $v = array_key_exists('maxScan', $rt) && $rt['maxScan'] !== null ? XDefend::jsNumber($rt['maxScan']) : NAN;
        $cap = is_finite($v) ? max(self::MAX_SCAN['min'], min($v, self::MAX_SCAN['max'])) : self::MAX_SCAN['default'];
        return new self($guard, $keep, (int) floor($cap));
    }

    /** response bytes scanned; a marker beyond them is not seen */
    public function maxScan(): int
    {
        return $this->maxScan;
    }

    /** how many usable markers are in force (never the markers themselves) */
    public function markerCount(): int
    {
        return count($this->markers);
    }

    public function guard(): XDefend
    {
        return $this->guard;
    }

    /**
     * how many distinct markers appear in the first maxScan bytes: searched as UTF-8 (a valid marker's bytes are found
     * exactly where a U+FFFD-substituting decoder would find it; a marker cut at the cap is not seen) and, for a
     * non-UTF-8 $charset, in the bytes decoded from that charset as well
     */
    public function count(string $body, ?string $charset = null): int
    {
        $head = strlen($body) > $this->maxScan ? substr($body, 0, $this->maxScan) : $body;
        $texts = [$head];
        $labels = $charset !== null && !in_array($charset, self::UTF8_LIKE, true) ? self::labels($charset) : [];
        foreach (self::boms($head) as $bom) {
            if ($bom !== 'UTF-8' && !in_array($bom, $labels, true)) {
                $labels[] = $bom; // whatever the declared charset (or none): the BOM's reading is searched too
            }
        }
        foreach ($labels as $l) {
            $alt = self::decode($head, $l);
            if ($alt !== null) {
                $texts[] = $alt;
            }
        }
        $n = 0;
        foreach ($this->markers as $m) {
            foreach ($texts as $t) {
                if (str_contains($t, $m)) {
                    $n++;
                    break;
                }
            }
        }
        return $n;
    }

    /**
     * the charset to scan in besides UTF-8 (null = UTF-8 only) and, when PHP cannot decode the declared one, its name:
     * such a body is still scanned as UTF-8 (a hit is refused / recorded) and gets a not_scannable event when clean
     * @return array{0: ?string, 1: ?string}
     */
    public static function scanCharset(?string $charset): array
    {
        return self::decodable($charset) ? [$charset, null] : [null, $charset];
    }

    /** the encoding a leading byte-order mark names (UTF-8 / UTF-16LE / UTF-16BE / UTF-32LE / UTF-32BE), null for none;
     *  FF FE 00 00 names UTF-32LE first (boms() lists every reading a leading mark allows) */
    public static function bom(string $head): ?string
    {
        return self::boms($head)[0] ?? null;
    }

    /**
     * every encoding a leading byte-order mark may name: FF FE 00 00 is a UTF-32LE mark AND a UTF-16LE mark followed by a
     * NUL character, so both readings are searched (as .NET does); any other mark names one encoding
     * @return list<string>
     */
    public static function boms(string $head): array
    {
        $out = [];
        foreach (self::BOMS as $b => $enc) {
            if (strncmp($head, $b, strlen($b)) === 0) {
                $out[] = $enc;
            }
        }
        return $out;
    }

    /**
     * after a CLEAN scan of a non-empty body, as guard.js: a charset PHP cannot decode gets a not_scannable event (reason
     * "charset"), else a 206 / Content-Range partial body does (reason "partial": a marker may be split across ranges)
     */
    public function cleanScan(array $info, string $scanned, ?string $bad, bool $partial = false): void
    {
        if ($scanned === '') {
            return;
        }
        if ($bad !== null) {
            $this->notScannable($info, 'charset', 'charset ' . $bad);
        } elseif ($partial) {
            $this->notScannable($info, 'partial', 'a 206 / Content-Range partial body');
        }
    }

    /** a 206 status or a Content-Range header: only part of the resource is sent */
    public static function partial(int $status, ?string $contentRange): bool
    {
        return $status === 206 || ($contentRange !== null && $contentRange !== '');
    }

    /** true when a response header hands the body to the front server (lower-case name => value; empty values ignored) */
    public static function offloaded(array $headers): bool
    {
        foreach (self::OFFLOAD as $n) {
            if (isset($headers[$n]) && trim((string) $headers[$n]) !== '') {
                return true;
            }
        }
        return false;
    }

    /**
     * an Accept header without any charset parameter (guard.js tripStripAcceptCharset): parsed into media ranges and
     * their parameters (quoted-string aware), every parameter NAMED charset dropped, the rest kept and re-serialised; if
     * "charset" still appears anywhere the app gets `*` + `/*`. Never throws.
     */
    public static function stripAcceptCharset(string $acc): string
    {
        try {
            $ranges = [];
            foreach (self::splitUnquoted($acc, ',') as $r) {
                $parts = array_map('trim', self::splitUnquoted($r, ';'));
                $media = array_shift($parts);
                if ($media === null || $media === '') {
                    continue;
                }
                $params = array_filter($parts, static fn ($p) => $p !== '' && strtolower(trim(explode('=', $p, 2)[0])) !== 'charset');
                $ranges[] = implode(';', array_merge([$media], $params));
            }
            $out = implode(', ', $ranges);
            return $out === '' || stripos($out, 'charset') !== false ? '*/*' : $out;
        } catch (\Throwable $e) {
            return '*/*';
        }
    }

    /** split on a one-byte separator outside RFC 9110 quoted-strings (a backslash escapes inside quotes) */
    private static function splitUnquoted(string $s, string $sep): array
    {
        $out = [];
        $cur = '';
        $q = false;
        $esc = false;
        for ($i = 0, $n = strlen($s); $i < $n; $i++) {
            $ch = $s[$i];
            if ($q) {
                $cur .= $ch;
                if ($esc) {
                    $esc = false;
                } elseif ($ch === '\\') {
                    $esc = true;
                } elseif ($ch === '"') {
                    $q = false;
                }
                continue;
            }
            if ($ch === '"') {
                $q = true;
                $cur .= $ch;
                continue;
            }
            if ($ch === $sep) {
                $out[] = $cur;
                $cur = '';
                continue;
            }
            $cur .= $ch;
        }
        $out[] = $cur;
        return $out;
    }

    /** the decoders a declared charset needs: an unordered UTF-16 label is read both little- and big-endian */
    private static function labels(string $charset): array
    {
        if (in_array($charset, self::UTF16_EITHER, true)) {
            return ['UTF-16LE', 'UTF-16BE'];
        }
        if ($charset === 'unicodefffe') {
            return ['UTF-16BE'];
        }
        return [$charset];
    }

    /** a `response_tripwire` event: action "blocked" or "observed", ref = the count as a string */
    public function event(array $info, string $action, int $count): void
    {
        $this->guard->tripEvent($action, $info, (string) $count);
    }

    /**
     * a body that cannot be (fully) scanned: one not_scannable event EVERY time (no ref, with its `reason`: "encoding",
     * "charset", "partial", "offload", "stream" (a body produced or held where the guard cannot read it) or "buffer"
     * (the output buffer was removed or could not start)); onError warned once per guard per reason
     */
    public function notScannable(array $info, string $reason, string $why): void
    {
        if (!isset($this->warned[$reason])) {
            $this->warned[$reason] = true;
            $hint = $reason === 'encoding' ? 'mount compression OUTSIDE the guard so it scans the plaintext body'
                : ($reason === 'offload' ? 'the front server sends a file the guard never sees' : 'delivered unscanned');
            $this->guard->onError(new \RuntimeException('response tripwire: a response was not scanned (' . substr($why, 0, 60)
                . '); ' . $hint . ' (more such responses each get a not_scannable event)'));
        }
        $this->guard->tripEvent('not_scannable', $info, null, $reason);
    }

    /** a Content-Encoding value that makes the body unscannable, null for none / identity */
    public static function encoding(?string $v): ?string
    {
        if ($v === null) {
            return null;
        }
        $e = strtolower(trim($v));
        return $e === '' || $e === 'identity' ? null : $e;
    }

    /** a text/event-stream Content-Type (streams live in block mode, still counted) */
    public static function eventStream(?string $contentType): bool
    {
        return $contentType !== null && preg_match('/^\s*text\/event-stream\b/i', $contentType) === 1;
    }

    /** the lower-cased charset parameter of a Content-Type, null when none is named */
    public static function charset(?string $contentType): ?string
    {
        if ($contentType === null || !preg_match('/;\s*charset\s*=\s*"?([^";\s]+)/i', $contentType, $m)) {
            return null;
        }
        return strtolower($m[1]);
    }

    /** true when the body can be searched in this charset (UTF-8 itself, or one mbstring / iconv decodes) */
    public static function decodable(?string $charset): bool
    {
        return $charset === null || in_array($charset, self::UTF8_LIKE, true) || self::decode('xx', self::labels($charset)[0]) !== null;
    }

    private static function decode(string $b, string $charset): ?string
    {
        if (function_exists('mb_convert_encoding')) {
            try {
                $r = @mb_convert_encoding($b, 'UTF-8', $charset);
                if (is_string($r)) {
                    return $r;
                }
            } catch (\Throwable $e) {
                // not an mbstring encoding: try iconv
            }
        }
        if (function_exists('iconv')) {
            try {
                $r = @iconv($charset, 'UTF-8//IGNORE', $b);
                if (is_string($r)) {
                    return $r;
                }
            } catch (\Throwable $e) {
                // unknown to iconv too
            }
        }
        return self::native($b, $charset);
    }

    /**
     * decoders written in PHP for the encodings a byte-order mark can name (UTF-16LE/BE, UTF-32LE/BE) and Latin-1, so a
     * PHP built without mbstring and iconv still reads them (else a BOM body labelled utf-8 would carry a marker out
     * unseen). Anything else returns null (the caller then flags it not_scannable).
     */
    private static function native(string $b, string $charset): ?string
    {
        $u = strtoupper(str_replace('_', '-', trim($charset)));
        $latin = in_array($u, ['ISO-8859-1', 'ISO8859-1', 'LATIN1', 'LATIN-1', 'L1', 'US-ASCII', 'ASCII'], true);
        if ($latin || in_array($u, ['WINDOWS-1252', 'CP1252', 'X-CP1252'], true)) {
            $out = '';
            $len = strlen($b);
            for ($i = 0; $i < $len; $i++) {
                $c = ord($b[$i]);
                $out .= self::utf8(!$latin && $c >= 0x80 && $c <= 0x9F ? self::CP1252[$c - 0x80] : $c);
            }
            return $out;
        }
        $fmt = ['UTF-16LE' => [2, 'v'], 'UTF-16BE' => [2, 'n'], 'UTF-32LE' => [4, 'V'], 'UTF-32BE' => [4, 'N']][$u] ?? null;
        if ($fmt === null) {
            return null;
        }
        [$w, $code] = $fmt;
        $even = intdiv(strlen($b), $w) * $w;
        $units = $even > 0 ? array_values(unpack($code . '*', substr($b, 0, $even))) : [];
        $out = '';
        $n = count($units);
        for ($i = 0; $i < $n; $i++) {
            $c = $units[$i];
            if ($w === 2 && $c >= 0xD800 && $c <= 0xDBFF && $i + 1 < $n && $units[$i + 1] >= 0xDC00 && $units[$i + 1] <= 0xDFFF) {
                $c = 0x10000 + (($c - 0xD800) << 10) + ($units[++$i] - 0xDC00);
            }
            $out .= self::utf8($c);
        }
        return $out;
    }

    /** one code point as UTF-8; a lone surrogate or a value past U+10FFFF becomes U+FFFD */
    private static function utf8(int $c): string
    {
        if ($c < 0 || $c > 0x10FFFF || ($c >= 0xD800 && $c <= 0xDFFF)) {
            $c = 0xFFFD;
        }
        if ($c < 0x80) {
            return chr($c);
        }
        if ($c < 0x800) {
            return chr(0xC0 | ($c >> 6)) . chr(0x80 | ($c & 0x3F));
        }
        if ($c < 0x10000) {
            return chr(0xE0 | ($c >> 12)) . chr(0x80 | (($c >> 6) & 0x3F)) . chr(0x80 | ($c & 0x3F));
        }
        return chr(0xF0 | ($c >> 18)) . chr(0x80 | (($c >> 12) & 0x3F)) . chr(0x80 | (($c >> 6) & 0x3F)) . chr(0x80 | ($c & 0x3F));
    }

    /** the 403 a block-mode hit answers with */
    public static function refusalStatus(): int
    {
        Rules::load();
        return (int) Rules::$SPEC['guard']['responses']['blocked']['status'];
    }

    public static function refusalText(): string
    {
        Rules::load();
        return (string) Rules::$SPEC['guard']['responses']['blocked']['text'];
    }

    public static function contentType(): string
    {
        Rules::load();
        return (string) Rules::$SPEC['guard']['responses']['contentType'];
    }

    // ---- Symfony HttpFoundation (the Laravel middleware and the Symfony subscriber) -------------------------------

    /** a block-mode request as the app sees it: no Range / If-Range / Accept-Charset, no charset parameter in Accept,
     *  Accept-Encoding: identity */
    public static function stripHttpFoundation($request): void
    {
        foreach (self::STRIP as $h) {
            $request->headers->remove($h);
            $request->server->remove('HTTP_' . strtoupper(str_replace('-', '_', $h)));
        }
        $request->headers->set('Accept-Encoding', 'identity');
        $request->server->set('HTTP_ACCEPT_ENCODING', 'identity');
        $acc = $request->headers->get('Accept');
        if (is_string($acc) && stripos($acc, 'charset') !== false) {
            $acc = self::stripAcceptCharset($acc);
            $request->headers->set('Accept', $acc);
            $request->server->set('HTTP_ACCEPT', $acc);
        }
    }

    /** a HttpFoundation response's headers, lower-case name => last value */
    private static function bagHeaders($bag): array
    {
        $out = [];
        foreach ($bag->all() as $k => $v) {
            $v = is_array($v) ? $v : [$v];
            $out[strtolower((string) $k)] = (string) end($v);
        }
        return $out;
    }

    /**
     * check a Symfony / Laravel Response before it is sent: true = refuse it (block mode, a marker found; the caller
     * answers 403), false = deliver it. A BinaryFileResponse has its file's first maxScan bytes scanned. A StreamedResponse
     * (StreamedJsonResponse, streamDownload: the body is produced while sending) gets its callback wrapped so the output
     * runs through a TripBuffer, as plain PHP does: block mode holds the first maxScan bytes and refuses before anything
     * is sent on a hit; observe mode counts. A response with an offload header (X-Accel-Redirect, X-Sendfile, ...) gets a
     * not_scannable "offload" event (what it holds is still scanned; a block-mode hit is refused). Fails open.
     */
    public function refuseHttpFoundation(array $info, $response, bool $block): bool
    {
        try {
            $hdrs = self::bagHeaders($response->headers);
            $enc = self::encoding($hdrs['content-encoding'] ?? null);
            if ($enc !== null) {
                $this->notScannable($info, 'encoding', $enc . '-encoded');
                return false;
            }
            $offload = self::offloaded($hdrs);
            $partial = self::partial((int) $response->getStatusCode(), $hdrs['content-range'] ?? null);
            [$cs, $bad] = self::scanCharset(self::charset($hdrs['content-type'] ?? null));
            $body = $response->getContent();
            if ($body === false) {
                if ($response instanceof \Symfony\Component\HttpFoundation\StreamedResponse) {
                    $this->wrapStreamed($info, $response, $block); // the buffer flags offload / charset / partial
                    return false;
                }
                if (!$response instanceof \Symfony\Component\HttpFoundation\BinaryFileResponse) {
                    $this->notScannable($info, 'stream', 'a streamed response');
                    return false;
                }
                $fh = @fopen($response->getFile()->getPathname(), 'rb');
                if ($fh === false) {
                    $this->notScannable($info, 'stream', 'an unreadable file response');
                    return false;
                }
                $body = '';
                while (strlen($body) < $this->maxScan && !feof($fh)) {
                    $piece = fread($fh, $this->maxScan - strlen($body));
                    if ($piece === false || $piece === '') {
                        break;
                    }
                    $body .= $piece;
                }
                fclose($fh);
            }
            $n = $this->count((string) $body, $cs);
            if ($n > 0 && $block) {
                $this->event($info, 'blocked', $n);
                return true;
            }
            // guard.js order: a delivered offloaded response's not_scannable event first, then the observed one
            if ($offload) {
                $this->notScannable($info, 'offload', 'an offloaded file');
            }
            if ($n > 0) {
                $this->event($info, 'observed', $n);
            } elseif (!$offload) {
                $this->cleanScan($info, (string) $body, $bad, $partial);
            }
            return false;
        } catch (\Throwable $e) {
            $this->guard->onError($e);
            return false;
        }
    }

    /** run a StreamedResponse's callback inside a TripBuffer (see refuseHttpFoundation); a callback it cannot read is flagged */
    private function wrapStreamed(array $info, $response, bool $block): void
    {
        $cb = null;
        if (method_exists($response, 'getCallback')) {
            $cb = $response->getCallback();
        } else {
            $p = new \ReflectionProperty(\Symfony\Component\HttpFoundation\StreamedResponse::class, 'callback');
            $cb = $p->isInitialized($response) ? $p->getValue($response) : null;
        }
        if (!is_callable($cb)) {
            $this->notScannable($info, 'stream', 'a streamed response without a callback');
            return;
        }
        $trip = $this;
        // the headers and status are read when the callback runs (FIX-LIST-XDC 14), not now: a listener or middleware that
        // runs after the guard may still change them before the response is sent
        $hdrs = static fn (): array => self::bagHeaders($response->headers);
        $status = static fn (): int => (int) $response->getStatusCode();
        $response->setCallback(static function () use ($trip, $info, $block, $hdrs, $status, $cb) {
            $b = new TripBuffer($trip, $info, $block, $hdrs, $status);
            $base = ob_get_level();
            if (!$b->open()) {
                $trip->notScannable($info, 'buffer', 'output buffering unavailable');
                return $cb();
            }
            try {
                return $cb();
            } finally {
                $b->end();
                while (ob_get_level() > $base && @ob_end_flush()) {
                    // our two buffers (and any the callback left open) end here: what is held is decided first
                }
            }
        });
    }
}
