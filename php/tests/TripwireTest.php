<?php

declare(strict_types=1);

// The response tripwire on the shared vectors (conformance/tripwire-cases.json): every option case on XDefend::create,
// every response case through plain PHP (Globals + TripBuffer, a real `php -S` socket) and, with the dev dependencies,
// through the PSR-15 middleware. Cases run expectStrict when present (this port never lets a response pass unscanned
// silently). A case whose `requires` names a capability a runner does not advertise, or whose chunks use a type this
// runner does not know, is SKIPPED (never failed). Plain PHP takes untyped options, has an explicit flush (ob_flush) and
// scans in the declared charset and in the one a leading BOM names ("bom"), and flags a clean 206 / Content-Range body
// ("partial"); PSR-15 has no flush. Every not_scannable event carries a `reason`.
require_once __DIR__ . '/Server.php';

use XDefend\Feeds;
use XDefend\Tripwire;
use XDefend\XDefend;

/** UTF-8 text as UTF-16LE/BE, UTF-32LE/BE or ISO-8859-1 without mbstring / iconv (CI runs PHP with no extensions) */
function trip_enc(string $utf8, string $to, string $from = 'UTF-8'): string
{
    $out = '';
    foreach (preg_split('//u', $utf8, -1, PREG_SPLIT_NO_EMPTY) ?: [] as $ch) {
        $b = array_values(unpack('C*', $ch));
        $c = match (count($b)) {
            1 => $b[0],
            2 => (($b[0] & 0x1F) << 6) | ($b[1] & 0x3F),
            3 => (($b[0] & 0x0F) << 12) | (($b[1] & 0x3F) << 6) | ($b[2] & 0x3F),
            default => (($b[0] & 0x07) << 18) | (($b[1] & 0x3F) << 12) | (($b[2] & 0x3F) << 6) | ($b[3] & 0x3F),
        };
        $T = strtoupper($to);
        $out .= match ($T) {
            'UTF-16LE', 'UTF-16BE' => $c >= 0x10000
                ? pack($T === 'UTF-16LE' ? 'vv' : 'nn', 0xD800 + (($c - 0x10000) >> 10), 0xDC00 + (($c - 0x10000) & 0x3FF))
                : pack($T === 'UTF-16LE' ? 'v' : 'n', $c),
            'UTF-32LE' => pack('V', $c),
            'UTF-32BE' => pack('N', $c),
            'ISO-8859-1' => chr($c < 256 ? $c : 0x3F),
        };
    }
    return $out;
}

function trip_cases(): array
{
    static $c = null;
    return $c ??= json_decode((string) file_get_contents(XDEFEND_REPO . '/conformance/tripwire-cases.json'), true, 10000, JSON_THROW_ON_ERROR);
}

/** the substring each `throws` category maps to in the guard.js message */
function trip_throw_text(string $cat): string
{
    return ['not a string' => '(not a string)', 'not an object' => 'must be { markers', 'no usable marker' => 'no usable marker',
        'onTimeout' => 'onTimeout must be'][$cat];
}

/** capabilities each runner advertises (conformance/tripwire-cases.json `requires`) */
const TRIP_CAPS_PLAIN = ['untypedOptions', 'flush', 'charset', 'partial', 'bom', 'offload'];
const TRIP_CAPS_PSR15 = ['untypedOptions', 'charset', 'partial', 'bom', 'offload'];
/** the reasons a not_scannable event may carry in this port */
const TRIP_REASONS = ['encoding', 'charset', 'partial', 'offload', 'stream', 'buffer'];

/** one chunk's bytes: a string, { pad: N } = N bytes of 'x', { hex: '..' } = those raw bytes; null = an unknown type */
function trip_chunk($c): ?string
{
    if (is_string($c)) {
        return $c;
    }
    if (is_array($c) && isset($c['pad']) && is_int($c['pad'])) {
        return str_repeat('x', $c['pad']);
    }
    if (is_array($c) && isset($c['hex']) && is_string($c['hex'])) {
        $b = hex2bin($c['hex']);
        return $b === false ? null : $b;
    }
    return null;
}

function trip_body(array $chunks): string
{
    return implode('', array_map(static fn ($c) => (string) trip_chunk($c), $chunks));
}

/** true when this runner can run the case: every `requires` advertised and every chunk of a known type */
function trip_runs(array $case, array $caps): bool
{
    foreach ($case['requires'] ?? [] as $r) {
        if (!in_array($r, $caps, true)) {
            return false;
        }
    }
    foreach ($case['response']['chunks'] ?? [] as $c) {
        if (trip_chunk($c) === null) {
            return false;
        }
    }
    return true;
}

/** compare one answer with a case's expectation; [] = matches */
function trip_check(array $case, int $status, array $headers, string $body, array $events, bool $psr = false): array
{
    $x = $case['expectStrict'] ?? $case['expect'];
    $bad = [];
    if ($status !== $x['status']) {
        $bad[] = "status $status want {$x['status']}";
    }
    $want = $x['body'] === 'original' ? trip_body($case['response']['chunks']) : $x['body'];
    if ($body !== $want) {
        $bad[] = 'body ' . substr($body, 0, 60) . ' want ' . substr($want, 0, 60);
    }
    if (isset($x['contentType']) && strncmp($headers['content-type'] ?? '', $x['contentType'], strlen($x['contentType'])) !== 0) {
        $bad[] = 'content-type ' . ($headers['content-type'] ?? '-');
    }
    foreach ($x['absentHeaders'] ?? [] as $h) {
        if (isset($headers[$h])) {
            $bad[] = "header $h present";
        }
    }
    foreach ($x['keptHeaders'] ?? [] as $h) {
        $v = $headers[$h] ?? '';
        $w = $case['response']['headers'][$h];
        // PHP appends its default_charset to a text/* Content-Type it sends ("; charset=UTF-8"): not the tripwire's doing
        if ($v !== $w && !($h === 'content-type' && !$psr && strncmp($v, $w . ';', strlen($w) + 1) === 0)) {
            $bad[] = "header $h not kept";
        }
    }
    $got = [];
    foreach ($events as $e) {
        if ($e['type'] !== 'response_tripwire') {
            continue;
        }
        $got[] = ['action' => $e['action'], 'ref' => $e['ref']];
        $flat = json_encode($e);
        foreach ($case['tripwire']['markers'] ?? [] as $m) {
            if (str_contains($flat, $m)) {
                $bad[] = 'an event carries a marker';
            }
        }
        if ($e['ruleId'] !== null || $e['method'] !== 'GET' || $e['path'] !== '/export' || $e['userAgent'] !== 'tripwire-conformance/1') {
            $bad[] = 'event fields ' . $flat;
        }
        if (($e['action'] === 'not_scannable') !== in_array($e['reason'] ?? null, TRIP_REASONS, true)) {
            $bad[] = 'event reason ' . $flat;
        }
    }
    if ($got !== $x['events']) {
        $bad[] = 'events ' . json_encode($got) . ' want ' . json_encode($x['events']);
    }
    return $bad;
}

function trip_server(): int
{
    return Server::start('tripwire', ['XDEFEND_TRIP_CASES' => XDEFEND_REPO . '/conformance/tripwire-cases.json',
        'XDEFEND_TRIP_EVENTS' => trip_events_file()], [[], [__DIR__ . '/http/trip.php']]);
}

function trip_events_file(): string
{
    static $f = null;
    return $f ??= sys_get_temp_dir() . '/xdefend-trip-events-' . getmypid() . '.jsonl';
}

/** one request to the tripwire router: [status, headers, body, events] */
function trip_get(string $id, array $extraHeaders = []): array
{
    $raw = "GET /export?token=SECRET HTTP/1.0\r\nHost: 127.0.0.1\r\nUser-Agent: tripwire-conformance/1\r\nX-Case: $id\r\n";
    foreach ($extraHeaders as $k => $v) {
        $raw .= "$k: $v\r\n";
    }
    [$status, $headers, $body] = Server::send(trip_server(), $raw . "\r\n");
    $events = [];
    foreach (file(trip_events_file(), FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [] as $l) {
        $events[] = json_decode($l, true);
    }
    return [$status, $headers, $body, $events];
}

T::test('tripwire: limits match the shared file', static function (): void {
    $l = trip_cases()['limits'];
    T::eq([$l['markerMinLength'], $l['markerMaxLength'], $l['markerMaxCount']], [Tripwire::MARKER_MIN, Tripwire::MARKER_MAX, Tripwire::MARKER_COUNT]);
    T::eq($l['maxScan'], Tripwire::MAX_SCAN);
    T::eq([$l['refusal']['status'], $l['refusal']['text'], $l['refusal']['contentType']], [Tripwire::refusalStatus(), Tripwire::refusalText(), Tripwire::contentType()]);
});

T::test('tripwire: every option case (create time)', static function (): void {
    $bad = [];
    foreach (trip_cases()['options'] as $c) {
        if (!trip_runs($c, TRIP_CAPS_PLAIN)) {
            continue;
        }
        $x = $c['expect'];
        $o = ['hints' => false, 'mode' => 'observe'];
        if ($c['tripwire'] !== null) {
            $o['responseTripwire'] = $c['tripwire'];
        }
        try {
            $g = XDefend::create($o);
        } catch (\InvalidArgumentException $e) {
            if (!isset($x['throws']) || !str_contains($e->getMessage(), trip_throw_text($x['throws']))) {
                $bad[] = "{$c['id']}: threw " . $e->getMessage();
            }
            continue;
        }
        if (isset($x['throws'])) {
            $bad[] = "{$c['id']}: did not throw";
            continue;
        }
        $t = $g->tripwire();
        if (($t !== null) !== $x['on']) {
            $bad[] = "{$c['id']}: on";
            continue;
        }
        if ($t !== null) {
            $strings = array_values(array_filter($c['tripwire']['markers'], 'is_string'));
            $n = $t->count(implode(' ', $strings));
            if ($n !== $x['count'] && $t->maxScan() >= strlen(implode(' ', $strings))) {
                $bad[] = "{$c['id']}: count $n want {$x['count']}";
            }
            if ($t->markerCount() !== $x['count']) {
                $bad[] = "{$c['id']}: markerCount " . $t->markerCount();
            }
        }
    }
    T::eq([], $bad);
});

T::test('tripwire: every response case through plain PHP (php -S, TripBuffer)', static function (): void {
    $bad = [];
    $n = 0;
    $want = 0;
    foreach (trip_cases()['responses'] as $c) {
        if (!trip_runs($c, TRIP_CAPS_PLAIN)) {
            continue;
        }
        $want++;
        [$status, $headers, $body, $events] = trip_get($c['id']);
        foreach (trip_check($c, $status, $headers, $body, $events) as $b) {
            $bad[] = "{$c['id']}: $b";
        }
        $n++;
    }
    T::eq([], $bad);
    T::ok($n === $want && $n >= 60, "every runnable response case ran ($n)");
    // exact: plain PHP advertises every capability, so a new shared case that skips here is a missing feature, not a pass
    T::eq(0, count(trip_cases()['responses']) - $want, 'response cases skipped by plain PHP');
});

T::test('tripwire: plain PHP never lets a response pass unscanned silently (clean, charset, error, exit, Range)', static function (): void {
    [$s, , $b, $e] = trip_get('x-clean');
    T::eq([200, 'clean', []], [$s, $b, $e]);
    [$s, $h, $b, $e] = trip_get('x-utf16');
    T::eq([403, 'Forbidden', 'blocked', '1'], [$s, $b, $e[0]['action'] ?? null, $e[0]['ref'] ?? null]);
    [$s, , , $e] = trip_get('x-utf16-observe');
    T::eq([200, 'observed'], [$s, $e[0]['action'] ?? null]);
    // an undecodable charset is still searched as UTF-8: a marker written in UTF-8 is refused; a clean body is flagged
    [$s, , $b, $e] = trip_get('x-charset-unknown');
    T::eq([403, 'Forbidden', ['blocked']], [$s, $b, array_column($e, 'action')]);
    [$s, , $b, $e] = trip_get('x-charset-unknown-clean');
    T::eq([200, 'a b', 'not_scannable', true], [$s, $b, $e[0]['action'] ?? null, array_key_exists('ref', $e[0] ?? []) && $e[0]['ref'] === null]);
    [$s, , $b, $e] = trip_get('x-fatal');
    T::eq([403, 'Forbidden', 'blocked'], [$s, $b, $e[0]['action'] ?? null]);
    [$s, , $b, $e] = trip_get('x-exit');
    T::eq([200, 'observed'], [$s, $e[0]['action'] ?? null]);
    [$s, , $b] = trip_get('x-range', ['Range' => 'bytes=0-3', 'If-Range' => 'x', 'Accept-Encoding' => 'gzip', 'Accept-Charset' => 'utf-16',
        'Accept' => 'text/html;charset=utf-16, application/json;q=0.9']);
    T::eq(['range' => null, 'ifRange' => null, 'ae' => 'identity', 'ac' => null, 'accept' => 'text/html, application/json;q=0.9'], json_decode($b, true));
    // reasons on the not_scannable events
    [, , , $e] = trip_get('x-charset-unknown-clean');
    T::eq('charset', $e[0]['reason'] ?? null);
    [, , , $e] = trip_get('block-gzip-encoded');
    T::eq('encoding', $e[0]['reason'] ?? null);
    [, , , $e] = trip_get('block-206-partial-clean');
    T::eq('partial', $e[0]['reason'] ?? null);
    Server::stopAll();
    @unlink(trip_events_file());
});

T::test('tripwire: UTF-16/32 and Latin-1 are decoded in PHP itself (no mbstring / iconv needed)', static function (): void {
    $native = new \ReflectionMethod(Tripwire::class, 'native');
    $text = "x CANARY_7f3a9b2c4d \u{1F600} é y";
    foreach (['UTF-16LE', 'UTF-16BE', 'UTF-32LE', 'UTF-32BE'] as $enc) {
        T::eq($text, $native->invoke(null, trip_enc($text, $enc), $enc), $enc);
        T::eq($text, $native->invoke(null, trip_enc($text, $enc) . "\x00", $enc), $enc . ' with a trailing odd byte');
    }
    T::eq("MARK-é-0001", $native->invoke(null, trip_enc('MARK-é-0001', 'ISO-8859-1'), 'iso-8859-1'), 'latin-1');
    T::eq("€ MARK-é-0001 “x”", $native->invoke(null, "\x80 MARK-\xE9-0001 \x93x\x94", 'windows-1252'), 'windows-1252');
    T::eq("\u{FFFD}a", $native->invoke(null, "\x00\xD8a\x00", 'UTF-16LE'), 'a lone surrogate becomes U+FFFD');
    T::eq(null, $native->invoke(null, 'xx', 'shift_jis'), 'other charsets are not guessed');
});

T::test('tripwire: a byte-order mark wins over the declared charset (UTF-16/32, labelled utf-8 or no charset)', static function (): void {
    foreach (['x-bom16le-utf8', 'x-bom16be-none', 'x-bom32le-utf8', 'x-bom32be-none'] as $id) {
        [$s, $h, $b, $e] = trip_get($id);
        T::eq([403, 'Forbidden', [['blocked', '1']]], [$s, $b, array_map(static fn ($x) => [$x['action'], $x['ref']], $e)], $id);
        T::ok(str_starts_with($h['content-type'] ?? '', 'text/plain'), $id);
    }
    [$s, , , $e] = trip_get('x-bom16le-observe');
    T::eq([200, ['observed']], [$s, array_column($e, 'action')]);
    [$s, , , $e] = trip_get('x-bom16le-clean');
    T::eq([200, []], [$s, $e]);
    $t = XDefend::create(['hints' => false, 'responseTripwire' => ['markers' => ['CANARY_7f3a9b2c4d']]])->tripwire();
    T::eq(1, $t->count("\xFF\xFE" . trip_enc('CANARY_7f3a9b2c4d', 'UTF-16LE', 'UTF-8'), 'iso-8859-1'));
    T::eq(1, $t->count("\xEF\xBB\xBFCANARY_7f3a9b2c4d", 'utf-16le'));
    T::eq(0, $t->count(trip_enc('CANARY_7f3a9b2c4d', 'UTF-16LE', 'UTF-8'), null), 'no BOM, no charset: UTF-8 only');
    T::eq(['UTF-32LE', 'UTF-16LE', 'UTF-16BE', 'UTF-32BE', 'UTF-8', null], array_map([Tripwire::class, 'bom'],
        ["\xFF\xFE\x00\x00a", "\xFF\xFEa\x00", "\xFE\xFF", "\x00\x00\xFE\xFF", "\xEF\xBB\xBF", 'abc']));
    // FF FE 00 00 is read as UTF-32LE AND as UTF-16LE (a UTF-16LE mark, then a NUL character): FIX-LIST-XDC 13
    T::eq(['UTF-32LE', 'UTF-16LE'], Tripwire::boms("\xFF\xFE\x00\x00a"));
    T::eq(1, $t->count("\xFF\xFE\x00\x00" . trip_enc('CANARY_7f3a9b2c4d', 'UTF-16LE', 'UTF-8'), null), 'FF FE 00 00 + a UTF-16LE marker');
    T::eq(1, $t->count("\xFF\xFE\x00\x00" . trip_enc('CANARY_7f3a9b2c4d', 'UTF-32LE', 'UTF-8'), null), 'FF FE 00 00 + a UTF-32LE marker');
    Server::stopAll();
    @unlink(trip_events_file());
});

T::test('tripwire: an offload header (X-Accel-Redirect, X-Sendfile, ...) is not_scannable "offload"; the held body is still scanned', static function (): void {
    $acts = static fn (array $e) => array_map(static fn ($x) => $x['action'] . ':' . ($x['reason'] ?? ''), $e);
    [$s, , $b, $e] = trip_get('x-offload-clean');
    T::eq([200, '', ['not_scannable:offload']], [$s, $b, $acts($e)]);
    [$s, $h, $b, $e] = trip_get('x-offload-late');
    T::eq([200, 'held ', ['not_scannable:offload'], '/f'], [$s, $b, $acts($e), $h['x-litespeed-location'] ?? null]);
    [$s, $h, $b, $e] = trip_get('x-offload-hit');
    T::eq([403, 'Forbidden', ['blocked:'], null], [$s, $b, $acts($e), $h['x-sendfile'] ?? null]);
    // FIX-LIST-XDC 15: decide() reads the headers staged after the first write (a charset; a Content-Encoding)
    [$s, , $b, $e] = trip_get('x-late-charset');
    T::eq([403, 'Forbidden', ['blocked:']], [$s, $b, $acts($e)], 'a charset staged after the first write');
    [$s, , $b, $e] = trip_get('x-late-encoding');
    T::eq([200, 'not really gzip', ['not_scannable:encoding']], [$s, $b, $acts($e)], 'a Content-Encoding staged after the first write');
    [$s, , , $e] = trip_get('x-offload-observe-hit');
    T::eq([200, ['not_scannable:offload', 'observed:']], [$s, $acts($e)]);
    [$s, , , $e] = trip_get('x-offload-observe-empty');
    T::eq([200, ['not_scannable:offload']], [$s, $acts($e)]);
    [$s, , , $e] = trip_get('x-offload-blank');
    T::eq([200, []], [$s, $e], 'an empty offload header is ignored');
    Server::stopAll();
    @unlink(trip_events_file());
});

T::test('tripwire: Accept loses its charset parameters in block mode (guard.js tripStripAcceptCharset)', static function (): void {
    foreach ([
        ['text/html;charset=utf-16, application/json;q=0.9', 'text/html, application/json;q=0.9'],
        ['text/plain; CharSet = "utf-16"; q=0.5', 'text/plain;q=0.5'],
        ['text/html;foo="a,charset=x", */*', '*/*'],
        [';charcharset=xset=utf-16', '*/*'],
        ['application/json', 'application/json'],
        ['', '*/*'],
    ] as [$in, $want]) {
        T::eq($want, Tripwire::stripAcceptCharset($in), $in);
    }
    Server::stopAll();
    @unlink(trip_events_file());
});

T::test('tripwire: an app that removes the guard\'s buffer gets a not_scannable event (ob_end_clean, ob_end_flush, the download idiom)', static function (): void {
    $mark = 'CANARY_7f3a9b2c4d';
    // block: ob_end_clean() then a marker: delivered (the buffer is gone), never silently
    [$s, , $b, $e] = trip_get('x-removed');
    T::eq([200, "late $mark", ['not_scannable']], [$s, $b, array_column($e, 'action')]);
    // observe: what was delivered before ob_end_flush() is recorded first
    [$s, , $b, $e] = trip_get('x-removed-flush-observe');
    T::eq([200, "row $mark tail", ['observed', 'not_scannable']], [$s, $b, array_column($e, 'action')]);
    // block: ob_end_flush() decides on what is held first (a hit is refused), then the removal is flagged
    // (the sink keeps discarding after the refusal: the body is exactly "Forbidden", never a tail)
    [$s, , $b, $e] = trip_get('x-removed-flush-block');
    T::eq([403, 'Forbidden', ['blocked', 'not_scannable']], [$s, $b, array_column($e, 'action')]);
    [$s, , $b, $e] = trip_get('x-blocked-idiom');
    T::eq([403, 'Forbidden', ['blocked', 'not_scannable'], 'buffer'], [$s, $b, array_column($e, 'action'), $e[1]['reason'] ?? null]);
    // the download idiom ends (the buffer stays removable) and is flagged
    [$s, , $b, $e] = trip_get('x-idiom');
    T::eq([200, 'file bytes', ['not_scannable']], [$s, $b, array_column($e, 'action')]);
    // a handler that does not remove the buffer: the request's own end is not a removal (exit, a shutdown function)
    [$s, , $b, $e] = trip_get('x-shutdown-echo');
    T::eq([403, 'Forbidden', ['blocked']], [$s, $b, array_column($e, 'action')]);
    // WordPress's wp_ob_end_flush_all() (ob_end_flush in a shutdown function) is the response's end, not a removal
    [$s, , $b, $e] = trip_get('x-wp-flush');
    T::eq([403, 'Forbidden', ['blocked']], [$s, $b, array_column($e, 'action')]);
    [$s, , $b, $e] = trip_get('x-wp-flush-observe');
    T::eq([200, "row $mark", ['observed']], [$s, $b, array_column($e, 'action')]);
    // an ob_end_clean() in a shutdown function still is
    [$s, , $b, $e] = trip_get('x-shutdown-clean');
    T::eq([200, "late $mark", ['not_scannable']], [$s, $b, array_column($e, 'action')]);
    Server::stopAll();
    @unlink(trip_events_file());
});

T::test('tripwire: prepend.php settings from the environment (XDEFEND_TRIPWIRE_MARKERS[_FILE], MAX_SCAN): parsing and refusals', static function (): void {
    $mark = 'CANARY_7f3a9b2c4d';
    $from = static fn (array $e) => \XDefend\Globals::tripwireFromEnv(static fn (string $k) => $e[$k] ?? null);
    T::eq(null, $from([]));
    T::eq(['markers' => [$mark, 'HONEY_ROW_51e0aa'], 'maxScan' => 65536], $from(['XDEFEND_TRIPWIRE_MARKERS' => " $mark , HONEY_ROW_51e0aa,,$mark "]));
    T::eq(['markers' => [$mark], 'maxScan' => 300], $from(['XDEFEND_TRIPWIRE_MARKERS' => $mark, 'XDEFEND_TRIPWIRE_MAX_SCAN' => '300']));
    $file = tempnam(sys_get_temp_dir(), 'xdmk');
    file_put_contents($file, "# planted 2026-12\r\n$mark\n\nwith,comma-marker\n");
    T::eq(['markers' => [$mark, 'with,comma-marker'], 'maxScan' => 65536], $from(['XDEFEND_TRIPWIRE_MARKERS_FILE' => $file]));
    $refused = [
        [['XDEFEND_TRIPWIRE_MARKERS' => $mark, 'XDEFEND_TRIPWIRE_MARKERS_FILE' => $file], 'not both'],
        [['XDEFEND_TRIPWIRE_MARKERS_FILE' => $file . '.missing'], 'cannot read'],
        [['XDEFEND_TRIPWIRE_MARKERS' => "$mark,short"], 'XDEFEND_TRIPWIRE_MARKERS: entry 2 is 5 characters'],
        [['XDEFEND_TRIPWIRE_MARKERS' => str_repeat('é', 300)], 'at most 512 bytes'],
        [['XDEFEND_TRIPWIRE_MARKERS' => implode(',', array_map(static fn ($i) => sprintf('marker-%05d', $i), range(1, 257)))], 'at most 256 markers'],
        [['XDEFEND_TRIPWIRE_MAX_SCAN' => '1000'], 'no markers are'],
        [['XDEFEND_TRIPWIRE_MARKERS' => $mark, 'XDEFEND_TRIPWIRE_MAX_SCAN' => '255'], 'whole number from 256 to 262144'],
        [['XDEFEND_TRIPWIRE_MARKERS' => $mark, 'XDEFEND_TRIPWIRE_MAX_SCAN' => '1e5'], 'whole number'],
        [['XDEFEND_TRIPWIRE_MARKERS' => str_repeat('m', 300), 'XDEFEND_TRIPWIRE_MAX_SCAN' => '256'], 'longer than XDEFEND_TRIPWIRE_MAX_SCAN'],
    ];
    foreach ($refused as [$e, $want]) {
        try {
            $from($e);
            T::ok(false, "accepted, want: $want");
        } catch (\InvalidArgumentException $x) {
            T::ok(str_contains($x->getMessage(), $want), $x->getMessage());
            T::ok(!str_contains($x->getMessage(), $mark) && !str_contains($x->getMessage(), 'short,'), 'a refusal never carries a marker');
        }
    }
    // a bad tripwire setting leaves the rest of the options (and so the request guard) in force
    putenv('XDEFEND_MODE=block');
    putenv('XDEFEND_TRIPWIRE_MARKERS=short');
    $log = ini_set('error_log', '/dev/null');
    $o = \XDefend\Globals::optionsFromEnv();
    ini_set('error_log', (string) $log);
    putenv('XDEFEND_MODE');
    putenv('XDEFEND_TRIPWIRE_MARKERS');
    T::eq(['block', false], [$o['mode'] ?? null, isset($o['responseTripwire'])]);
    unlink($file);
});

T::test('tripwire: prepend.php turns the tripwire on from the environment (env list and file, block mode, over php -S)', static function (): void {
    $prepend = realpath(__DIR__ . '/../prepend.php');
    $doc = __DIR__ . '/http';
    $file = tempnam(sys_get_temp_dir(), 'xdmk');
    file_put_contents($file, "CANARY_7f3a9b2c4d\n");
    $args = [['-d', 'auto_prepend_file=' . $prepend], ['-t', $doc]];
    $get = "GET /leak.php HTTP/1.0\r\nHost: 127.0.0.1\r\nUser-Agent: t\r\n\r\n";
    $env = Server::start('trip-env', ['XDEFEND_MODE' => 'block', 'XDEFEND_HINTS' => '0', 'XDEFEND_TRIPWIRE_MARKERS' => 'HONEY_ROW_51e0aa,CANARY_7f3a9b2c4d'], $args);
    $fil = Server::start('trip-file', ['XDEFEND_MODE' => 'block', 'XDEFEND_HINTS' => '0', 'XDEFEND_TRIPWIRE_MARKERS_FILE' => $file, 'XDEFEND_TRIPWIRE_MAX_SCAN' => '4096'], $args);
    $bad = Server::start('trip-bad', ['XDEFEND_MODE' => 'block', 'XDEFEND_HINTS' => '0', 'XDEFEND_TRIPWIRE_MARKERS' => 'short'], $args);
    $off = Server::start('trip-off', ['XDEFEND_MODE' => 'block', 'XDEFEND_HINTS' => '0'], $args);
    foreach ([[$env, 403], [$fil, 403], [$bad, 200], [$off, 200]] as [$port, $want]) {
        [$s, $h, $b] = Server::send($port, $get);
        T::eq($want, $s);
        T::eq($want === 403 ? [null, 'Forbidden'] : ['1', null], [$h['x-secret'] ?? null, $want === 403 ? $b : null]);
    }
    // the bad setting left the request guard running (a decoy-style probe is still refused)
    [$s] = Server::send($bad, "GET /.env HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n");
    T::ok($s >= 400, "a probe is still refused ($s)");
    Server::stopAll();
    unlink($file);
});

T::test('tripwire: count scans UTF-8 and the response charset, never past maxScan', static function (): void {
    $t = XDefend::create(['hints' => false, 'responseTripwire' => ['markers' => ['CANARY_7f3a9b2c4d', 'MARK-é-0001']]])->tripwire();
    T::eq(1, $t->count(trip_enc('x CANARY_7f3a9b2c4d y', 'UTF-16BE', 'UTF-8'), 'utf-16be'));
    T::eq(1, $t->count(trip_enc('MARK-é-0001', 'ISO-8859-1', 'UTF-8'), 'iso-8859-1'));
    T::eq(0, $t->count(trip_enc('MARK-é-0001', 'ISO-8859-1', 'UTF-8'), null));
    T::eq(0, $t->count(str_repeat('x', 65536) . 'CANARY_7f3a9b2c4d'));
    T::eq('utf-16le', Tripwire::charset('text/plain; Charset="UTF-16LE"'));
    T::ok(!Tripwire::decodable('x-no-such-charset'));
    T::ok(Tripwire::decodable('windows-1252'));
});

T::test('tripwire: feeds severity and description (feeds.js word for word)', static function (): void {
    $ev = ['type' => 'response_tripwire', 'method' => 'GET', 'path' => '/export', 'ruleId' => null];
    T::eq('high', Feeds::feedSeverity($ev + ['action' => 'blocked', 'ref' => '2']));
    T::eq('medium', Feeds::feedSeverity($ev + ['action' => 'observed', 'ref' => '1']));
    T::eq('info', Feeds::feedSeverity($ev + ['action' => 'not_scannable', 'ref' => null]));
    T::eq('Refused an outgoing response carrying 2 planted marker(s) (GET /export).', Feeds::describeFeedEvent($ev + ['action' => 'blocked', 'ref' => '2']));
    T::eq('Recorded an outgoing response carrying 1 planted marker(s) (GET /export).', Feeds::describeFeedEvent($ev + ['action' => 'observed', 'ref' => '1']));
    T::eq("Could not scan an outgoing response (it was compressed, or a stream that did not close in time); delivered unscanned \u{2014} check the guard's mounting (GET /export).",
        Feeds::describeFeedEvent($ev + ['action' => 'not_scannable', 'ref' => null]));
    T::eq('Delivered an outgoing response in a charset the guard cannot decode; only its UTF-8 reading was checked (GET /export).', Feeds::describeFeedEvent($ev + ['action' => 'not_scannable', 'ref' => null, 'reason' => 'charset']));
    T::eq('Delivered a partial (206) outgoing response; only the part sent was checked, a marker split across ranges is not seen (GET /export).', Feeds::describeFeedEvent($ev + ['action' => 'not_scannable', 'ref' => null, 'reason' => 'partial']));
});

T::test('tripwire: every tripwire row of the feeds.js golden (python/tests/fixtures/tripwire_feed_golden.json): same sentence and severity', static function (): void {
    $rows = json_decode((string) file_get_contents(dirname(__DIR__, 2) . '/python/tests/fixtures/tripwire_feed_golden.json'), true, 512, JSON_THROW_ON_ERROR);
    $seen = [];
    foreach ($rows as $i => $r) {
        $ev = $r['ev'];
        if (($ev['reason'] ?? null) === 'scan_timeout') {
            continue; // the JS Worker's timeout: PHP never emits it
        }
        T::eq($r['message'], Feeds::describeFeedEvent($ev), "row $i");
        T::eq($r['severity'], Feeds::feedSeverity($ev), "row $i");
        if ($ev['action'] === 'not_scannable' && isset($ev['reason'])) {
            $seen[$ev['reason']] = true;
        }
    }
    foreach (['charset', 'partial', 'encoding', 'offload', 'upgrade', 'unscanned', 'async', 'file', 'stream', 'buffer'] as $want) {
        T::ok(isset($seen[$want]), "the golden has a not_scannable $want row");
    }
});

if (class_exists(\Nyholm\Psr7\Factory\Psr17Factory::class) && interface_exists(\Psr\Http\Server\RequestHandlerInterface::class)) {
    T::test('tripwire: every response case through the PSR-15 middleware (no flush: flush cases skipped)', static function (): void {
        $f = new \Nyholm\Psr7\Factory\Psr17Factory();
        $bad = [];
        $skipped = 0;
        foreach (trip_cases()['responses'] as $c) {
            if (!trip_runs($c, TRIP_CAPS_PSR15)) {
                $skipped++;
                continue;
            }
            $events = [];
            $o = ['mode' => $c['mode'], 'hints' => false, 'onEvent' => static function (array $e) use (&$events): void {
                $events[] = $e;
            }];
            if ($c['tripwire'] !== null) {
                $o['responseTripwire'] = $c['tripwire'];
            }
            $mw = new \XDefend\Psr15\Middleware(XDefend::create($o), $f, $f);
            $handler = new class ($c['response'], $f) implements \Psr\Http\Server\RequestHandlerInterface {
                public function __construct(private array $r, private \Nyholm\Psr7\Factory\Psr17Factory $f)
                {
                }

                public function handle(\Psr\Http\Message\ServerRequestInterface $request): \Psr\Http\Message\ResponseInterface
                {
                    $res = $this->f->createResponse($this->r['status']);
                    foreach ($this->r['headers'] as $k => $v) {
                        $res = $res->withHeader($k, $v);
                    }
                    return $res->withBody($this->f->createStream(trip_body($this->r['chunks'])));
                }
            };
            $req = $f->createServerRequest('GET', 'http://127.0.0.1/export?token=SECRET', ['REMOTE_ADDR' => '127.0.0.1'])
                ->withHeader('User-Agent', 'tripwire-conformance/1');
            $res = $mw->process($req, $handler);
            $h = [];
            foreach ($res->getHeaders() as $k => $v) {
                $h[strtolower($k)] = implode(', ', $v);
            }
            foreach (trip_check($c, $res->getStatusCode(), $h, (string) $res->getBody(), $events, true) as $b) {
                $bad[] = "{$c['id']}: $b";
            }
        }
        T::eq([], $bad);
        T::eq(3, $skipped, 'response cases skipped by PSR-15 (exactly the 3 flush cases)');
    });
}

if (class_exists(\Symfony\Component\HttpKernel\HttpKernel::class) && class_exists(\Illuminate\Http\Request::class)) {
    /** [status, body, events] for one response through the Laravel middleware or a real Symfony HttpKernel */
    function trip_fw(string $fw, string $mode, callable $make): array
    {
        $events = [];
        $g = XDefend::create(['mode' => $mode, 'hints' => false, 'responseTripwire' => ['markers' => ['CANARY_7f3a9b2c4d']],
            'onEvent' => static function (array $e) use (&$events): void {
                $events[] = $e['action'];
            }]);
        $seen = null;
        if ($fw === 'laravel') {
            $req = \Illuminate\Http\Request::create('/export?token=SECRET', 'GET', [], [], [], ['HTTP_RANGE' => 'bytes=0-3', 'HTTP_ACCEPT_ENCODING' => 'gzip', 'HTTP_ACCEPT' => 'text/csv;charset=utf-16, */*;q=0.1']);
            $res = (new \XDefend\Laravel\Middleware($g))->handle($req, static function ($r) use ($make, &$seen) {
                $seen = [$r->headers->get('Range'), $r->headers->get('Accept-Encoding'), $r->headers->get('Accept')];
                return $make();
            });
        } else {
            $d = new \Symfony\Component\EventDispatcher\EventDispatcher();
            $d->addSubscriber(new \XDefend\Symfony\RequestSubscriber($g));
            $resolver = new class ($make, $seen) implements \Symfony\Component\HttpKernel\Controller\ControllerResolverInterface {
                public function __construct(private $make, private &$seen)
                {
                }

                public function getController(\Symfony\Component\HttpFoundation\Request $request): callable|false
                {
                    $this->seen = [$request->headers->get('Range'), $request->headers->get('Accept-Encoding'), $request->headers->get('Accept')];
                    return fn () => ($this->make)();
                }
            };
            $k = new \Symfony\Component\HttpKernel\HttpKernel($d, $resolver, null, new \Symfony\Component\HttpKernel\Controller\ArgumentResolver());
            $req = \Symfony\Component\HttpFoundation\Request::create('/export?token=SECRET', 'GET', [], [], [], ['HTTP_RANGE' => 'bytes=0-3', 'HTTP_ACCEPT_ENCODING' => 'gzip', 'HTTP_ACCEPT' => 'text/csv;charset=utf-16, */*;q=0.1']);
            $res = $k->handle($req);
        }
        $body = $res->getContent();
        if ($res instanceof \Symfony\Component\HttpFoundation\StreamedResponse) {
            // what the client would get: the (wrapped) callback's output, sent now
            $level = ob_get_level();
            ob_start();
            try {
                $res->sendContent();
            } finally {
                $body = '';
                while (ob_get_level() > $level) {
                    $body = ob_get_clean() . $body;
                }
            }
        }
        return [$res->getStatusCode(), $body === false ? null : $body, $events, $seen];
    }

    T::test('tripwire: Laravel middleware and Symfony subscriber (block, observe, file, streamed, encoded)', static function (): void {
        $mark = 'CANARY_7f3a9b2c4d';
        $file = tempnam(sys_get_temp_dir(), 'xdtrip');
        file_put_contents($file, "secret file $mark");
        foreach (['laravel', 'symfony'] as $fw) {
            $R = \Symfony\Component\HttpFoundation\Response::class;
            [$s, $b, $e, $seen] = trip_fw($fw, 'block', fn () => new $R("{\"k\":\"$mark\"}", 200, ['X-Secret' => '1']));
            T::eq([403, 'Forbidden', ['blocked'], [null, 'identity', 'text/csv, */*;q=0.1']], [$s, $b, $e, $seen], $fw);
            [$s, $b, $e] = trip_fw($fw, 'block', fn () => new $R('clean', 200));
            T::eq([200, 'clean', []], [$s, $b, $e], $fw);
            [$s, , $e] = trip_fw($fw, 'observe', fn () => new $R("x $mark", 200));
            T::eq([200, ['observed']], [$s, $e], $fw);
            [$s, , $e] = trip_fw($fw, 'block', fn () => new \Symfony\Component\HttpFoundation\BinaryFileResponse($file));
            T::eq([403, ['blocked']], [$s, $e], $fw . ' file');
            // a StreamedResponse runs inside a TripBuffer: block holds the first maxScan bytes and refuses before sending
            $SR = \Symfony\Component\HttpFoundation\StreamedResponse::class;
            [, $b, $e] = trip_fw($fw, 'block', fn () => new $SR(static function () use ($mark): void {
                echo 'id,key' . "\n";
                flush();
                echo "1,$mark\n";
            }, 200, ['Content-Type' => 'text/csv']));
            T::eq(['Forbidden', ['blocked']], [$b, $e], $fw . ' streamed hit');
            [$s, $b, $e] = trip_fw($fw, 'block', fn () => new $SR(static function (): void {
                echo "id,key\n";
                echo "1,clean\n";
            }));
            T::eq([200, "id,key\n1,clean\n", []], [$s, $b, $e], $fw . ' streamed clean');
            [, $b, $e] = trip_fw($fw, 'observe', fn () => new $SR(static function () use ($mark): void {
                echo "1,$mark\n";
            }));
            T::eq(["1,$mark\n", ['observed']], [$b, $e], $fw . ' streamed observe');
            [, $b, $e] = trip_fw($fw, 'block', fn () => new $SR(static function () use ($mark): void {
                echo trip_enc("1,$mark", 'UTF-16LE', 'UTF-8');
            }, 200, ['Content-Type' => 'text/csv; charset=utf-16le']));
            T::eq(['Forbidden', ['blocked']], [$b, $e], $fw . ' streamed utf-16');
            if (class_exists(\Symfony\Component\HttpFoundation\StreamedJsonResponse::class)) {
                [, $b, $e] = trip_fw($fw, 'block', fn () => new \Symfony\Component\HttpFoundation\StreamedJsonResponse(['rows' => (static function () use ($mark) {
                    yield ['k' => $mark];
                })()]));
                T::eq(['Forbidden', ['blocked']], [$b, $e], $fw . ' streamed json');
            }
            [, $b, $e] = trip_fw($fw, 'block', fn () => new $SR(static function (): void {
                echo '';
            }, 200, ['X-Accel-Redirect' => '/protected/export.csv']));
            T::eq(['', ['not_scannable']], [$b, $e], $fw . ' streamed offload');
            [$s, , $e] = trip_fw($fw, 'block', fn () => new $R('', 200, ['X-Sendfile' => '/srv/secret.txt']));
            T::eq([200, ['not_scannable']], [$s, $e], $fw . ' offload');
            [$s, , $e] = trip_fw($fw, 'block', fn () => new $R("x $mark", 200, ['X-Accel-Redirect' => '/p']));
            T::eq([403, ['blocked']], [$s, $e], $fw . ' offload with a marker in the body');
            [$s, , $e] = trip_fw($fw, 'block', fn () => new $R('0123456789', 206, ['Content-Range' => 'bytes 0-9/100']));
            T::eq([206, ['not_scannable']], [$s, $e], $fw . ' partial');
            [$s, , $e] = trip_fw($fw, 'block', fn () => new $R("\xFF\xFE" . trip_enc("x $mark", 'UTF-16LE', 'UTF-8'), 200, ['Content-Type' => 'text/html; charset=utf-8']));
            T::eq([403, ['blocked']], [$s, $e], $fw . ' BOM over utf-8');
            [$s, , $e] = trip_fw($fw, 'block', fn () => new $R("x $mark", 200, ['Content-Encoding' => 'gzip']));
            T::eq([200, ['not_scannable']], [$s, $e], $fw . ' encoded');
            [$s, , $e] = trip_fw($fw, 'block', fn () => new $R(trip_enc("x $mark", 'UTF-16LE', 'UTF-8'), 200, ['Content-Type' => 'text/plain; charset=utf-16le']));
            T::eq([403, ['blocked']], [$s, $e], $fw . ' utf-16');
            [$s, , $e] = trip_fw($fw, 'block', fn () => new $R("x $mark", 200, ['Content-Type' => 'text/plain; charset=x-no-such-charset']));
            T::eq([403, ['blocked']], [$s, $e], $fw . ' undecodable charset, UTF-8 marker');
            [$s, , $e] = trip_fw($fw, 'block', fn () => new $R('clean', 200, ['Content-Type' => 'text/plain; charset=x-no-such-charset']));
            T::eq([200, ['not_scannable']], [$s, $e], $fw . ' undecodable charset, clean');
        }
        unlink($file);
    });
}

if (class_exists(\Symfony\Component\HttpFoundation\StreamedResponse::class)) {
    // FIX-LIST-XDC 14: a StreamedResponse's headers and status are read when its callback runs, not when the guard
    // wraps it: a listener or middleware after the guard may still set a charset or an offload header before sending
    T::test('tripwire: a StreamedResponse is judged by the headers it has when its callback runs (set after the guard)', static function (): void {
        $mark = 'CANARY_7f3a9b2c4d';
        $run = static function (string $mode, array $late, string $out) use ($mark): array {
            $events = [];
            $g = XDefend::create(['mode' => $mode, 'hints' => false, 'responseTripwire' => ['markers' => [$mark]],
                'onEvent' => static function (array $e) use (&$events): void {
                    $events[] = $e['action'] . ':' . ($e['reason'] ?? '');
                }]);
            $info = ['method' => 'GET', 'url' => '/export', 'headers' => ['user-agent' => 'ua/1'], 'ip' => '203.0.113.5'];
            $res = new \Symfony\Component\HttpFoundation\StreamedResponse(static function () use ($out): void {
                echo $out;
            }, 200, ['Content-Type' => 'text/plain']);
            T::ok(!$g->tripwire()->refuseHttpFoundation($info, $res, $mode === 'block'), 'a streamed response is decided while sending');
            foreach ($late as $k => $v) {
                $res->headers->set($k, $v); // after the guard, before the response is sent
            }
            $level = ob_get_level();
            ob_start();
            try {
                $res->sendContent();
            } finally {
                $body = '';
                while (ob_get_level() > $level) {
                    $body = ob_get_clean() . $body;
                }
            }
            return [$body, $events];
        };
        $utf16 = trip_enc("a $mark", 'UTF-16LE', 'UTF-8');
        T::eq(['Forbidden', ['blocked:']], $run('block', ['Content-Type' => 'text/plain; charset=utf-16le'], $utf16), 'a charset set after the guard');
        T::eq(['', ['not_scannable:offload']], $run('block', ['X-Accel-Redirect' => '/protected/a'], ''), 'an offload header set after the guard');
        T::eq(['0123', ['not_scannable:partial']], $run('observe', ['Content-Range' => 'bytes 0-3/10'], '0123'), 'a Content-Range set after the guard');
    });
}
