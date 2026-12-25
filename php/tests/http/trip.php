<?php

// php -S router for the response-tripwire vectors (conformance/tripwire-cases.json): the X-Case request header names
// the case (the test's own bytes; never a real app's), whose mode and option build the guard; the app then sets the
// case's status and headers and echoes its chunks (ob_flush() after `flushAfter`). Events go to XDEFEND_TRIP_EVENTS.
// Extra x-* cases cover what the shared vectors cannot: ob_clean, a UTF-16 body, an uncaught error's message, an app
// that removes the guard's buffer (ob_end_clean / ob_end_flush / the download idiom), a shutdown function's output.
require __DIR__ . '/../../src/autoload.php';

if (!function_exists('trip_enc')) {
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
}
$file = getenv('XDEFEND_TRIP_EVENTS');
file_put_contents($file, '');
$id = (string) ($_SERVER['HTTP_X_CASE'] ?? '');
$mark = 'CANARY_7f3a9b2c4d';
$extra = [
    'x-clean' => ['mode' => 'block', 'tripwire' => ['markers' => [$mark]]],
    'x-utf16' => ['mode' => 'block', 'tripwire' => ['markers' => [$mark]]],
    'x-utf16-observe' => ['mode' => 'observe', 'tripwire' => ['markers' => [$mark]]],
    'x-charset-unknown' => ['mode' => 'block', 'tripwire' => ['markers' => [$mark]]],
    'x-charset-unknown-clean' => ['mode' => 'block', 'tripwire' => ['markers' => [$mark]]],
    'x-removed' => ['mode' => 'block', 'tripwire' => ['markers' => [$mark]]],
    'x-removed-flush-observe' => ['mode' => 'observe', 'tripwire' => ['markers' => [$mark]]],
    'x-removed-flush-block' => ['mode' => 'block', 'tripwire' => ['markers' => [$mark]]],
    'x-idiom' => ['mode' => 'block', 'tripwire' => ['markers' => [$mark]]],
    'x-shutdown-echo' => ['mode' => 'block', 'tripwire' => ['markers' => [$mark]]],
    'x-wp-flush' => ['mode' => 'block', 'tripwire' => ['markers' => [$mark]]],
    'x-wp-flush-observe' => ['mode' => 'observe', 'tripwire' => ['markers' => [$mark]]],
    'x-shutdown-clean' => ['mode' => 'block', 'tripwire' => ['markers' => [$mark]]],
    'x-fatal' => ['mode' => 'block', 'tripwire' => ['markers' => [$mark]]],
    'x-exit' => ['mode' => 'observe', 'tripwire' => ['markers' => [$mark]]],
    'x-range' => ['mode' => 'block', 'tripwire' => ['markers' => [$mark]]],
    'x-bom16le-utf8' => ['mode' => 'block', 'tripwire' => ['markers' => [$mark]]],
    'x-bom16be-none' => ['mode' => 'block', 'tripwire' => ['markers' => [$mark]]],
    'x-bom32le-utf8' => ['mode' => 'block', 'tripwire' => ['markers' => [$mark]]],
    'x-bom32be-none' => ['mode' => 'block', 'tripwire' => ['markers' => [$mark]]],
    'x-bom16le-observe' => ['mode' => 'observe', 'tripwire' => ['markers' => [$mark]]],
    'x-bom16le-clean' => ['mode' => 'block', 'tripwire' => ['markers' => [$mark]]],
    'x-offload-clean' => ['mode' => 'block', 'tripwire' => ['markers' => [$mark]]],
    'x-offload-late' => ['mode' => 'block', 'tripwire' => ['markers' => [$mark]]],
    'x-offload-hit' => ['mode' => 'block', 'tripwire' => ['markers' => [$mark]]],
    'x-offload-observe-hit' => ['mode' => 'observe', 'tripwire' => ['markers' => [$mark]]],
    'x-offload-observe-empty' => ['mode' => 'observe', 'tripwire' => ['markers' => [$mark]]],
    'x-offload-blank' => ['mode' => 'block', 'tripwire' => ['markers' => [$mark]]],
    'x-blocked-idiom' => ['mode' => 'block', 'tripwire' => ['markers' => [$mark]]],
    'x-late-charset' => ['mode' => 'block', 'tripwire' => ['markers' => [$mark]]],
    'x-late-encoding' => ['mode' => 'block', 'tripwire' => ['markers' => [$mark]]],
    // XD022: php://output and an app's own ob_start callback run through the guard's buffer (hit, clean twin, over-budget)
    'x-phpout' => ['mode' => 'block', 'tripwire' => ['markers' => [$mark]]],
    'x-phpout-observe' => ['mode' => 'observe', 'tripwire' => ['markers' => [$mark]]],
    'x-phpout-clean' => ['mode' => 'block', 'tripwire' => ['markers' => [$mark]]],
    'x-phpout-over' => ['mode' => 'block', 'tripwire' => ['markers' => [$mark], 'maxScan' => 256]],
    'x-obcb' => ['mode' => 'block', 'tripwire' => ['markers' => [$mark]]],
    'x-obcb-observe' => ['mode' => 'observe', 'tripwire' => ['markers' => [$mark]]],
    'x-obcb-clean' => ['mode' => 'block', 'tripwire' => ['markers' => [$mark]]],
    'x-obcb-over' => ['mode' => 'block', 'tripwire' => ['markers' => [$mark], 'maxScan' => 256]],
    'x-obcb-flush' => ['mode' => 'block', 'tripwire' => ['markers' => [$mark]]],
];
$offloadHeaders = ['x-offload-clean' => 'X-Accel-Redirect: /protected/report.csv', 'x-offload-late' => 'X-LiteSpeed-Location: /f',
    'x-offload-hit' => 'X-Sendfile: /srv/secret.txt', 'x-offload-observe-hit' => 'X-Lighttpd-Send-File: /srv/a',
    'x-offload-observe-empty' => 'X-Accel-Redirect: /protected/a', 'x-offload-blank' => 'X-Sendfile:   '];
$case = $extra[$id] ?? null;
if ($case === null) {
    foreach (json_decode((string) file_get_contents(getenv('XDEFEND_TRIP_CASES')), true)['responses'] as $c) {
        if ($c['id'] === $id) {
            $case = $c;
        }
    }
}
$opts = ['mode' => $case['mode'], 'hints' => false, 'sharedState' => false, 'onEvent' => static function (array $e) use ($file): void {
    file_put_contents($file, json_encode($e) . "\n", FILE_APPEND);
}];
if ($case['tripwire'] !== null) {
    $opts['responseTripwire'] = $case['tripwire'];
}
\XDefend\Globals::guard($opts);
switch ($id) {
    case 'x-phpout':
    case 'x-phpout-observe':
        $o = fopen('php://output', 'wb');
        fwrite($o, 'rows ');
        fwrite($o, "secret $mark end");
        fclose($o);
        return;
    case 'x-phpout-clean':
        $o = fopen('php://output', 'wb');
        fwrite($o, 'rows ');
        fwrite($o, 'nothing here');
        return;
    case 'x-phpout-over':
        $o = fopen('php://output', 'wb');
        fwrite($o, str_repeat('x', 300));
        fwrite($o, " $mark");
        return;
    // the app's own buffer callback rewrites its output: the guard (outside it) scans what the callback hands on
    case 'x-obcb':
    case 'x-obcb-observe':
    case 'x-obcb-clean':
    case 'x-obcb-over':
    case 'x-obcb-flush':
        ob_start(static fn (string $s): string => str_replace('{{TOKEN}}', $id === 'x-obcb-clean' ? 'none' : $mark, $s));
        if ($id === 'x-obcb-over') {
            echo str_repeat('x', 300);
        }
        echo 'value: {{TOKEN}}';
        if ($id === 'x-obcb-flush') {
            ob_end_flush(); // the app ends ITS buffer (not the guard's): no removal, still held and scanned
            echo ' more';
        }
        return;
    case 'x-clean':
        echo "leak $mark";
        ob_clean();
        echo 'clean';
        return;
    case 'x-utf16':
    case 'x-utf16-observe':
        header('Content-Type: text/plain; charset=utf-16le');
        echo trip_enc("a $mark b", 'UTF-16LE', 'UTF-8');
        return;
    case 'x-charset-unknown':
        header('Content-Type: text/plain; charset=x-no-such-charset');
        echo "a $mark b";
        return;
    case 'x-charset-unknown-clean':
        header('Content-Type: text/plain; charset=x-no-such-charset');
        echo 'a b';
        return;
    case 'x-removed':
        echo 'held ';
        ob_end_clean();
        echo "late $mark";
        return;
    case 'x-removed-flush-observe':
        echo "row $mark";
        ob_end_flush();
        echo ' tail';
        return;
    case 'x-removed-flush-block':
        echo "row $mark";
        ob_end_flush();
        echo ' tail';
        return;
    case 'x-idiom':
        echo 'page ';
        while (ob_get_level()) {
            ob_end_clean();
        }
        echo 'file bytes';
        return;
    case 'x-shutdown-echo':
        register_shutdown_function(static function () use ($mark): void {
            echo "late $mark";
        });
        echo 'clean ';
        exit;
    case 'x-wp-flush':
    case 'x-wp-flush-observe':
        // WordPress: wp_ob_end_flush_all() on the shutdown hook ends every buffer with ob_end_flush()
        register_shutdown_function(static function (): void {
            while (ob_get_level()) {
                ob_end_flush();
            }
        });
        echo "row $mark";
        return;
    case 'x-shutdown-clean':
        // an ob_end_clean() during shutdown is still a removal: what follows goes out unscanned, with an event
        register_shutdown_function(static function () use ($mark): void {
            while (ob_get_level()) {
                ob_end_clean();
            }
            echo "late $mark";
        });
        echo 'page';
        return;
    case 'x-fatal':
        ini_set('display_errors', '1');
        ini_set('html_errors', '0');
        echo 'partial ';
        throw new \RuntimeException("dump $mark");
    case 'x-exit':
        echo "row $mark";
        exit;
    case 'x-range':
        echo json_encode(['range' => $_SERVER['HTTP_RANGE'] ?? null, 'ifRange' => $_SERVER['HTTP_IF_RANGE'] ?? null,
            'ae' => $_SERVER['HTTP_ACCEPT_ENCODING'] ?? null, 'ac' => $_SERVER['HTTP_ACCEPT_CHARSET'] ?? null,
            'accept' => $_SERVER['HTTP_ACCEPT'] ?? null]);
        return;
    // a body that starts with a byte-order mark is read in the BOM's encoding whatever the declared charset (browsers do)
    case 'x-bom16le-utf8':
    case 'x-bom16le-observe':
        header('Content-Type: text/html; charset=utf-8');
        echo "\xFF\xFE" . trip_enc("<p>a $mark b</p>", 'UTF-16LE', 'UTF-8');
        return;
    case 'x-bom16le-clean':
        header('Content-Type: text/html; charset=utf-8');
        echo "\xFF\xFE" . trip_enc('<p>nothing here</p>', 'UTF-16LE', 'UTF-8');
        return;
    case 'x-bom16be-none':
        header('Content-Type: application/json'); // PHP adds no default charset to a non-text type
        echo "\xFE\xFF" . trip_enc("{\"k\":\"$mark\"}", 'UTF-16BE', 'UTF-8');
        return;
    case 'x-bom32le-utf8':
        header('Content-Type: text/plain; charset=utf-8');
        echo "\xFF\xFE\x00\x00" . trip_enc("a $mark b", 'UTF-32LE', 'UTF-8');
        return;
    case 'x-bom32be-none':
        header('Content-Type: application/octet-stream');
        echo "\x00\x00\xFE\xFF" . trip_enc("a $mark b", 'UTF-32BE', 'UTF-8');
        return;
    // an offload header: the front server would send a file the guard never sees (what the app writes is still scanned)
    case 'x-offload-clean':
    case 'x-offload-blank':
    case 'x-offload-observe-empty':
        header($offloadHeaders[$id]);
        return;
    case 'x-offload-late':
        echo 'held ';
        header($offloadHeaders[$id]); // staged after the first write (block mode still holds the head)
        return;
    case 'x-offload-hit':
    case 'x-offload-observe-hit':
        header($offloadHeaders[$id]);
        echo "debug $mark";
        return;
    // headers staged after the first write, while block mode still holds the head (FIX-LIST-XDC 15): decide() reads them
    case 'x-late-charset':
        echo trip_enc("a $mark", 'UTF-16BE', 'UTF-8');
        header('Content-Type: text/plain; charset=utf-16be');
        return;
    case 'x-late-encoding':
        echo 'not really gzip';
        header('Content-Encoding: gzip');
        return;
    // refused at maxScan, then the download idiom removes every buffer: the sink keeps the body "Forbidden" until it goes
    case 'x-blocked-idiom':
        echo "row $mark";
        ob_flush();
        echo ' more';
        ob_end_flush();
        echo ' tail';
        return;
}
$r = $case['response'];
http_response_code($r['status']);
foreach ($r['headers'] as $k => $v) {
    header("$k: $v");
}
foreach ($r['chunks'] as $i => $c) {
    echo is_string($c) ? $c : (isset($c['hex']) ? hex2bin($c['hex']) : str_repeat('x', $c['pad']));
    if (($case['flushAfter'] ?? -1) === $i) {
        ob_flush();
    }
}
