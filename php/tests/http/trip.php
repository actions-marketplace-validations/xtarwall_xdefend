<?php

// php -S router for the response-tripwire vectors (conformance/tripwire-cases.json): the X-Case request header names
// the case (the test's own bytes; never a real app's), whose mode and option build the guard; the app then sets the
// case's status and headers and echoes its chunks (ob_flush() after `flushAfter`). Events go to XDEFEND_TRIP_EVENTS.
// Extra x-* cases cover what the shared vectors cannot: ob_clean, a UTF-16 body, an uncaught error's message, an app
// that removes the guard's buffer (ob_end_clean / ob_end_flush / the download idiom), a shutdown function's output.
require __DIR__ . '/../../src/autoload.php';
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
];
$case = $extra[$id] ?? null;
if ($case === null) {
    foreach (json_decode((string) file_get_contents(getenv('XDEFEND_TRIP_CASES')), true)['responses'] as $c) {
        if ($c['id'] === $id) {
            $case = $c;
        }
    }
}
$opts = ['mode' => $case['mode'], 'hints' => false, 'onEvent' => static function (array $e) use ($file): void {
    file_put_contents($file, json_encode($e) . "\n", FILE_APPEND);
}];
if ($case['tripwire'] !== null) {
    $opts['responseTripwire'] = $case['tripwire'];
}
\XDefend\Globals::guard($opts);
switch ($id) {
    case 'x-clean':
        echo "leak $mark";
        ob_clean();
        echo 'clean';
        return;
    case 'x-utf16':
    case 'x-utf16-observe':
        header('Content-Type: text/plain; charset=utf-16le');
        echo mb_convert_encoding("a $mark b", 'UTF-16LE', 'UTF-8');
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
            'ae' => $_SERVER['HTTP_ACCEPT_ENCODING'] ?? null, 'ac' => $_SERVER['HTTP_ACCEPT_CHARSET'] ?? null]);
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
