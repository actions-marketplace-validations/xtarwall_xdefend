<?php

declare(strict_types=1);

// Latency micro-bench for the PHP guard: the per-request cost of $guard->decide($info), the one call the PSR-15,
// Symfony and Laravel middleware (and php/prepend.php) make per request. Not part of the Composer package (it lives
// outside php/). From the repo root:
//
//   php bench/latency/php_bench.php [--passes 50] [--warmup 10] [--cold 30] [--out bench/latency/results-php.json]
//
// Method: the same as bench/latency/js.mjs (read its header) and docs/LATENCY.md: the conformance corpus in file order,
// ONE long-lived guard (block, contain on, hints off, no reporter, other options default), the conformance decoys
// (blockSeconds 0), an injected clock (+60,000 ms per call), validation before and after timing, warm-up, then N passes
// timing each request with the guard and then with a no-op of the same shape (the "guard off" baseline). Each request is
// built as php/tests/ConformanceTest.php builds it (headers an array, a JSON body kept as parsed \stdClass objects); the
// info array is passed by value on both sides. Microseconds, rounded UP.
//
// ONE long-lived guard is how a PHP worker server runs (RoadRunner, FrankenPHP worker mode, Swoole, ReactPHP). Under
// PHP-FPM, mod_php or CGI the guard is built afresh for every request, so this bench ALSO times, and records apart:
// - "construction": DecoyGuard::create + XDefend::create in a warm process (rules already loaded), per request;
// - "rulesLoad": Rules::load() (rules.json read, parsed, patterns compiled) in a warm process: FPM runs it per request;
// - "coldProcess": a fresh `php` process (bench/latency/php_cold.php) that loads the autoloader and rules.json, builds
//   both guards and decides one benign request; the time from before the autoloader to after that decide. This is
//   without opcache unless your CLI enables it (recorded), so it is an upper bound for an FPM request with opcache.
error_reporting(E_ALL);
set_error_handler(static function (int $no, string $msg, string $file, int $line): bool {
    throw new \ErrorException($msg, 0, $no, $file, $line);
});
$root = dirname(__DIR__, 2);
require $root . '/php/src/autoload.php';

use XDefend\DecoyGuard;
use XDefend\Rules;
use XDefend\XDefend;

$opt = getopt('', ['passes:', 'warmup:', 'cold:', 'out:']);
$passes = (int) ($opt['passes'] ?? 50);
$warmup = (int) ($opt['warmup'] ?? 10);
$coldRuns = (int) ($opt['cold'] ?? 30);
$out = (string) ($opt['out'] ?? $root . '/bench/latency/results-php.json');

$raw = (string) file_get_contents($root . '/conformance/cases.json');
$cases = json_decode($raw, false, 10000, JSON_THROW_ON_ERROR);
$D = json_decode((string) json_encode($cases->decoys), true);
$decoyOpts = [
    'routes' => $D['routes'],
    'canaries' => array_map(static fn ($c) => ['decoyId' => $c['decoyId'], 'sha256' => $c['sha256']], $D['canaries']),
    'records' => $D['records'],
    'blockSeconds' => 0,
];
$clock = 1_700_000_000_000.0;
$now = static function () use (&$clock): float {
    $clock += 60_000.0;
    return $clock;
};
$guardOpts = ['mode' => 'block', 'contain' => true, 'hints' => false, 'decoys' => DecoyGuard::create($decoyOpts), 'now' => $now];
$guard = XDefend::create($guardOpts);

function bench_info(\stdClass $req): array
{
    $info = [];
    foreach (get_object_vars($req) as $k => $v) {
        $info[$k] = $k === 'headers' ? json_decode((string) json_encode($v), true) : $v;
    }
    return $info;
}

$reqs = [];
foreach ($cases->requests as $c) {
    $w = $c->block;
    $cls = $w->rule !== null ? 'attack' : ($w->respond !== null ? 'decoy' : 'benign');
    $reqs[] = ['info' => bench_info($c->request), 'want' => $w, 'cls' => $cls, 'id' => $c->id];
}
$n = count($reqs);

function bench_same(array $d, \stdClass $w): bool
{
    if (($d['rule'] ?? null) !== $w->rule) {
        return false;
    }
    $dr = $d['respond'] ?? null;
    if ($dr === null || $w->respond === null) {
        return $dr === null && $w->respond === null;
    }
    return ($dr['status'] ?? null) === $w->respond->status && ($dr['text'] ?? null) === $w->respond->text;
}

$validate = static function (string $when) use ($guard, $reqs): void {
    $bad = [];
    foreach ($reqs as $r) {
        $d = $guard->decide($r['info']);
        if (!bench_same($d, $r['want'])) {
            $bad[] = $r['id'] . ': got ' . json_encode(['rule' => $d['rule'] ?? null, 'status' => $d['respond']['status'] ?? null])
                . ' want ' . json_encode(['rule' => $r['want']->rule, 'status' => $r['want']->respond->status ?? null]);
        }
    }
    if ($bad) {
        fwrite(STDERR, "validation failed $when timing (" . count($bad) . "):\n" . implode("\n", array_slice($bad, 0, 20)) . "\n");
        exit(1);
    }
};

const BENCH_PASS = ['respond' => null, 'rule' => null];
function bench_off(array $info): array
{
    return BENCH_PASS;
}

$loadavg = static fn () => ($l = sys_getloadavg()) === false ? null : array_map(static fn ($x) => round($x, 2), $l);
$load0 = $loadavg();
$validate('before');
$G = array_fill(0, $n * $passes, 0.0);
$B = array_fill(0, $n * $passes, 0.0);
for ($p = 0; $p < $warmup + $passes; $p++) {
    $k0 = ($p - $warmup) * $n;
    $timed = $p >= $warmup;
    for ($i = 0; $i < $n; $i++) {
        $info = $reqs[$i]['info'];
        $t0 = hrtime(true);
        $guard->decide($info);
        $t1 = hrtime(true);
        if ($timed) {
            $G[$k0 + $i] = ($t1 - $t0) / 1000.0;
        }
    }
    for ($i = 0; $i < $n; $i++) {
        $info = $reqs[$i]['info'];
        $t0 = hrtime(true);
        bench_off($info);
        $t1 = hrtime(true);
        if ($timed) {
            $B[$k0 + $i] = ($t1 - $t0) / 1000.0;
        }
    }
}
$validate('after');

function bench_up(float $x): float
{
    return ceil($x * 10) / 10;
}

function bench_stats(array $a): array
{
    sort($a, SORT_NUMERIC);
    $c = count($a);
    $pct = static fn (float $q) => $a[max(0, (int) ceil($q * $c) - 1)];
    return ['n' => $c, 'p50' => $pct(0.5), 'p95' => $pct(0.95), 'p99' => $pct(0.99), 'max' => $a[$c - 1], 'mean' => array_sum($a) / $c];
}

function bench_rounded(array $st): array
{
    $o = [];
    foreach ($st as $k => $v) {
        $o[$k] = $k === 'n' ? $v : bench_up((float) $v);
    }
    return $o;
}

$results = [];
foreach (['all', 'benign', 'attack', 'decoy'] as $cls) {
    $gs = $bs = [];
    for ($p = 0; $p < $passes; $p++) {
        for ($i = 0; $i < $n; $i++) {
            if ($cls === 'all' || $reqs[$i]['cls'] === $cls) {
                $gs[] = $G[$p * $n + $i];
                $bs[] = $B[$p * $n + $i];
            }
        }
    }
    $g = bench_stats($gs);
    $b = bench_stats($bs);
    $added = [];
    foreach (['p50', 'p95', 'p99', 'max', 'mean'] as $k) {
        $added[$k] = bench_up($g[$k] - $b[$k]);
    }
    $results[$cls] = ['guard' => bench_rounded($g), 'baseline' => bench_rounded($b), 'added' => $added];
}
$gAll = bench_stats($G);

// per-request construction (PHP-FPM style), in this warm process: the decoy guard and the guard, as an app builds them
$cons = [];
for ($i = 0; $i < 200 + $n; $i++) {
    $t0 = hrtime(true);
    $g2 = XDefend::create(['mode' => 'block', 'contain' => true, 'hints' => false, 'decoys' => DecoyGuard::create($decoyOpts)]);
    $t1 = hrtime(true);
    if ($i >= 200) {
        $cons[] = ($t1 - $t0) / 1000.0;
    }
}
unset($g2);

// Rules::load() again (rules.json read + JSON parse + pattern compile): PHP-FPM keeps opcache's compiled code between
// requests but not static properties, so this runs on every FPM request; timed by clearing the private loaded flag
$loadedFlag = new \ReflectionProperty(Rules::class, 'loaded');
$rulesLoad = [];
for ($i = 0; $i < 20 + 200; $i++) {
    $loadedFlag->setValue(null, false);
    $t0 = hrtime(true);
    Rules::load();
    $t1 = hrtime(true);
    if ($i >= 20) {
        $rulesLoad[] = ($t1 - $t0) / 1000.0;
    }
}
$validate('after the rules reload');

// a fresh process per request: autoload + rules.json + both guards + one benign decide (bench/latency/php_cold.php)
$cold = [];
$coldScript = escapeshellarg(__DIR__ . '/php_cold.php');
$php = escapeshellarg(PHP_BINARY);
for ($i = 0; $i < $coldRuns; $i++) {
    $line = trim((string) shell_exec("$php $coldScript"));
    if (!is_numeric($line)) {
        fwrite(STDERR, "php_cold.php printed: $line\n");
        exit(1);
    }
    $cold[] = (float) $line;
}
$load1 = $loadavg();

$cpu = 'unknown';
if (PHP_OS_FAMILY === 'Darwin') {
    $cpu = trim((string) shell_exec('sysctl -n machdep.cpu.brand_string')) ?: 'unknown';
} elseif (is_readable('/proc/cpuinfo') && preg_match('/^model name\s*:\s*(.+)$/m', (string) file_get_contents('/proc/cpuinfo'), $m)) {
    $cpu = trim($m[1]);
}
$cores = PHP_OS_FAMILY === 'Darwin' ? (int) trim((string) shell_exec('sysctl -n hw.ncpu')) : (int) trim((string) shell_exec('nproc'));
$opcache = function_exists('opcache_get_status') && ini_get('opcache.enable_cli') ? 'opcache on in CLI' . (ini_get('opcache.jit') ? ' (jit ' . ini_get('opcache.jit') . ')' : '') : 'opcache off in CLI';
$cs = bench_rounded(bench_stats($cons));
$co = bench_rounded(bench_stats($cold));
$rl = bench_rounded(bench_stats($rulesLoad));

$res = [
    'format' => 'xdefend-latency', 'formatVersion' => 1, 'runtime' => 'php',
    'runtimeVersion' => 'PHP ' . PHP_VERSION . ' ' . (PHP_ZTS ? 'ZTS' : 'NTS') . ', ' . $opcache,
    'guardVersion' => 'rules ' . Rules::$SPEC['xdefendVersion'] . ' (php/ has no package version: Packagist versions come from git tags)',
    'call' => '$guard->decide($info)',
    'where' => getenv('GITHUB_ACTIONS') ? 'GitHub-hosted runner (' . getenv('RUNNER_OS') . ', ' . getenv('RUNNER_ARCH') . ')' : 'local machine',
    'generatedAt' => gmdate('Y-m-d\TH:i:s') . sprintf('.%03dZ', (int) (fmod(microtime(true), 1) * 1000)),
    'machine' => ['os' => PHP_OS . ' ' . php_uname('r'), 'arch' => php_uname('m'), 'cpu' => $cpu, 'cores' => $cores],
    'loadAverage' => ['before' => $load0, 'after' => $load1],
    'corpus' => ['file' => 'conformance/cases.json', 'sha256' => hash('sha256', $raw), 'requests' => $n,
        'classes' => array_map(static fn ($c) => count(array_filter($reqs, static fn ($r) => $r['cls'] === $c)), ['benign' => 'benign', 'attack' => 'attack', 'decoy' => 'decoy'])],
    'options' => ['mode' => 'block', 'contain' => true, 'hints' => false, 'reporter' => 'none (console off)', 'decoys' => 'conformance decoys, blockSeconds 0',
        'clock' => 'injected, +60000 ms per decide call', 'other' => 'defaults'],
    'method' => ['warmupPasses' => $warmup, 'timedPasses' => $passes, 'timedCallsPerSide' => $n * $passes, 'timer' => 'hrtime(true)',
        'percentile' => 'nearest rank', 'rounding' => 'up to 0.1 us', 'added' => 'guard minus baseline at each percentile',
        'server' => 'one long-lived guard, as a PHP worker server (RoadRunner, FrankenPHP worker mode, Swoole) keeps it'],
    'validation' => ['checked' => $n * 2, 'mismatches' => 0],
    'unit' => 'microseconds',
    'results' => $results,
    'requestsPerSecondOneCore' => (int) floor(1e6 / $gAll['mean']),
    'perRequestGuard' => [
        'note' => 'PHP-FPM, mod_php and CGI build the guard for every request: add one of these to the decide figure',
        'construction' => $cs + ['what' => 'DecoyGuard::create + XDefend::create in a warm process (rules.json already loaded), after 200 warm-up builds'],
        'rulesLoad' => $rl + ['what' => 'Rules::load(): rules.json read, parsed and its patterns compiled, in a warm process (PHP-FPM runs it per request: statics do not survive a request, opcache or not)'],
        'coldProcess' => $co + ['what' => 'a fresh php process: autoloader + rules.json + both guards + one benign decide (php_cold.php), ' . $opcache],
    ],
];
file_put_contents($out, json_encode($res, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_PRESERVE_ZERO_FRACTION) . "\n");
$a = $results['all']['added'];
$bn = $results['benign']['added'];
printf("php: all p50 +%s us, p99 +%s us | benign p50 +%s us, p99 +%s us | %d req/s one core | construction p50 %s us | rules load p50 %s us | cold process p50 %s us | load %s -> %s | %s\n",
    $a['p50'], $a['p99'], $bn['p50'], $bn['p99'], $res['requestsPerSecondOneCore'], $cs['p50'], $rl['p50'], $co['p50'], $load0[0] ?? '?', $load1[0] ?? '?', $out);
