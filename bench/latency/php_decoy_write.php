<?php

declare(strict_types=1);

// Request-path latency of a PHP decoy hit and a clean request with the FILE shared-state backend (0.1.10 items 7 + 14):
// every record full (as php/tests/SharedStateTest.php "hostile timing"), then N fresh guards (one per request, as under
// PHP-FPM) each deciding one clean request and one decoy hit that really writes a block. Prints median / p95 / p99 / max
// in milliseconds and the device the store folder sits on (XD029P: the stall is ext4 on NVMe runners).
//
//   php bench/latency/php_decoy_write.php [--src php/src] [--n 400] [--dir /path/on/the/disk/to/test]
//
// --src lets CI time the base branch's php/src and this branch's on the SAME runner (.github/workflows/latency-bench.yml).
// Not part of the Composer package; never gates on the numbers.
error_reporting(E_ALL);
set_error_handler(static function (int $no, string $msg, string $file, int $line): bool {
    throw new \ErrorException($msg, 0, $no, $file, $line);
});
$opt = getopt('', ['src:', 'n:', 'dir:', 'label:']);
$src = rtrim((string) ($opt['src'] ?? dirname(__DIR__, 2) . '/php/src'), '/');
$n = max(21, (int) ($opt['n'] ?? 400));
$base = (string) ($opt['dir'] ?? sys_get_temp_dir());
require $src . '/autoload.php';

$dir = $base . '/xdefend-bench-' . bin2hex(random_bytes(6));
$errs = [];
$mk = static function () use ($dir, &$errs): XDefend\XDefend {
    return XDefend\XDefend::create(['mode' => 'block', 'hints' => false,
        'decoys' => ['routes' => [['decoyId' => 'd1', 'path' => '/admin-old']]],
        'sharedState' => ['dir' => $dir, 'namespace' => 'bench'],
        'onError' => static function (\Throwable $e) use (&$errs): void {
            $errs[] = $e->getMessage();
        }]);
};
$req = static fn (string $url, string $ip): array => ['method' => 'GET', 'url' => $url, 'ip' => $ip, 'headers' => []];
$mk()->decide($req('/', '198.51.100.1'));
$st = XDefend\SharedState::fromOption(['dir' => $dir, 'namespace' => 'bench']);
$now = microtime(true) * 1000;
$far = $now + 300000;
$cap = XDefend\SharedState::RECORD_CAP;
$r16 = static fn () => bin2hex(random_bytes(16));
for ($r = 0; $r < XDefend\SharedState::RECORDS; $r++) {
    $st->update(sprintf('%02x', $r), static function () use ($cap, $far, $now, $r16): array {
        $b = $h = $c = [];
        for ($i = 0; $i < $cap; $i++) {
            $f = $i < XDefend\SharedState::FAMILY_CAP ? '6.' : '4.';
            [$n1, $n2] = [$f . $r16(), $f . $r16()];
            if ($i < $cap - 5) {
                $b[$r16()] = [$far, $n1, $n2];
            }
            $h[$r16()] = [$far, $n1, $n2];
            $c[$r16()] = [$now, 1.0, 1.0, [$n1, $n2]];
        }
        return ['b' => $b, 'h' => $h, 'c' => $c, 'x' => 3600];
    });
}
$clean = $decoy = [];
$mk()->decide($req('/', '45.250.1.7'));
$mk()->decide($req('/admin-old', '45.250.1.8'));
for ($i = 0; $i < $n; $i++) {
    // a fresh public address in its own /16 each time, so every decoy hit adds (and writes) a block (5 free IPv4 slots
    // per record: ~1,280 writes before hits are refused at the cap, which then write nothing)
    $a = sprintf('45.%d.%d', 1 + $i % 249, 1 + intdiv($i, 249) % 250);
    $g = $mk();
    $t0 = hrtime(true);
    $g->decide($req('/', $a . '.1'));
    $clean[] = (hrtime(true) - $t0) / 1e6;
    $g = $mk();
    $t0 = hrtime(true);
    $g->decide($req('/admin-old', $a . '.2'));
    $decoy[] = (hrtime(true) - $t0) / 1e6;
}
$q = static function (array $xs, float $p): float {
    sort($xs);
    return $xs[min(count($xs) - 1, (int) floor($p * (count($xs) - 1)))];
};
$line = static fn (string $what, array $xs): string => sprintf('%-6s median %.3f  p95 %.3f  p99 %.3f  max %.3f ms', $what,
    $q($xs, 0.5), $q($xs, 0.95), $q($xs, 0.99), max($xs));
$dev = trim((string) @shell_exec('df -P ' . escapeshellarg($base) . ' 2>/dev/null | tail -1 | cut -d" " -f1'));
echo sprintf("php %s, %s, store on %s (%s), n=%d\n", PHP_VERSION, $opt['label'] ?? $src, $base, $dev !== '' ? $dev : '?', $n);
echo $line('clean', $clean), "\n", $line('decoy', $decoy), "\n";
if ($errs) {
    echo 'onError: ', implode(' | ', array_unique($errs)), "\n";
}
exec('rm -rf ' . escapeshellarg($dir));
