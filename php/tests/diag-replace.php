<?php

declare(strict_types=1);

// TEMPORARY (XD029P diagnosis, removed before the PR lands): times each phase of SharedState::replace() on this
// runner's temp folder, rename over an existing file vs onto a new name, and an uncontended flock.
$base = $argv[1] ?? sys_get_temp_dir();
$d = $base . '/xd029p-diag-' . bin2hex(random_bytes(4));
mkdir($d, 0700, true);
echo "dir $d\n";
echo shell_exec('findmnt -T ' . escapeshellarg($d) . ' 2>&1; uname -r; nproc') ?? '';
$data = str_repeat('x', 22000);
$q = static function (array $xs): string {
    sort($xs);
    $n = count($xs);
    return sprintf('p10 %.3f  med %.3f  p90 %.3f  max %.3f ms', $xs[intdiv($n, 10)], $xs[intdiv($n, 2)], $xs[intdiv($n * 9, 10)], $xs[$n - 1]);
};
foreach (['over-existing', 'new-name', 'over-existing+sleep'] as $mode) {
    $ph = ['fopen' => [], 'fwrite' => [], 'fflush' => [], 'fstat' => [], 'fclose' => [], 'rename' => [], 'total' => []];
    $target = $d . '/rec-' . $mode;
    file_put_contents($target, $data);
    for ($i = 0; $i < 41; $i++) {
        if ($mode === 'over-existing+sleep') {
            usleep(20000);
        }
        $T = hrtime(true);
        $tmp = $d . '/tmp-' . bin2hex(random_bytes(8));
        $t = hrtime(true);
        $h = fopen($tmp, 'xb');
        $ph['fopen'][] = (hrtime(true) - $t) / 1e6;
        $t = hrtime(true);
        fwrite($h, $data);
        $ph['fwrite'][] = (hrtime(true) - $t) / 1e6;
        $t = hrtime(true);
        fflush($h);
        $ph['fflush'][] = (hrtime(true) - $t) / 1e6;
        $t = hrtime(true);
        fstat($h);
        $ph['fstat'][] = (hrtime(true) - $t) / 1e6;
        $t = hrtime(true);
        fclose($h);
        $ph['fclose'][] = (hrtime(true) - $t) / 1e6;
        $t = hrtime(true);
        rename($tmp, $mode === 'new-name' ? $target . '-' . $i : $target);
        $ph['rename'][] = (hrtime(true) - $t) / 1e6;
        $ph['total'][] = (hrtime(true) - $T) / 1e6;
    }
    echo "== $mode\n";
    foreach ($ph as $k => $xs) {
        printf("  %-7s %s\n", $k, $q($xs));
    }
}
$lk = $d . '/l.lock';
$fl = [];
$fails = 0;
for ($i = 0; $i < 41; $i++) {
    $t = hrtime(true);
    $h = fopen($lk, 'c+');
    $ok = flock($h, LOCK_EX | LOCK_NB);
    $fl[] = (hrtime(true) - $t) / 1e6;
    $fails += $ok ? 0 : 1;
    flock($h, LOCK_UN);
    fclose($h);
}
echo "== fopen + flock EX|NB uncontended (fresh handle each time; $fails failed)\n  " . $q($fl) . "\n";
$us = [];
for ($i = 0; $i < 41; $i++) {
    $t = hrtime(true);
    usleep(20);
    $us[] = (hrtime(true) - $t) / 1e6;
}
echo "== usleep(20)\n  " . $q($us) . "\n";
// the real library: a full record, update() that only locks + reads (null) vs one that rewrites it (replace())
require __DIR__ . '/../src/autoload.php';
echo 'PHP ' . PHP_VERSION . ' apcu ' . (phpversion('apcu') ?: '-') . "\n";
$sd = $d . '/store';
$st = XDefend\SharedState::fromOption(['dir' => $sd, 'namespace' => 'diag', 'backend' => 'file']);
$cap = XDefend\SharedState::RECORD_CAP;
$now = microtime(true) * 1000;
$far = $now + 300000;
$r16 = static fn () => bin2hex(random_bytes(16));
for ($r = 0; $r < 8; $r++) {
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
echo 'record file bytes: ' . implode(' ', array_map('filesize', glob($sd . '/*-r-0[01].json') ?: [])) . "\n";
foreach (['null' => false, 'rewrite' => true] as $k => $w) {
    $xs = [];
    for ($i = 0; $i < 41; $i++) {
        $rid = sprintf('%02x', $i % 8);
        $t = hrtime(true);
        $st->update($rid, static fn (?array $tb) => $w ? $tb : null, XDefend\SharedState::DECOY_LOCK_BUDGET_NS);
        $xs[] = (hrtime(true) - $t) / 1e6;
    }
    echo "== SharedState::update() $k\n  " . $q($xs) . "\n";
}
exec('rm -rf ' . escapeshellarg($d));
