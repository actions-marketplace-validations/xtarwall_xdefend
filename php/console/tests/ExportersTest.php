<?php

declare(strict_types=1);

use XDefend\Console\Exporters;

/**
 * The OTLP/HTTP logs and syslog RFC 5424 exporters (the PHP port of console/exporters.js): local fake endpoints only.
 * XDEFEND_REQUIRE_EXPORTER_EXT=1 (CI, extensions loaded): a test that needs ext-curl, ext-openssl or node fails instead
 * of skipping. XDEFEND_EXPORTER_BARE=1 (CI, php -n): at least one REAL refusal (extension absent) must be proven.
 */
final class XE
{
    public const EV = ['type' => 'response', 'action' => 'identity_quarantine', 'method' => 'GET', 'path' => '/admin', 'ip' => '203.0.113.9',
        'userAgent' => 'SECRET-UA', 'timestamp' => 1767000000000, 'expires' => 1767000600000, 'identity' => ['kind' => 'session', 'hash' => 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa']];
    public static array $errors = [];
    private static ?array $certs = null;
    private static array $procs = [];

    public static function u(string $hex): string
    {
        return hex2bin($hex);
    }

    public static function bom(): string
    {
        return self::u('efbbbf');
    }

    /** true when the real extensions (and tools) are here; otherwise skip, or fail under XDEFEND_REQUIRE_EXPORTER_EXT=1 */
    public static function needs(string ...$what): bool
    {
        Exporters::$probe = null;
        $missing = [];
        foreach ($what as $w) {
            $ok = $w === 'node' ? self::node() !== null : Exporters::hasExt($w);
            if (!$ok) {
                $missing[] = $w;
            }
        }
        if (!$missing) {
            return true;
        }
        if (getenv('XDEFEND_REQUIRE_EXPORTER_EXT') === '1') {
            throw new \RuntimeException('XDEFEND_REQUIRE_EXPORTER_EXT=1 but missing: ' . implode(', ', $missing));
        }
        echo '     skipped (missing: ' . implode(', ', $missing) . ")\n";
        return false;
    }

    public static function node(): ?string
    {
        foreach (explode(PATH_SEPARATOR, (string) getenv('PATH')) as $d) {
            if ($d !== '' && is_executable($d . '/node')) {
                return $d . '/node';
            }
        }
        return null;
    }

    public static function onError(): \Closure
    {
        self::$errors = [];
        return static function (\Throwable $e): void {
            self::$errors[] = $e->getMessage();
        };
    }

    /** an in-process loopback listener: the kernel takes the connection; we accept (or never accept) later */
    public static function listen(): array
    {
        $s = stream_socket_server('tcp://127.0.0.1:0', $en, $es);
        return [$s, (int) substr(strrchr(stream_socket_get_name($s, false), ':'), 1)];
    }

    /** accept one connection already made and read it to EOF; null when none is waiting */
    public static function take($srv, float $wait = 1.0): ?string
    {
        $c = @stream_socket_accept($srv, $wait);
        if (!$c) {
            return null;
        }
        stream_set_timeout($c, 3);
        $d = (string) stream_get_contents($c);
        fclose($c);
        return $d;
    }

    /** RFC 5425 octet-counted frames */
    public static function frames(string $d): array
    {
        $out = [];
        while ($d !== '') {
            $sp = strpos($d, ' ');
            T::ok($sp !== false && preg_match('/^\d+$/D', substr($d, 0, $sp)) === 1, 'octet count before each message');
            $n = (int) substr($d, 0, $sp);
            $out[] = substr($d, $sp + 1, $n);
            T::eq($n, strlen(end($out)), 'octet count is the message length in bytes');
            $d = (string) substr($d, $sp + 1 + $n);
        }
        return $out;
    }

    /** a private CA, a serverAuth leaf and a clientAuth-only leaf (both for localhost + 127.0.0.1), made now, never committed */
    public static function certs(): array
    {
        if (self::$certs !== null) {
            return self::$certs;
        }
        $dir = sys_get_temp_dir() . '/xde-' . bin2hex(random_bytes(4));
        mkdir($dir, 0700);
        $cnf = $dir . '/x.cnf';
        file_put_contents($cnf, "[req]\ndefault_bits = 2048\ndistinguished_name = dn\n[dn]\n[ca]\nbasicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign,cRLSign\nsubjectKeyIdentifier = hash\n"
            . "[srv]\nbasicConstraints = CA:FALSE\nkeyUsage = critical,digitalSignature,keyEncipherment\nextendedKeyUsage = serverAuth\nsubjectAltName = DNS:localhost,IP:127.0.0.1\n"
            . "[cli]\nbasicConstraints = CA:FALSE\nkeyUsage = critical,digitalSignature,keyEncipherment\nextendedKeyUsage = clientAuth\nsubjectAltName = DNS:localhost,IP:127.0.0.1\n");
        $mk = static function (string $cn, string $ext, $caCert, $caKey, int $serial) use ($cnf): array {
            $k = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1', 'private_key_bits' => 2048, 'config' => $cnf] /* PHP 8.2 checks the bits even for EC */);
            $csr = openssl_csr_new(['commonName' => $cn], $k, ['config' => $cnf, 'digest_alg' => 'sha256']);
            $c = openssl_csr_sign($csr, $caCert, $caKey ?? $k, 2, ['config' => $cnf, 'digest_alg' => 'sha256', 'x509_extensions' => $ext], $serial);
            openssl_x509_export($c, $pem);
            openssl_pkey_export($k, $kp, null, ['config' => $cnf]);
            return [$pem, $kp, $c, $k];
        };
        [$caPem, , $caC, $caK] = $mk('xdefend test CA', 'ca', null, null, 1);
        $out = ['dir' => $dir, 'ca' => $dir . '/ca.pem'];
        file_put_contents($out['ca'], $caPem);
        foreach (['srv' => 2, 'cli' => 3] as $n => $serial) {
            [$pem, $kp] = $mk('localhost', $n, $caC, $caK, $serial);
            file_put_contents($out[$n] = $dir . "/$n.pem", $pem);
            file_put_contents($out[$n . 'Key'] = $dir . "/$n.key", $kp);
        }
        register_shutdown_function(static function () use ($dir): void {
            array_map('unlink', glob($dir . '/*') ?: []);
            @rmdir($dir);
        });
        return self::$certs = $out;
    }

    /** a TLS fake collector in its own process (tests/exporter-server.php); returns [port, log file] */
    public static function tlsServer(string $mode, string $leaf): array
    {
        $c = self::certs();
        [$s, $port] = self::listen();
        fclose($s);
        $log = $c['dir'] . '/log-' . $mode . '-' . $leaf . '-' . $port;
        touch($log);
        $p = proc_open([PHP_BINARY, __DIR__ . '/exporter-server.php', $mode, $c[$leaf], $c[$leaf . 'Key'], $log, (string) $port],
            [['file', '/dev/null', 'r'], ['file', '/dev/null', 'w'], ['file', '/dev/null', 'w']], $pipes);
        self::$procs[] = $p;
        if (count(self::$procs) === 1) {
            register_shutdown_function(static function (): void {
                foreach (self::$procs as $q) {
                    @proc_terminate($q, 9);
                }
            });
        }
        $up = false;
        for ($i = 0; $i < 100 && !$up; $i++) {
            $t = @stream_socket_client('tcp://127.0.0.1:' . $port, $en, $es, 0.2);
            if ($t) {
                fclose($t);
                $up = true;
            } else {
                usleep(50000);
            }
        }
        T::ok($up, "the TLS fake collector ($mode, $leaf) is listening, so a refusal below is TLS, not a dead port");
        return [$port, $log];
    }

    public static function waitFor(string $file, int $bytes, float $s = 4.0): string
    {
        $end = microtime(true) + $s;
        do {
            clearstatcache();
            $d = (string) file_get_contents($file);
            if (strlen($d) >= $bytes) {
                return $d;
            }
            usleep(50000);
        } while (microtime(true) < $end);
        return $d;
    }
}

// the collector-down state goes to a fresh folder per run: never APCu, never a stale file from an earlier run on a reused port
Exporters::$stateDir = sys_get_temp_dir() . '/xde-state-' . bin2hex(random_bytes(4));
mkdir(Exporters::$stateDir, 0700);
register_shutdown_function(static function (): void {
    array_map('unlink', glob(Exporters::$stateDir . '/*') ?: []);
    @rmdir(Exporters::$stateDir);
});

T::test('console exporters: syslog bytes are the JavaScript golden (the 4 Go assertions, surrogate cut, emoji SD name, numbers, invalid byte)', static function (): void {
    $h = str_repeat('a', 64);
    $m = Exporters::formatSyslog(['ts' => 1767000000000, 'sev' => 'high', 'msg' => "line\nbreak", 'fields' => ['type' => 'response', 'path' => '/a"b]c\\', 'identity.hash' => $h]],
        ['hostname' => 'web-1', 'procId' => '42']);
    T::eq('<107>1 2025-12-29T09:20:00.000Z web-1 xdefend 42 response [xdefend@32473 type="response" path="/a\\"b\\]c\\\\" identity.hash="' . $h . '"] ' . XE::bom() . 'linebreak', $m);
    T::eq('<109>1 1970-01-01T00:00:00.000Z - xdefend - event - ' . XE::bom() . 'abc',
        Exporters::formatSyslog(['ts' => 0, 'sev' => 'nope', 'msg' => 'a' . XE::u('e280ae') . 'b' . XE::u('c285') . 'c', 'fields' => []]));
    T::ok(str_contains(Exporters::formatSyslog(['ts' => 0, 'sev' => 'low', 'msg' => '', 'fields' => ['a=b c]"' => 'x', 'n' => 1.5, 'z' => 0.0, 'skip' => [1]]]),
        '[xdefend@32473 a_b_c__="x" n="1.5" z="0"]'), 'SD names, numbers, objects skipped');
    T::eq(str_repeat('a', 2047) . XE::u('efbfbd'), Exporters::inert(str_repeat('a', 2047) . XE::u('f09f9880'), 2048), 'a cut through a surrogate pair is U+FFFD');
    T::ok(str_contains(Exporters::formatSyslog(['ts' => 0, 'sev' => 'low', 'msg' => '', 'fields' => [XE::u('f09f9880') . 'k' => 'v', 't' => true]]), '[xdefend@32473 __k="v" t="true"]'), 'emoji SD name is two units, true is "true"');
    T::eq('a' . XE::u('efbfbd') . 'b', Exporters::inert('a' . XE::u('ff') . 'b', 10), 'an invalid UTF-8 byte is U+FFFD');
    T::eq('a' . XE::u('e281a5') . 'b', Exporters::inert('a' . XE::u('e281a5') . XE::u('e281a6') . 'b', 10), 'U+2065 kept, U+2066 dropped');
    foreach (['1.5' => 1.5, '0.1' => 0.1, '1e+21' => 1e21, '1e-7' => 1e-7, '0.000001' => 0.000001, '123.456' => 123.456, '-2.5e-10' => -2.5e-10, '5e-324' => 5e-324, '100' => 100.0, '1.7976931348623157e+308' => PHP_FLOAT_MAX] as $want => $v) {
        T::eq((string) $want, Exporters::num($v), "JS number $want");
    }
    T::ok(str_starts_with(Exporters::formatSyslog(['ts' => -1, 'sev' => 'low', 'msg' => '', 'fields' => []]), '<109>1 1969-12-31T23:59:59.999Z '), 'negative time');
});

T::test('console exporters: syslog bytes match console/exporters.js run by node, byte for byte', static function (): void {
    if (!XE::needs('node')) {
        return;
    }
    $recs = [
        ['ts' => 1767000000000, 'sev' => 'critical', 'msg' => 'x' . XE::u('e2808e') . 'y' . XE::u('c29f') . XE::u('f09f9880') . 'z', 'fields' => ['type' => 'decoy_hit', 'path' => '/p?q="1"]\\', 'n' => -0.5, 'b' => false]],
        ['ts' => 253402300800000, 'sev' => 'info', 'msg' => str_repeat('b', 2047) . XE::u('f09f9880') . 'tail', 'fields' => ['b' => 1, '10' => 2, '2' => 3, XE::u('c3a9') . 'k' . XE::u('f09f9880') => XE::u('e2808f') . 'v']],
        ['ts' => -62198755200000, 'sev' => 'medium', 'msg' => '', 'fields' => ['type' => 'a b' . XE::u('c3a9'), str_repeat('k', 40) => str_repeat('v', 600) . ']']],
    ];
    $fmt = ['hostname' => 'h' . XE::u('c3a9') . 'st name', 'appName' => 'app', 'procId' => '77', 'facility' => 4];
    $js = 'import { formatSyslog } from ' . json_encode('file://' . realpath(__DIR__ . '/../../../console/exporters.js')) . ';'
        . 'let s="";process.stdin.on("data",(c)=>s+=c).on("end",()=>{const j=JSON.parse(s);'
        . 'process.stdout.write(j.recs.map((r)=>Buffer.from(formatSyslog(r,j.fmt),"utf8").toString("hex")).join("\n"));});';
    $p = proc_open([XE::node(), '--input-type=module', '-e', $js], [['pipe', 'r'], ['pipe', 'w'], ['file', '/dev/null', 'w']], $pipes);
    fwrite($pipes[0], json_encode(['recs' => $recs, 'fmt' => $fmt], JSON_UNESCAPED_UNICODE | JSON_PRESERVE_ZERO_FRACTION));
    fclose($pipes[0]);
    $out = explode("\n", trim((string) stream_get_contents($pipes[1])));
    proc_close($p);
    T::eq(count($recs), count($out), 'node answered for every record');
    foreach ($recs as $i => $r) {
        $r = json_decode(json_encode($r, JSON_PRESERVE_ZERO_FRACTION), true); // the same key typing as the JSON node read
        T::eq($out[$i], bin2hex(Exporters::formatSyslog($r, $fmt)), "record $i: same bytes as JavaScript");
    }
});

T::test('console exporters: refuse to construct without the extension (probe), for real where it is missing, and bad options', static function (): void {
    try {
        Exporters::$probe = static fn (string $e): bool => false;
        foreach ([static fn () => Exporters::otlp(['endpoint' => 'https://collector.example/v1/logs']), static fn () => Exporters::syslog(['host' => 'siem.example'])] as $i => $mk) {
            try {
                $mk();
                T::ok(false, "construct $i without the extension");
            } catch (\RuntimeException $e) {
                T::ok(str_contains($e->getMessage(), $i === 0 ? 'needs ext-curl' : 'needs ext-openssl') && str_contains($e->getMessage(), 'refusing'), $e->getMessage());
            }
        }
        Exporters::syslog(['host' => '127.0.0.1', 'tls' => false])->close(); // plain TCP to loopback needs no extension
    } finally {
        Exporters::$probe = null;
    }
    $proven = [];
    if (!function_exists('curl_init')) {
        try {
            Exporters::otlp(['endpoint' => 'https://collector.example/v1/logs']);
            T::ok(false, 'otlp built without ext-curl');
        } catch (\RuntimeException $e) {
            $proven[] = 'curl';
        }
    }
    if (!extension_loaded('openssl')) {
        try {
            Exporters::syslog(['host' => 'siem.example']);
            T::ok(false, 'syslog TLS built without ext-openssl');
        } catch (\RuntimeException $e) {
            $proven[] = 'openssl';
        }
    }
    echo '     real refusal proven for: ' . ($proven ? implode(', ', $proven) : 'none (both extensions loaded here)') . "\n";
    if (getenv('XDEFEND_EXPORTER_BARE') === '1') {
        T::ok(count($proven) >= 1, 'XDEFEND_EXPORTER_BARE=1: at least one real refusal proven');
    }
    Exporters::$probe = static fn (string $e): bool => true;
    try {
        foreach (['http://collector.example/v1/logs', 'http://localhost.evil.com/v1/logs', 'https://u:p@collector.example/v1/logs', 'not a url', 'ftp://127.0.0.1/x',
            'http://127.0.0.1:80\\@evil.com/', 'http://evil.com#@127.0.0.1/', 'https://c.example/a b'] as $bad) {
            try {
                Exporters::otlp(['endpoint' => $bad]);
                T::ok(false, "accepted $bad");
            } catch (\InvalidArgumentException $e) {
                T::ok(str_contains($e->getMessage(), 'otlp exporter'), $bad);
            }
        }
        foreach ([['endpoint' => 'https://c.example/v1/logs', 'headers' => ['x-k' => "a\r\nInjected: 1"]], ['endpoint' => 'https://c.example/v1/logs', 'caFile' => '/nonexistent.pem']] as $o) {
            try {
                Exporters::otlp($o);
                T::ok(false, 'accepted a bad header or caFile');
            } catch (\InvalidArgumentException $e) {
                T::ok(!str_contains($e->getMessage(), 'Injected'), 'the header value is never echoed');
            }
        }
        foreach ([['host' => 'siem.example', 'tls' => false], ['host' => 'siem.example', 'rejectUnauthorized' => false], ['host' => 'siem.example', 'ca' => 'PEM'], ['host' => 'a b']] as $o) {
            try {
                Exporters::syslog($o);
                T::ok(false, 'accepted ' . json_encode($o));
            } catch (\InvalidArgumentException $e) {
                T::ok(str_contains($e->getMessage(), 'syslog exporter'), $e->getMessage());
            }
        }
        Exporters::otlp(['endpoint' => 'http://LOCALHOST:4318/v1/logs'])->close();
    } finally {
        Exporters::$probe = null;
    }
});

T::test('console exporters: syslog plain TCP to loopback: RFC 5425 framing, procId at send time, allow-listed fields, one connection per flush', static function (): void {
    [$srv, $port] = XE::listen();
    $x = Exporters::syslog(['host' => '127.0.0.1', 'port' => $port, 'tls' => false, 'batchSize' => 2, 'hostname' => 'web-1', 'onError' => XE::onError()]);
    T::ok(XE::take($srv, 0.0) === null, 'nothing connects before a flush');
    for ($i = 0; $i < 3; $i++) {
        T::ok($x->push(XE::EV));
    }
    T::ok(XE::take($srv, 0.0) === null, 'push never sends');
    $x->flush();
    $f = XE::frames((string) XE::take($srv));
    T::eq(3, count($f), 'both batches over the one connection of this flush');
    T::ok(str_starts_with($f[0], '<107>1 2025-12-29T09:20:00.000Z web-1 xdefend ' . getmypid() . ' response [xdefend@32473 type="response" action="identity_quarantine" method="GET" path="/admin" ip="203.0.113.9" timestamp="1767000000000" expires="1767000600000" identity.hash="'), $f[0]);
    T::ok(str_ends_with($f[0], XE::bom() . 'response identity_quarantine GET /admin'), 'the describe line');
    T::ok(!str_contains(implode('', $f), 'SECRET'), 'no user agent');
    T::ok($x->push(['type' => 'x', 'path' => '/a;jsessionid=S1', 'reportPath' => '/a', 'timestamp' => 9e99]));
    $x->flush();
    $g = XE::frames((string) XE::take($srv));
    T::eq(1, count($g), 'a second flush, a second connection');
    T::ok(str_contains($g[0], 'path="/a"') && !str_contains($g[0], 'jsessionid'), 'formatters see reportPath');
    T::ok(!str_contains($g[0], ' 1970-') && preg_match('/^<109>1 \d{4}-/', $g[0]) === 1, 'an out-of-range time is the push time');
    T::eq(['queued' => 0, 'sent' => 4, 'dropped' => 0, 'failed' => 0], $x->stats());
    T::eq([], XE::$errors);
    $x->close();
    T::ok(!$x->push(XE::EV), 'closed: push is false');
    fclose($srv);
});

T::test('console exporters: bounded queue drops (told once a second), formatter throw drops, close drops what the deadline left', static function (): void {
    [$srv, $port] = XE::listen();
    $x = Exporters::syslog(['host' => '127.0.0.1', 'port' => $port, 'tls' => false, 'maxQueue' => 2, 'onError' => XE::onError()]);
    T::ok($x->push(XE::EV) && $x->push(XE::EV));
    T::ok(!$x->push(XE::EV) && !$x->push(XE::EV), 'full');
    T::eq(1, count(XE::$errors), 'told once');
    T::ok(str_contains(XE::$errors[0], 'queue full (2)'));
    T::eq(['queued' => 2, 'sent' => 0, 'dropped' => 2, 'failed' => 0], $x->stats());
    $y = Exporters::syslog(['host' => '127.0.0.1', 'port' => $port, 'tls' => false, 'onError' => XE::onError(), 'fields' => static function (array $e): array {
        throw new \LogicException('SECRET formatter detail');
    }]);
    T::ok(!$y->push(XE::EV), 'formatter threw: dropped');
    T::ok(str_contains(XE::$errors[0], 'formatter threw') && !str_contains(XE::$errors[0], 'SECRET'));
    fclose($srv); // nothing listens now: the close fails fast, drops the batch and says so with the host only
    $x->close();
    T::eq(['queued' => 0, 'sent' => 0, 'dropped' => 2, 'failed' => 2], $x->stats());
});

T::test('console exporters: after a fork the child drops the inherited queue and sends only its own events (pid seam)', static function (): void {
    [$srv, $port] = XE::listen();
    $pid = 100;
    $x = Exporters::syslog(['host' => '127.0.0.1', 'port' => $port, 'tls' => false, 'getPid' => static function () use (&$pid): int {
        return $pid;
    }]);
    T::ok($x->push(['type' => 'parent-event']));
    $pid = 101; // the child
    T::ok($x->push(['type' => 'child-event']));
    $x->flush();
    $f = XE::frames((string) XE::take($srv));
    T::eq(1, count($f), 'only the child event');
    T::ok(str_contains($f[0], 'child-event') && !str_contains(implode('', $f), 'parent-event'));
    T::ok($x->push(['type' => 'second-parent-event']));
    $pid = 102; // another child that queued nothing: the inherited shutdown flush sends nothing
    $x->shutdown();
    T::ok(XE::take($srv, 0.3) === null, 'no connection from the child shutdown');
    fclose($srv);
});

T::test('console exporters: syslog one total deadline: a collector that stops reading (ASCII and non-ASCII fields: formatting is inside the deadline)', static function (): void {
  foreach (['v', XE::u('c3a9')] as $ch) {
    [$srv, $port] = XE::listen(); // never accepted: the kernel buffers fill, then writes stall
    $big = [];
    for ($i = 0; $i < 100; $i++) {
        $big['f' . $i] = str_repeat($ch, 512);
    }
    $x = Exporters::syslog(['host' => '127.0.0.1', 'port' => $port, 'tls' => false, 'batchSize' => 1000, 'timeoutMs' => 500, 'onError' => XE::onError(),
        'fields' => static fn (array $e): array => $big]);
    for ($i = 0; $i < 400; $i++) {
        $x->push(XE::EV);
    }
    $t0 = microtime(true);
    $x->flush();
    $took = microtime(true) - $t0;
    T::ok($took < 2.0, "flush bounded by its one deadline ($took s)");
    T::eq(400, $x->stats()['failed'], 'the stalled batch is dropped, not retried');
    T::ok(str_contains(XE::$errors[0] ?? '', 'timed out (127.0.0.1:' . $port . ')') && !str_contains(XE::$errors[0], 'vvvv'), XE::$errors[0] ?? 'no error');
    fclose($srv);
  }
});

T::test('console exporters: syslog TLS handshake that never completes is cut at the deadline', static function (): void {
    if (!XE::needs('openssl')) {
        return;
    }
    [$srv, $port] = XE::listen(); // takes TCP, never speaks TLS
    $x = Exporters::syslog(['host' => '127.0.0.1', 'port' => $port, 'timeoutMs' => 400, 'caFile' => XE::certs()['ca'], 'onError' => XE::onError()]);
    $x->push(XE::EV);
    $t0 = microtime(true);
    $x->flush();
    $took = microtime(true) - $t0;
    T::ok($took < 1.5, "handshake bounded ($took s)");
    T::eq(1, $x->stats()['failed']);
    T::ok(str_contains(XE::$errors[0] ?? '', 'timed out'), XE::$errors[0] ?? 'no error');
    fclose($srv);
});

T::test('console exporters: syslog TLS with a private CA: framed bytes arrive; wrong name, clientAuth-only leaf and default trust refused', static function (): void {
    if (!XE::needs('openssl')) {
        return;
    }
    $c = XE::certs();
    [$port, $log] = XE::tlsServer('raw', 'srv');
    $mk = static fn (array $o) => Exporters::syslog($o + ['host' => '127.0.0.1', 'port' => $port, 'servername' => 'localhost', 'caFile' => $c['ca'], 'timeoutMs' => 3000, 'onError' => XE::onError(), 'backoffMs' => 0]);
    $x = $mk([]);
    $x->push(XE::EV);
    $x->push(['type' => 'decoy_hit', 'path' => '/wp-admin']);
    $x->close();
    T::eq(['queued' => 0, 'sent' => 2, 'dropped' => 0, 'failed' => 0], $x->stats(), implode(' | ', XE::$errors));
    $f = XE::frames(XE::waitFor($log, 200));
    T::eq(2, count($f));
    T::ok(str_contains($f[1], ' decoy_hit [xdefend@32473 type="decoy_hit" path="/wp-admin"] '));
    foreach (['wrong name' => ['servername' => 'other.example'], 'default trust (no caFile)' => ['caFile' => null]] as $why => $o) {
        $y = isset($o['servername']) ? $mk($o) : Exporters::syslog(['host' => '127.0.0.1', 'port' => $port, 'servername' => 'localhost', 'timeoutMs' => 3000, 'onError' => XE::onError(), 'backoffMs' => 0]);
        $y->push(XE::EV);
        $y->flush();
        T::eq(1, $y->stats()['failed'], $why);
        T::ok(str_contains(XE::$errors[0] ?? '', 'TLS handshake with 127.0.0.1:' . $port . ' failed'), $why . ': ' . (XE::$errors[0] ?? ''));
    }
    [$cport] = XE::tlsServer('raw', 'cli');
    $z = Exporters::syslog(['host' => '127.0.0.1', 'port' => $cport, 'servername' => 'localhost', 'caFile' => $c['ca'], 'timeoutMs' => 3000, 'onError' => XE::onError()]);
    $z->push(XE::EV);
    $z->flush();
    T::eq(1, $z->stats()['failed'], 'a clientAuth-only leaf from the private CA with the right name is refused (serverAuth required)');
    T::ok(str_contains(XE::$errors[0] ?? '', 'TLS handshake with 127.0.0.1:' . $cport . ' failed'), 'refused in the handshake: ' . (XE::$errors[0] ?? ''));
    // the private CA never joined the default trust: a default-trust client still refuses the server after the exporter used it
    $ctx = stream_context_create(['ssl' => ['verify_peer' => true, 'verify_peer_name' => true, 'peer_name' => 'localhost']]);
    $raw = @stream_socket_client('tls://127.0.0.1:' . $port, $en, $es, 3, STREAM_CLIENT_CONNECT, $ctx);
    T::ok($raw === false, 'default-trust stream refuses the private CA');
});

T::test('console exporters: OTLP posts OTLP JSON to a loopback collector: no env proxy, no redirect, host-only errors, body never read, one deadline', static function (): void {
    if (!XE::needs('curl')) {
        return;
    }
    $base = Loop::base();
    $hp = substr($base, 7);
    $mk = static fn (string $p, array $o = []) => Exporters::otlp($o + ['endpoint' => $base . $p, 'headers' => ['Authorization' => 'Bearer TOKEN-1'], 'serviceName' => 'shop', 'timeoutMs' => 3000, 'onError' => XE::onError(), 'backoffMs' => 0]); // one endpoint fails on purpose many times
    $old = getenv('http_proxy');
    putenv('http_proxy=http://127.0.0.1:1');
    try {
        $x = $mk('/v1/logs');
        T::ok($x->push(XE::EV));
        $x->flush();
        T::eq(['queued' => 0, 'sent' => 1, 'dropped' => 0, 'failed' => 0], $x->stats(), implode(' | ', XE::$errors));
    } finally {
        putenv('http_proxy' . ($old === false ? '' : '=' . $old));
    }
    $rows = array_map(static fn ($l) => json_decode($l, true), file(Loop::$log . '.otlp', FILE_IGNORE_NEW_LINES));
    $r = $rows[0];
    T::eq('/v1/logs', $r['p']);
    T::eq('Bearer TOKEN-1', $r['auth']);
    T::eq('application/json', $r['ct']);
    $b = json_decode($r['b'], true);
    T::eq([['key' => 'service.name', 'value' => ['stringValue' => 'shop']]], $b['resourceLogs'][0]['resource']['attributes']);
    $rec = $b['resourceLogs'][0]['scopeLogs'][0]['logRecords'][0];
    T::eq(['1767000000000000000', 17, 'ERROR'], [$rec['timeUnixNano'], $rec['severityNumber'], $rec['severityText']]);
    T::eq(['xdefend.type', 'xdefend.action', 'xdefend.method', 'xdefend.path', 'xdefend.ip', 'xdefend.timestamp', 'xdefend.expires', 'xdefend.identity.hash'], array_column($rec['attributes'], 'key'));
    T::eq(['intValue' => '1767000000000'], $rec['attributes'][5]['value']);
    T::ok(!str_contains($r['b'], 'SECRET'));
    $y = $mk('/v1/redir');
    $y->push(XE::EV);
    $y->flush();
    T::eq(1, $y->stats()['failed'], 'a redirect is a failure');
    T::eq('otlp exporter: send failed, 1 event(s) dropped (HTTP 307 from ' . $hp . ')', XE::$errors[0] ?? '');
    $z = $mk('/v1/err');
    $z->push(XE::EV);
    $z->flush();
    T::ok(str_contains(XE::$errors[0] ?? '', 'HTTP 503 from ' . $hp) && !str_contains(XE::$errors[0], 'TOKEN'), XE::$errors[0] ?? '');
    $t0 = microtime(true);
    $w = $mk('/v1/big');
    $w->push(XE::EV);
    $w->flush();
    T::ok(microtime(true) - $t0 < 1.5, 'a 50 MB answer is never read (' . (microtime(true) - $t0) . ' s)');
    T::eq(1, $w->stats()['sent'], 'the status was 200');
    $t0 = microtime(true);
    $v = $mk('/v1/stall', ['timeoutMs' => 500]);
    $v->push(XE::EV);
    $v->flush();
    T::ok(microtime(true) - $t0 < 1.5, 'one deadline');
    T::eq('otlp exporter: send failed, 1 event(s) dropped (timed out after 500 ms (' . $hp . '))', XE::$errors[0] ?? '');
    T::eq(['/v1/logs', '/v1/redir', '/v1/err', '/v1/big', '/v1/stall'], array_column(array_map(static fn ($l) => json_decode($l, true), file(Loop::$log . '.otlp', FILE_IGNORE_NEW_LINES)), 'p'), 'the redirect target was never asked');
});

T::test('console exporters: OTLP over https with a private CA; default trust and a clientAuth-only leaf refused', static function (): void {
    if (!XE::needs('curl', 'openssl')) {
        return;
    }
    $c = XE::certs();
    [$port, $log] = XE::tlsServer('http', 'srv');
    $x = Exporters::otlp(['endpoint' => 'https://localhost:' . $port . '/v1/logs', 'caFile' => $c['ca'], 'timeoutMs' => 4000, 'onError' => XE::onError()]);
    $x->push(XE::EV);
    $x->flush();
    T::eq(1, $x->stats()['sent'], implode(' | ', XE::$errors));
    T::ok(str_contains(XE::waitFor($log, 50), '"resourceLogs"'), 'the collector got the body');
    $y = Exporters::otlp(['endpoint' => 'https://localhost:' . $port . '/v1/logs', 'timeoutMs' => 4000, 'onError' => XE::onError()]);
    $y->push(XE::EV);
    $y->flush();
    T::eq(1, $y->stats()['failed'], 'default trust does not hold the private CA');
    T::eq('otlp exporter: send failed, 1 event(s) dropped (request to localhost:' . $port . ' failed)', XE::$errors[0] ?? '');
    [$cport] = XE::tlsServer('http', 'cli');
    $z = Exporters::otlp(['endpoint' => 'https://localhost:' . $cport . '/v1/logs', 'caFile' => $c['ca'], 'timeoutMs' => 4000, 'onError' => XE::onError()]);
    $z->push(XE::EV);
    $z->flush();
    T::eq(1, $z->stats()['failed'], 'a clientAuth-only leaf is refused (serverAuth required)');
});

T::test('console exporters: a failed send marks the collector down for every worker: the next exporter drops at once without connecting, doubles, one retry after the backoff, a send that works clears it', static function (): void {
    [$srv, $port] = XE::listen();
    fclose($srv); // nothing listens: the first send fails
    $now = 1767000000000;
    $mk = static function () use (&$now, $port) {
        return Exporters::syslog(['host' => '127.0.0.1', 'port' => $port, 'tls' => false, 'timeoutMs' => 2000, 'onError' => XE::onError(),
            'nowMs' => static function () use (&$now): int {
                return $now;
            }]);
    };
    $a = $mk();
    $a->push(XE::EV);
    $a->flush();
    T::eq(1, $a->stats()['failed'], 'the first send fails (connection refused)');
    $srv = stream_socket_server('tcp://127.0.0.1:' . $port, $en, $es);
    T::ok(is_resource($srv), 'the port listens again');
    $b = $mk(); // the next request (another FPM worker): same destination
    $b->push(XE::EV);
    $b->push(XE::EV);
    $b->flush();
    T::ok(XE::take($srv, 0.3) === null, 'no connection while the collector is marked down');
    T::eq(['queued' => 0, 'sent' => 0, 'dropped' => 0, 'failed' => 2], $b->stats());
    T::ok(str_contains(XE::$errors[0] ?? '', '127.0.0.1:' . $port . ' is marked down') && str_contains(XE::$errors[0], 'next try in about 30 s'), XE::$errors[0] ?? 'no error');
    $b->close();
    T::eq(2, $b->stats()['failed'], 'close does not count them again');
    // the backoff ends, the retry fails: the next wait doubles
    $now += 30001;
    fclose($srv);
    $e = $mk();
    $e->push(XE::EV);
    $e->flush();
    T::eq(1, $e->stats()['failed']);
    T::ok(!str_contains(XE::$errors[0] ?? '', 'marked down'), 'the retry really tried: ' . (XE::$errors[0] ?? ''));
    $f = $mk();
    $f->push(XE::EV);
    $f->flush();
    T::ok(str_contains(XE::$errors[0] ?? '', 'next try in about 60 s'), XE::$errors[0] ?? 'no error');
    // the backoff ends again and the collector is back: the retry sends and clears the mark
    $now += 60001;
    $srv = stream_socket_server('tcp://127.0.0.1:' . $port, $en, $es);
    $c = $mk();
    $c->push(['type' => 'retry-event']);
    $c->flush();
    T::eq(1, $c->stats()['sent'], implode(' | ', XE::$errors));
    T::ok(str_contains((string) XE::take($srv), 'retry-event'));
    $g = $mk();
    $g->push(['type' => 'after-clear']);
    $g->flush();
    T::ok(str_contains((string) XE::take($srv), 'after-clear'), 'cleared: the next exporter sends at once');
    // backoffMs 0 turns it off; state that is not ours (group or world readable) is ignored
    fclose($srv);
    $h = Exporters::syslog(['host' => '127.0.0.1', 'port' => $port, 'tls' => false, 'backoffMs' => 0, 'onError' => XE::onError()]);
    $h->push(XE::EV);
    $h->flush();
    $h->push(XE::EV);
    $h->flush();
    T::ok(!str_contains(implode(' | ', XE::$errors), 'marked down'), 'backoffMs 0: every flush tries');
    $state = Exporters::$stateDir . '/xdefend-exporter-' . substr(hash('sha256', 'syslog|127.0.0.1:' . $port), 0, 32) . '.state';
    $files = glob($state . '*') ?: [];
    T::eq(0, count($files), 'nothing stored with backoffMs 0 or after a clear');
    $x = $mk();
    $x->push(XE::EV);
    $x->flush(); // marks down
    $files = glob($state . '*') ?: [];
    T::eq(1, count($files), 'one state file, no temp file left');
    T::eq(0600, fileperms($files[0]) & 0777, 'the state file is 0600');
    chmod($files[0], 0644);
    $srv = stream_socket_server('tcp://127.0.0.1:' . $port, $en, $es);
    $y = $mk();
    $y->push(['type' => 'foreign-state-ignored']);
    $y->flush();
    T::ok(str_contains((string) XE::take($srv), 'foreign-state-ignored'), 'a state file others can read or write is ignored (send)');
    fclose($srv);
});

T::test('console exporters: the collector-down mark is shared through APCu when it is enabled', static function (): void {
    if (!(function_exists('apcu_enabled') && apcu_enabled())) {
        if (getenv('XDEFEND_REQUIRE_APCU') === '1') {
            throw new \RuntimeException('XDEFEND_REQUIRE_APCU=1 but APCu is not enabled');
        }
        echo "     skipped (APCu not enabled)\n";
        return;
    }
    $dir = Exporters::$stateDir;
    Exporters::$stateDir = null;
    try {
        [$srv, $port] = XE::listen();
        fclose($srv);
        $a = Exporters::syslog(['host' => '127.0.0.1', 'port' => $port, 'tls' => false, 'onError' => XE::onError()]);
        $a->push(XE::EV);
        $a->flush();
        $srv = stream_socket_server('tcp://127.0.0.1:' . $port, $en, $es);
        $b = Exporters::syslog(['host' => '127.0.0.1', 'port' => $port, 'tls' => false, 'onError' => XE::onError()]);
        $b->push(XE::EV);
        $b->flush();
        T::ok(XE::take($srv, 0.3) === null, 'no connection while marked down (APCu)');
        T::ok(str_contains(XE::$errors[0] ?? '', 'is marked down'), XE::$errors[0] ?? 'no error');
        T::eq(0, count(glob(sys_get_temp_dir() . '/xdefend-exporter-' . substr(hash('sha256', 'syslog|127.0.0.1:' . $port), 0, 32) . '.state*') ?: []), 'no file when APCu is enabled');
        fclose($srv);
    } finally {
        Exporters::$stateDir = $dir;
    }
});

T::test('console exporters: a push after close or after the shutdown flush is counted as dropped and told', static function (): void {
    [$srv, $port] = XE::listen();
    $x = Exporters::syslog(['host' => '127.0.0.1', 'port' => $port, 'tls' => false, 'onError' => XE::onError()]);
    $x->close();
    T::ok(!$x->push(XE::EV));
    T::eq(1, $x->stats()['dropped']);
    T::ok(str_contains(XE::$errors[0] ?? '', 'after close'), XE::$errors[0] ?? 'no error');
    $y = Exporters::syslog(['host' => '127.0.0.1', 'port' => $port, 'tls' => false, 'onError' => XE::onError()]);
    $y->shutdown(); // nothing queued at shutdown; then PHP's final output flush raises a 'response' event
    T::ok(!$y->push(['type' => 'response']));
    T::eq(1, $y->stats()['dropped']);
    fclose($srv);
});

T::test('console exporters: OTLP checks the one deadline per record while formatting a batch', static function (): void {
    $b = [['ts' => 1767000000000, 'sev' => 'low', 'fields' => ['type' => 'x'], 'msg' => 'm']];
    $threw = null;
    try {
        Exporters::otlpBody($b, 's', hrtime(true) - 1, '127.0.0.1:4318');
    } catch (\RuntimeException $e) {
        $threw = $e;
    }
    T::ok($threw !== null && $threw->getCode() === \XDefend\Console\Exporter::OWN && str_contains($threw->getMessage(), 'timed out (127.0.0.1:4318)'), 'a passed deadline stops the formatting');
    T::ok(str_contains(Exporters::otlpBody($b, 's'), '"logRecords"'), 'no deadline: formats');
});

T::test('console exporters: syslog caFile REPLACES the trust: the openssl.capath ini folder is not loaded next to it', static function (): void {
    if (!XE::needs('openssl')) {
        return;
    }
    $c = XE::certs();
    $dir = $c['dir'] . '-capath';
    @mkdir($dir, 0700);
    copy($c['ca'], $dir . '/' . openssl_x509_parse((string) file_get_contents($c['ca']))['hash'] . '.0');
    register_shutdown_function(static function () use ($dir): void {
        array_map('unlink', glob($dir . '/*') ?: []);
        @rmdir($dir);
    });
    [$port] = XE::tlsServer('raw', 'srv');
    $run = static function (string $ca) use ($dir, $port): string {
        $code = 'require $argv[1] . "/../../src/autoload.php"; require $argv[1] . "/../src/autoload.php";'
            . ' $o = ["host" => "127.0.0.1", "port" => (int) $argv[2], "servername" => "localhost", "timeoutMs" => 3000, "backoffMs" => 0];'
            . ' if ($argv[3] !== "-") { $o["caFile"] = $argv[3]; }'
            . ' $x = XDefend\Console\Exporters::syslog($o); $x->push(["type" => "t"]); $x->flush(); echo json_encode($x->stats());';
        $p = proc_open([PHP_BINARY, '-d', 'openssl.capath=' . $dir, '-r', $code, '--', __DIR__, (string) $port, $ca],
            [['file', '/dev/null', 'r'], ['pipe', 'w'], ['file', '/dev/null', 'w']], $pipes);
        $out = (string) stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        proc_close($p);
        return $out;
    };
    $ctl = $run('-');
    T::ok(str_contains($ctl, '"sent":1'), 'control: the ini folder alone is trusted, so it was loaded: ' . $ctl);
    $out = $run($c['cli']);
    T::ok(str_contains($out, '"failed":1'), 'caFile given (a certificate that is not the CA): the ini folder is not trusted next to it: ' . $out);
});

T::test('console exporters: a response event raised by PHP\'s final output flush (no earlier push) is counted as dropped and told, never lost silently', static function (): void {
    [$srv, $port] = XE::listen();
    $log = sys_get_temp_dir() . '/xde-late-' . bin2hex(random_bytes(4));
    $code = 'require $argv[1] . "/../../src/autoload.php"; require $argv[1] . "/../src/autoload.php";'
        . ' $log = $argv[3]; $x = XDefend\Console\Exporters::syslog(["host" => "127.0.0.1", "port" => (int) $argv[2], "tls" => false, "backoffMs" => 0,'
        . ' "onError" => static function (\Throwable $e) use ($log): void { file_put_contents($log, $e->getMessage() . "\n", FILE_APPEND); }]);'
        . ' ob_start(static function (string $b, int $phase) use ($x): string { if ($phase & PHP_OUTPUT_HANDLER_FINAL) { $x->push(["type" => "response"]); } return $b; });'
        . ' echo "body";';
    $p = proc_open([PHP_BINARY, '-r', $code, '--', __DIR__, (string) $port, $log], [['file', '/dev/null', 'r'], ['pipe', 'w'], ['file', '/dev/null', 'w']], $pipes);
    $out = (string) stream_get_contents($pipes[1]);
    fclose($pipes[1]);
    proc_close($p);
    $told = (string) @file_get_contents($log);
    @unlink($log);
    T::eq('body', $out);
    T::ok(str_contains($told, 'after close'), 'told: ' . $told);
    fclose($srv);
});
