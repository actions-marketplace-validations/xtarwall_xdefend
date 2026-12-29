<?php

declare(strict_types=1);

use XDefend\Console\CurlTransport;
use XDefend\Console\Reporter;

/** one loopback fake console (php -S with 4 workers, tests/server.php) for the real-curl tests */
final class Loop
{
    public static ?string $base = null;
    public static string $log = '';
    private static $proc = null;

    public static function base(): string
    {
        if (self::$base !== null) {
            return self::$base;
        }
        $s = stream_socket_server('tcp://127.0.0.1:0');
        $port = (int) substr(strrchr(stream_socket_get_name($s, false), ':'), 1);
        fclose($s);
        self::$log = sys_get_temp_dir() . '/xdc-log-' . bin2hex(random_bytes(4));
        touch(self::$log);
        $env = ['PHP_CLI_SERVER_WORKERS' => '16', 'XDC_KEY' => bin2hex(CT::k()), 'XDC_ORG' => CT::ORG, 'XDC_LOG' => self::$log, 'PATH' => getenv('PATH')];
        self::$proc = proc_open([PHP_BINARY, '-S', '127.0.0.1:' . $port, __DIR__ . '/server.php'], [['file', '/dev/null', 'r'], ['file', '/dev/null', 'w'], ['file', '/dev/null', 'w']], $pipes, null, $env);
        register_shutdown_function(static function (): void {
            if (self::$proc) {
                proc_terminate(self::$proc, 9);
            }
            @unlink(self::$log);
            @unlink(self::$log . '.otlp');
        });
        for ($i = 0; $i < 100; $i++) {
            $c = @fsockopen('127.0.0.1', $port, $en, $es, 0.1);
            if ($c) {
                fclose($c);
                break;
            }
            usleep(50000);
        }
        return self::$base = 'http://127.0.0.1:' . $port;
    }

    public static function rep(string $prefix, array $o = []): Reporter
    {
        CT::$errors = [];
        return new Reporter($o + ['consoleUrl' => self::base() . $prefix, 'orgId' => CT::ORG, 'tripKey' => CT::trip(), 'sharedState' => false,
            'onError' => static function (\Throwable $e): void {
                CT::$errors[] = $e->getMessage();
            }]);
    }
}

final class ApplyProbe
{
    public static ?float $at = null;
}

T::test('console curl: a stalled event POST never delays the pull (reserved slot), maxInFlight 2 and 1', static function (): void {
    foreach ([2, 1] as $mif) {
        $r = Loop::rep('/stall', ['timeoutMs' => 3000, 'maxInFlight' => $mif]);
        $t0 = microtime(true);
        ApplyProbe::$at = null;
        $g = \XDefend\XDefend::create(['reporter' => $r, 'hints' => false, 'onError' => static function (): void {
        }]);
        $r->event('xss.script-tag', 'observed', CT::info());
        $r->event('sqli.union-select', 'observed', CT::info());
        $r->pull();
        $r->drain(4.0);
        $took = microtime(true) - $t0;
        T::eq('block', $g->mode(), "pull answer applied (maxInFlight $mif)");
        T::ok($took < 4.5, "one deadline per call ($took s)");
        $lines = file(Loop::$log, FILE_IGNORE_NEW_LINES);
        T::ok(in_array('/stall/api/defend/pull identity', $lines, true), 'pull reached the console with Accept-Encoding identity');
    }
});

T::test('console curl: the pull answers within its own time while every event slot is stalled', static function (): void {
    $t = new CurlTransport();
    $base = Loop::base();
    $mk = static fn (string $p, bool $res = false) => ['url' => $base . $p, 'headers' => ['content-type' => 'application/json'], 'body' => '{}', 'reserved' => $res];
    $t0 = microtime(true);
    $res = $t->send([$mk('/stall/api/defend/event'), $mk('/stall/api/defend/event'), $mk('/stall/api/defend/pull', true)], 1.5, 1, 3.0);
    T::eq(200, $res[2][0]);
    T::eq(0, $res[0][0], 'the stalled POST timed out');
    T::eq(0, $res[1][0], 'the second event waited for the one event slot, then stalled too');
    T::ok($res[2][3] < 0.8, 'the pull was not delayed by the stalled POSTs (' . $res[2][3] . ' s)');
    T::ok(microtime(true) - $t0 < 3.3, 'nothing past the budget');
});

T::test('console curl: no env proxy, no redirect, 1 MB cut, trickled body cut at the one deadline', static function (): void {
    $old = [getenv('http_proxy'), getenv('HTTP_PROXY'), getenv('ALL_PROXY')];
    putenv('http_proxy=http://127.0.0.1:1');
    putenv('HTTP_PROXY=http://127.0.0.1:1');
    putenv('ALL_PROXY=http://127.0.0.1:1');
    try {
        $t = new CurlTransport();
        $base = Loop::base();
        $mk = static fn (string $p) => ['url' => $base . $p, 'headers' => [], 'body' => '{}'];
        // control: plain curl (no CURLOPT_PROXY) with the same environment goes to the dead proxy and fails
        $h = curl_init($base . '/ok/api/defend/pull');
        curl_setopt_array($h, [CURLOPT_POST => true, CURLOPT_POSTFIELDS => '{}', CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT_MS => 2000]);
        curl_exec($h);
        T::eq(0, (int) curl_getinfo($h, CURLINFO_RESPONSE_CODE), 'control: without the option the env proxy is used (and fails)');
        $res = $t->send([$mk('/ok/api/defend/pull')], 2.0, 4, 3.0);
        T::eq(200, $res[0][0], 'reached the console directly with http_proxy set');
        T::ok(is_string($res[0][2]) && str_contains($res[0][2], 'block'));
        $res = $t->send([$mk('/redir/api/defend/event')], 2.0, 4, 3.0);
        T::eq(302, $res[0][0]);
        T::ok(!in_array('/hit identity', file(Loop::$log, FILE_IGNORE_NEW_LINES), true), 'redirect not followed');
        $res = $t->send([$mk('/big/api/defend/pull')], 3.0, 4, 4.0);
        T::eq(200, $res[0][0]);
        T::eq(null, $res[0][2], 'over 1 MB: cut, no body');
        $t0 = microtime(true);
        $res = $t->send([$mk('/trickle/api/defend/pull')], 1.0, 4, 3.0);
        T::eq(0, $res[0][0]);
        T::ok(microtime(true) - $t0 < 1.6, 'one deadline over the whole exchange incl. the body');
    } finally {
        putenv('http_proxy' . ($old[0] === false ? '' : '=' . $old[0]));
        putenv('HTTP_PROXY' . ($old[1] === false ? '' : '=' . $old[1]));
        putenv('ALL_PROXY' . ($old[2] === false ? '' : '=' . $old[2]));
    }
});
