<?php

declare(strict_types=1);

// Starts `php -S` (PHP's real request parser in the loop) and writes raw request bytes to its socket.
final class Server
{
    /** @var array<string,array{0:resource,1:int}> */
    private static array $running = [];

    public static function start(string $name, array $env, array $args): int
    {
        if (isset(self::$running[$name])) {
            return self::$running[$name][1];
        }
        $s = stream_socket_server('tcp://127.0.0.1:0');
        $port = (int) substr((string) stream_socket_get_name($s, false), strrpos((string) stream_socket_get_name($s, false), ':') + 1);
        fclose($s);
        $cmd = array_merge([PHP_BINARY], $args[0], ['-S', '127.0.0.1:' . $port], $args[1]);
        $proc = proc_open($cmd, [0 => ['file', '/dev/null', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes, null, $env + ['XDEFEND_SHARED_STATE' => '0'] + getenv());
        for ($i = 0; $i < 100; $i++) {
            $c = @stream_socket_client('tcp://127.0.0.1:' . $port, $no, $str, 0.2);
            if ($c) {
                fclose($c);
                break;
            }
            usleep(50000);
        }
        self::$running[$name] = [$proc, $port];
        return $port;
    }

    public static function stopAll(): void
    {
        foreach (self::$running as [$proc]) {
            proc_terminate($proc);
            proc_close($proc);
        }
        self::$running = [];
    }

    /** raw bytes in, [status, headers (lower-case name => value), body] out */
    public static function send(int $port, string $raw): array
    {
        $c = stream_socket_client('tcp://127.0.0.1:' . $port, $no, $str, 5);
        if (!$c) {
            throw new \RuntimeException("connect: $str");
        }
        stream_set_timeout($c, 20);
        for ($off = 0; $off < strlen($raw);) {
            $w = @fwrite($c, substr($raw, $off, 65536));
            if (!$w) {
                break; // the server answered early (413 before reading the body) and closed
            }
            $off += $w;
        }
        $res = '';
        while (!feof($c)) {
            $chunk = fread($c, 65536);
            if ($chunk === false || ($chunk === '' && stream_get_meta_data($c)['timed_out'])) {
                break;
            }
            $res .= $chunk;
        }
        fclose($c);
        $p = strpos($res, "\r\n\r\n");
        $head = $p === false ? $res : substr($res, 0, $p);
        $lines = explode("\r\n", $head);
        preg_match('/^HTTP\/\d\.\d (\d{3})/', $lines[0] ?? '', $m);
        $h = [];
        foreach (array_slice($lines, 1) as $l) {
            $i = strpos($l, ':');
            if ($i !== false) {
                $h[strtolower(substr($l, 0, $i))] = trim(substr($l, $i + 1));
            }
        }
        return [(int) ($m[1] ?? 0), $h, $p === false ? '' : substr($res, $p + 4)];
    }

    /** a request's raw bytes: headers in order, the body as is or chunked */
    public static function raw(string $method, string $target, array $headers, string $body, bool $chunked = false): array
    {
        $s = "$method $target HTTP/1.1\r\n";
        foreach ($headers as [$k, $v]) {
            $s .= "$k: $v\r\n";
        }
        if ($chunked) {
            $s .= "Transfer-Encoding: chunked\r\n\r\n";
            foreach (str_split($body, 4096) as $piece) {
                if ($piece !== '') {
                    $s .= dechex(strlen($piece)) . "\r\n" . $piece . "\r\n";
                }
            }
            return [$s . "0\r\n\r\n"];
        }
        return [$s . "\r\n" . $body];
    }

    public static function post(int $port, string $target, string $ct, string $body, array $extra = []): array
    {
        $h = array_merge([['Host', 'h.test'], ['Content-Type', $ct], ['Content-Length', (string) strlen($body)]], $extra, [['Connection', 'close']]);
        return self::send($port, self::raw('POST', $target, $h, $body)[0]);
    }
}
register_shutdown_function([Server::class, 'stopAll']);
