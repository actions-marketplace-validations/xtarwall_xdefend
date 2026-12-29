<?php

declare(strict_types=1);

// a TLS fake collector for ExportersTest.php, run as its own process: php exporter-server.php <raw|http> cert key log port
// raw: logs every byte a client sends (syslog); http: logs the request body and answers 200 with no body.
[, $mode, $cert, $key, $log, $port] = $argv;
$ctx = stream_context_create(['ssl' => ['local_cert' => $cert, 'local_pk' => $key, 'verify_peer' => false]]);
$srv = @stream_socket_server('tls://127.0.0.1:' . $port, $en, $es, STREAM_SERVER_BIND | STREAM_SERVER_LISTEN, $ctx);
if (!$srv) {
    exit(1);
}
$end = time() + 120;
while (time() < $end) {
    $c = @stream_socket_accept($srv, 2);
    if (!$c) {
        continue;
    }
    stream_set_timeout($c, 5);
    if ($mode === 'http') {
        $head = '';
        while (!str_contains($head, "\r\n\r\n") && ($l = fgets($c)) !== false) {
            $head .= $l;
        }
        $n = preg_match('/content-length: *(\d+)/i', $head, $m) === 1 ? (int) $m[1] : 0;
        $body = $n > 0 ? (string) stream_get_contents($c, $n) : '';
        file_put_contents($log, $body . "\n", FILE_APPEND | LOCK_EX);
        @fwrite($c, "HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
    } else {
        file_put_contents($log, (string) stream_get_contents($c), FILE_APPEND | LOCK_EX);
    }
    @fclose($c);
}
