<?php

declare(strict_types=1);

namespace XDefend\Console;

/**
 * Opt-in network exporters for the guard's events, the PHP port of console/exporters.js (OFF by default: nothing is sent
 * unless you build an exporter and push() events into it).
 *
 *   $otlp = XDefend\Console\Exporters::otlp(['endpoint' => 'https://collector:4318/v1/logs']);   // needs ext-curl
 *   $sys  = XDefend\Console\Exporters::syslog(['host' => 'siem.example']);                        // needs ext-openssl
 *   $guard = XDefend\XDefend::create(['onEvent' => static function (array $ev) use ($otlp): void { $otlp->push($ev); }]);
 *
 * OTLP/HTTP JSON logs: POST to the exact endpoint (https; plain http only to localhost, 127.0.0.1 or [::1]), no proxy
 * from the environment, no redirect, certificate and name always verified (caFile for a private CA), the response body
 * never read (the transfer stops at the first body byte). syslog RFC 5424 over TLS (RFC 5425 octet counting, port 6514):
 * certificate, name and serverAuth always verified; caFile replaces the trusted CAs for that connection only and never
 * joins the default trust; plain TCP (tls false) only to loopback. Without the extension the exporter refuses to construct (fail closed,
 * never plaintext to a non-loopback host). Errors name the host only. Same syslog bytes as the JavaScript exporter.
 */
final class Exporters
{
    public const LIMITS = ['maxQueue' => [1, 100000, 1000], 'batchSize' => [1, 1000, 100], 'timeoutMs' => [100, 60000, 5000]];
    public const SEV = ['critical' => [21, 'FATAL', 2], 'high' => [17, 'ERROR', 3], 'medium' => [13, 'WARN', 4], 'low' => [9, 'INFO', 5], 'info' => [9, 'INFO', 6]];
    /** a folder we ship that holds no "<hash>.N" certificate names: the CA folder when caFile must be the only trust */
    private const NO_CA_DIR = __DIR__;
    private const LOOPBACK = ['localhost', '127.0.0.1', '[::1]', '::1'];
    private const ALLOWED = ['type', 'action', 'ruleId', 'decoyId', 'method', 'path', 'ip', 'timestamp', 'expires'];
    private const UTF8 = '/[\x00-\x7F]|[\xC2-\xDF][\x80-\xBF]|\xE0[\xA0-\xBF][\x80-\xBF]|[\xE1-\xEC\xEE\xEF][\x80-\xBF]{2}|\xED[\x80-\x9F][\x80-\xBF]|\xF0[\x90-\xBF][\x80-\xBF]{2}|[\xF1-\xF3][\x80-\xBF]{3}|\xF4[\x80-\x8F][\x80-\xBF]{2}|[\x80-\xFF]/s';

    /** @internal tests only: the folder for the collector-down state files (set: files there, never APCu) */
    public static ?string $stateDir = null;

    /** @internal tests only: replaces the extension probe (fn (string $ext): bool) */
    public static $probe = null;

    public static function hasExt(string $ext): bool
    {
        if (self::$probe !== null) {
            return (bool) (self::$probe)($ext);
        }
        return $ext === 'curl' ? function_exists('curl_init') : extension_loaded($ext);
    }

    /**
     * OpenTelemetry logs over OTLP/HTTP (JSON). Options: endpoint (required), headers, serviceName, caFile, maxQueue,
     * batchSize, timeoutMs, onError, describe, severity, fields, finishRequest.
     */
    public static function otlp(array $o): Exporter
    {
        $name = 'otlp exporter';
        $ep = $o['endpoint'] ?? null;
        if (!is_string($ep) || preg_match('~^(https?)://([A-Za-z0-9.\-]{1,253}|\[[0-9A-Fa-f:.]{2,45}\])(?::(\d{1,5}))?(/[\x21-\x7e]*)?$~D', $ep, $m) !== 1
            || str_contains($ep, '\\') || str_contains($ep, '#')) {
            throw new \InvalidArgumentException($name . ': endpoint must be an absolute http(s) URL without a user name, password or fragment');
        }
        $scheme = strtolower($m[1]);
        $host = strtolower($m[2]);
        if ($scheme !== 'https' && !in_array($host, self::LOOPBACK, true)) {
            throw new \InvalidArgumentException($name . ': endpoint must be https:// (plain http only for localhost, 127.0.0.1 or [::1])');
        }
        if (!self::hasExt('curl')) {
            throw new \RuntimeException($name . ': needs ext-curl, which is not loaded; refusing to construct');
        }
        $hostPort = $host . (isset($m[3]) && $m[3] !== '' ? ':' . $m[3] : '');
        $headers = ['content-type' => 'application/json'];
        foreach ((array) ($o['headers'] ?? []) as $k => $v) {
            $k = (string) $k;
            if (preg_match("/^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}$/D", $k) !== 1 || !is_string($v) || strpbrk($v, "\r\n\0") !== false) {
                throw new \InvalidArgumentException($name . ': header ' . (preg_match('/^[\x21-\x7e]{1,128}$/D', $k) === 1 ? $k : '(bad name)') . ' is not a valid header');
            }
            $headers[strtolower($k)] = $v;
        }
        $ca = self::caFile($o, $name);
        $timeoutMs = self::clamp($o['timeoutMs'] ?? null, self::LIMITS['timeoutMs']);
        $service = self::inert($o['serviceName'] ?? 'xdefend', 128);
        $service = $service === '' ? 'xdefend' : $service;
        $hdr = ['accept-encoding: identity', 'expect:', 'connection: close'];
        foreach ($headers as $k => $v) {
            $hdr[] = $k . ': ' . $v;
        }
        $send = static function (array $batch, int $stop, &$conn) use ($ep, $hostPort, $hdr, $ca, $service, $timeoutMs): void {
            $body = self::otlpBody($batch, $service, $stop, $hostPort);
            if (hrtime(true) >= $stop) {
                throw new \RuntimeException('timed out after ' . $timeoutMs . ' ms (' . $hostPort . ')', Exporter::OWN);
            }
            $ms = (int) max(1, ($stop - hrtime(true)) / 1e6);
            $st = new \stdClass();
            $st->status = 0;
            $h = curl_init();
            $protocols = CURLPROTO_HTTP | CURLPROTO_HTTPS;
            $opts = [
                CURLOPT_URL => $ep, CURLOPT_POST => true, CURLOPT_POSTFIELDS => $body, CURLOPT_HTTPHEADER => $hdr,
                CURLOPT_PROXY => '', CURLOPT_NOPROXY => '*', CURLOPT_FOLLOWLOCATION => false, CURLOPT_MAXREDIRS => 0,
                CURLOPT_PROTOCOLS => $protocols, CURLOPT_REDIR_PROTOCOLS => $protocols, CURLOPT_TIMEOUT_MS => $ms,
                CURLOPT_CONNECTTIMEOUT_MS => $ms, CURLOPT_NOSIGNAL => true, CURLOPT_FORBID_REUSE => true, CURLOPT_FRESH_CONNECT => true,
                CURLOPT_HTTP_VERSION => CURL_HTTP_VERSION_1_1, CURLOPT_SSL_VERIFYPEER => true, CURLOPT_SSL_VERIFYHOST => 2,
                CURLOPT_SSLVERSION => CURL_SSLVERSION_TLSv1_2,
                // the blank line after a final status ends the transfer: a collector that stalls after its headers costs nothing
                CURLOPT_HEADERFUNCTION => static function ($h, string $line) use ($st): int {
                    if (preg_match('~^HTTP/\S+\s+(\d{3})~', $line, $m) === 1) {
                        $st->status = (int) $m[1];
                    } elseif (rtrim($line, "\r\n") === '' && $st->status >= 200) {
                        return 0;
                    }
                    return strlen($line);
                },
                // the body is never read: the first body byte ends the transfer (status already known)
                CURLOPT_WRITEFUNCTION => static fn ($h, string $chunk): int => 0,
            ];
            if ($ca !== null) {
                $opts[CURLOPT_CAINFO] = $ca;
            }
            curl_setopt_array($h, $opts);
            if ($ca !== null) {
                // caFile REPLACES the trust: no compiled-in CA folder (Debian's /etc/ssl/certs) next to it. This folder
                // holds no hashed certificate names, so it adds nothing. Set alone: a TLS backend without CA folders
                // refuses the option, and curl_setopt_array would skip every option after it.
                @curl_setopt($h, CURLOPT_CAPATH, self::NO_CA_DIR);
            }
            @curl_exec($h);
            $code = (int) curl_getinfo($h, CURLINFO_RESPONSE_CODE);
            $errno = curl_errno($h);
            if ($code >= 200 && $code <= 299) {
                return;
            }
            if ($code > 0) {
                throw new \RuntimeException('HTTP ' . $code . ' from ' . $hostPort, Exporter::OWN);
            }
            if ($errno === 28) {
                throw new \RuntimeException('timed out after ' . $timeoutMs . ' ms (' . $hostPort . ')', Exporter::OWN);
            }
            throw new \RuntimeException('request to ' . $hostPort . ' failed', Exporter::OWN);
        };
        $done = static function (&$conn): void {
        };
        return new Exporter('otlp', $name, $o, $send, $done, self::clamp($o['maxQueue'] ?? null, self::LIMITS['maxQueue']),
            self::clamp($o['batchSize'] ?? null, self::LIMITS['batchSize']), $timeoutMs, $hostPort);
    }

    /** @internal the OTLP/HTTP JSON body for one batch */
    public static function otlpBody(array $batch, string $service, int $stop = 0, string $where = ''): string
    {
        $attr = static function (string $k, $v): array {
            if (is_bool($v)) {
                return ['key' => $k, 'value' => ['boolValue' => $v]];
            }
            if (is_int($v) || (is_float($v) && floor($v) === $v && abs($v) < 1e21)) {
                return ['key' => $k, 'value' => ['intValue' => is_int($v) ? (string) $v : sprintf('%.0f', $v)]];
            }
            if (is_float($v)) {
                return ['key' => $k, 'value' => ['doubleValue' => is_finite($v) ? $v : null]]; // JSON.stringify writes null
            }
            return ['key' => $k, 'value' => ['stringValue' => self::inert($v, 1024)]];
        };
        $now = (string) (int) floor(microtime(true) * 1000);
        $recs = [];
        foreach ($batch as $r) {
            if ($stop > 0 && hrtime(true) >= $stop) { // formatting is inside the one deadline too
                throw new \RuntimeException('timed out (' . $where . ')', Exporter::OWN);
            }
            $attrs = [];
            foreach (self::entries($r['fields']) as [$k, $v]) {
                $attrs[] = $attr('xdefend.' . self::inert($k, 64), $v);
            }
            $recs[] = ['timeUnixNano' => sprintf('%.0f', floor((float) $r['ts'])) . '000000', 'observedTimeUnixNano' => $now . '000000',
                'severityNumber' => self::SEV[$r['sev']][0], 'severityText' => self::SEV[$r['sev']][1], 'body' => ['stringValue' => $r['msg']], 'attributes' => $attrs];
        }
        $j = json_encode(['resourceLogs' => [['resource' => ['attributes' => [$attr('service.name', $service)]],
            'scopeLogs' => [['scope' => ['name' => 'xdefend'], 'logRecords' => $recs]]]]], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PRESERVE_ZERO_FRACTION);
        if (!is_string($j)) {
            throw new \RuntimeException('could not encode the batch', Exporter::OWN);
        }
        return $j;
    }

    /**
     * syslog RFC 5424 over TLS (RFC 5425 framing). Options: host (required), port, tls (false = plain TCP, loopback only),
     * caFile, servername, facility, appName, hostname, maxQueue, batchSize, timeoutMs, onError, describe, severity,
     * fields, finishRequest.
     */
    public static function syslog(array $o): Exporter
    {
        $name = 'syslog exporter';
        $raw = $o['host'] ?? null;
        if (!is_string($raw) || preg_match('/^[A-Za-z0-9.:\-\[\]]{1,253}$/D', $raw) !== 1) {
            throw new \InvalidArgumentException($name . ': host must be a host name or address');
        }
        $host = preg_replace('/^\[|\]$/', '', $raw);
        $tls = ($o['tls'] ?? true) !== false;
        if (!$tls && !in_array(strtolower($raw), self::LOOPBACK, true)) {
            throw new \InvalidArgumentException($name . ': plain TCP (tls false) only for localhost, 127.0.0.1 or ::1; use TLS');
        }
        if (($o['rejectUnauthorized'] ?? true) === false || ($o['verifyPeer'] ?? true) === false) {
            throw new \InvalidArgumentException($name . ': certificate checks cannot be turned off; pass caFile for a private CA');
        }
        if (isset($o['ca'])) {
            throw new \InvalidArgumentException($name . ': pass caFile (the path of a PEM file) for a private CA');
        }
        if ($tls && !self::hasExt('openssl')) {
            throw new \RuntimeException($name . ': TLS needs ext-openssl, which is not loaded; refusing to construct (plain TCP is allowed only to loopback)');
        }
        $ca = self::caFile($o, $name);
        $servername = isset($o['servername']) && is_string($o['servername']) && preg_match('/^[A-Za-z0-9.\-]{1,253}$/D', $o['servername']) === 1 ? $o['servername'] : $host;
        $port = self::clamp($o['port'] ?? null, [1, 65535, $tls ? 6514 : 601]);
        $timeoutMs = self::clamp($o['timeoutMs'] ?? null, self::LIMITS['timeoutMs']);
        $fmt = ['facility' => self::clamp($o['facility'] ?? null, [0, 23, 13]), 'appName' => self::str($o['appName'] ?? 'xdefend') ?: 'xdefend',
            'hostname' => self::str($o['hostname'] ?? '') ?: ((string) gethostname() ?: '-')];
        $where = $raw . ':' . $port;
        $addr = 'tcp://' . (str_contains($host, ':') ? '[' . $host . ']' : $host) . ':' . $port;
        $wait = static function ($s, int $stop, bool $write) use ($where, $timeoutMs): void {
            $left = ($stop - hrtime(true)) / 1e9;
            if ($left <= 0) {
                throw new \RuntimeException('timed out after ' . $timeoutMs . ' ms (' . $where . ')', Exporter::OWN);
            }
            $r = $write ? [] : [$s];
            $w = $write ? [$s] : [];
            $e = [];
            $us = (int) (min($left, 0.25) * 1e6);
            if (@stream_select($r, $w, $e, 0, $us) === false) {
                throw new \RuntimeException('connection to ' . $where . ' failed', Exporter::OWN);
            }
        };
        $open = static function (int $stop) use ($addr, $tls, $ca, $servername, $where, $wait) {
            $ssl = ['verify_peer' => true, 'verify_peer_name' => true, 'allow_self_signed' => false, 'peer_name' => $servername,
                'SNI_enabled' => true, 'disable_compression' => true, 'capture_peer_cert' => false,
                'crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT];
            if ($ca !== null) {
                $ssl['cafile'] = $ca; // this connection's trust only: never the process default store
                $ssl['capath'] = self::NO_CA_DIR; // and it REPLACES the trust: the openssl.capath ini folder is not loaded
            }
            $ctx = stream_context_create(['ssl' => $ssl, 'socket' => ['tcp_nodelay' => true]]);
            $left = max(0.001, ($stop - hrtime(true)) / 1e9);
            $s = @stream_socket_client($addr, $en, $es, $left, STREAM_CLIENT_CONNECT | STREAM_CLIENT_ASYNC_CONNECT, $ctx);
            if (!is_resource($s)) {
                throw new \RuntimeException('connection to ' . $where . ' failed', Exporter::OWN);
            }
            try {
                stream_set_blocking($s, false);
                while (true) {
                    $w = [$s];
                    $r = [];
                    $e = [];
                    $left = ($stop - hrtime(true)) / 1e9;
                    if ($left <= 0) {
                        throw new \RuntimeException('connect timed out (' . $where . ')', Exporter::OWN);
                    }
                    $n = @stream_select($r, $w, $e, 0, (int) (min($left, 0.25) * 1e6));
                    if ($n === false) {
                        throw new \RuntimeException('connection to ' . $where . ' failed', Exporter::OWN);
                    }
                    if ($n > 0) {
                        break;
                    }
                }
                if (@stream_socket_get_name($s, true) === false) {
                    throw new \RuntimeException('connection to ' . $where . ' failed', Exporter::OWN);
                }
                if ($tls) {
                    while (true) {
                        $ok = @stream_socket_enable_crypto($s, true, STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT);
                        if ($ok === true) {
                            break;
                        }
                        if ($ok === false) {
                            throw new \RuntimeException('TLS handshake with ' . $where . ' failed (certificate, name or purpose not accepted)', Exporter::OWN);
                        }
                        $wait($s, $stop, false);
                    }
                }
            } catch (\Throwable $e) {
                @fclose($s);
                throw $e;
            }
            return $s;
        };
        $send = static function (array $batch, int $stop, &$conn) use ($open, $fmt, $where, $wait): void {
            $f = $fmt + ['procId' => (string) getmypid()];
            $data = '';
            foreach ($batch as $r) {
                if (hrtime(true) >= $stop) { // formatting is inside the one deadline too
                    throw new \RuntimeException('timed out (' . $where . ')', Exporter::OWN);
                }
                $m = self::formatSyslog($r, $f);
                $data .= strlen($m) . ' ' . $m;
            }
            if ($conn === null) {
                $conn = $open($stop);
            }
            while ($data !== '') {
                $n = @fwrite($conn, $data);
                if ($n === false) {
                    throw new \RuntimeException('write to ' . $where . ' failed', Exporter::OWN);
                }
                if ($n > 0) {
                    $data = (string) substr($data, $n);
                    continue;
                }
                try {
                    $wait($conn, $stop, true);
                } catch (\RuntimeException $e) {
                    throw new \RuntimeException('write timed out (' . $where . ')', Exporter::OWN);
                }
            }
        };
        $done = static function (&$conn): void {
            if (is_resource($conn)) {
                @stream_set_blocking($conn, false); // close_notify can never block
                @fclose($conn);
            }
            $conn = null;
        };
        return new Exporter('syslog', $name, $o, $send, $done, self::clamp($o['maxQueue'] ?? null, self::LIMITS['maxQueue']),
            self::clamp($o['batchSize'] ?? null, self::LIMITS['batchSize']), $timeoutMs, $where);
    }

    /** one queued record as an RFC 5424 message (no framing): the bytes of the JavaScript formatSyslog */
    public static function formatSyslog(array $r, array $f = []): string
    {
        $sev = self::SEV[$r['sev'] ?? ''] ?? self::SEV['low'];
        $pri = (int) ($f['facility'] ?? 13) * 8 + $sev[2];
        $fields = is_array($r['fields'] ?? null) ? $r['fields'] : [];
        $msgId = self::printUs(self::truthy($fields['type'] ?? null) ? $fields['type'] : 'event', 32, 'event');
        $params = [];
        foreach (self::entries($fields) as [$k, $v]) {
            $params[] = self::sdName($k) . '="' . self::sdValue($v) . '"';
        }
        $sd = $params ? '[' . ($f['sdId'] ?? 'xdefend@32473') . ' ' . implode(' ', $params) . ']' : '-';
        $bom = chr(0xEF) . chr(0xBB) . chr(0xBF);
        return '<' . $pri . '>1 ' . self::iso($r['ts'] ?? 0) . ' ' . self::printUs($f['hostname'] ?? '-', 255, '-') . ' ' . self::printUs($f['appName'] ?? 'xdefend', 48, '-')
            . ' ' . self::printUs($f['procId'] ?? '-', 128, '-') . ' ' . $msgId . ' ' . $sd . ' ' . $bom . self::inert($r['msg'] ?? '', 2048);
    }

    /** JavaScript String(v) for the values events carry */
    public static function str($v): string
    {
        if (is_string($v)) {
            return $v;
        }
        if ($v === null) {
            return '';
        }
        if (is_bool($v)) {
            return $v ? 'true' : 'false';
        }
        if (is_int($v)) {
            return (string) $v;
        }
        if (is_float($v)) {
            return self::num($v);
        }
        return '';
    }

    /** JavaScript Number.prototype.toString() for a float */
    public static function num(float $v): string
    {
        if (is_nan($v)) {
            return 'NaN';
        }
        if (is_infinite($v)) {
            return $v > 0 ? 'Infinity' : '-Infinity';
        }
        if ($v == 0.0) {
            return '0';
        }
        for ($p = 0; $p < 17; $p++) {
            $e = sprintf('%.' . $p . 'e', $v);
            if ((float) $e === $v) {
                break;
            }
        }
        preg_match('/^(-?)(\d)(?:\.(\d+))?e([+-]\d+)$/D', $e, $m);
        $digits = rtrim($m[2] . ($m[3] ?? ''), '0');
        $digits = $digits === '' ? '0' : $digits;
        $k = strlen($digits);
        $n = (int) $m[4] + 1;
        if ($k <= $n && $n <= 21) {
            $s = $digits . str_repeat('0', $n - $k);
        } elseif (0 < $n && $n <= 21) {
            $s = substr($digits, 0, $n) . '.' . substr($digits, $n);
        } elseif (-6 < $n && $n <= 0) {
            $s = '0.' . str_repeat('0', -$n) . $digits;
        } else {
            $x = $n - 1;
            $s = $digits[0] . ($k > 1 ? '.' . substr($digits, 1) : '') . 'e' . ($x < 0 ? '-' : '+') . abs($x);
        }
        return $m[1] . $s;
    }

    /**
     * the JavaScript inert(): drop C0, DEL, C1 and the bidi controls (U+200E, U+200F, U+202A-U+202E, U+2066-U+2069), then
     * keep at most $max UTF-16 code units (a cut through a surrogate pair gives U+FFFD, as JavaScript's UTF-8 encoder
     * does). Invalid UTF-8 bytes become U+FFFD. Plain PHP (no mbstring, no iconv).
     */
    public static function inert($s, int $max): string
    {
        $s = self::str($s);
        if ($s === '' || $max <= 0) {
            return '';
        }
        if (preg_match('/^[\x20-\x7e]*$/D', $s) === 1) {
            return strlen($s) > $max ? substr($s, 0, $max) : $s; // printable ASCII: one unit per byte, nothing to drop
        }
        preg_match_all(self::UTF8, $s, $m);
        $fffd = chr(0xEF) . chr(0xBF) . chr(0xBD);
        $out = '';
        $units = 0;
        foreach ($m[0] as $c) {
            $len = strlen($c);
            $b0 = ord($c[0]);
            if ($len === 1) {
                if ($b0 >= 0x80) {
                    $c = $fffd;
                } elseif ($b0 < 0x20 || $b0 === 0x7F) {
                    continue;
                }
            } elseif ($len === 2) {
                if ($b0 === 0xC2 && ord($c[1]) <= 0x9F) {
                    continue;
                }
            } elseif ($len === 3 && $b0 === 0xE2) {
                $b1 = ord($c[1]);
                $b2 = ord($c[2]);
                if (($b1 === 0x80 && ($b2 === 0x8E || $b2 === 0x8F || ($b2 >= 0xAA && $b2 <= 0xAE))) || ($b1 === 0x81 && $b2 >= 0xA6 && $b2 <= 0xA9)) {
                    continue;
                }
            }
            $u = $len === 4 ? 2 : 1;
            if ($units + $u > $max) {
                if ($units < $max) {
                    $out .= $fffd; // half a surrogate pair: JavaScript writes U+FFFD
                }
                break;
            }
            $out .= $c;
            $units += $u;
            if ($units >= $max) {
                break;
            }
        }
        return $out;
    }

    /** @internal default formatters (allow-listed fields; never headers, user agents or bodies) */
    public static function defaultFields(array $ev): array
    {
        $o = [];
        foreach (self::ALLOWED as $k) {
            $v = $ev[$k] ?? null;
            if (is_string($v)) {
                $o[$k] = self::inert($v, 512);
            } elseif (is_int($v) || (is_float($v) && is_finite($v))) {
                $o[$k] = $v;
            }
        }
        $h = $ev['identity']['hash'] ?? null;
        if (is_string($h) && preg_match('/^[0-9a-f]{64}$/D', $h) === 1) {
            $o['identity.hash'] = $h;
        }
        return $o;
    }

    public static function defaultSeverity(array $ev): string
    {
        $t = $ev['type'] ?? null;
        return $t === 'response' || $t === 'decoy_hit' || $t === 'slam_blocked' ? 'high' : (($ev['action'] ?? null) === 'blocked' ? 'medium' : 'low');
    }

    public static function defaultDescribe(array $ev): string
    {
        $s = self::truthy($ev['type'] ?? null) ? self::str($ev['type']) : 'event';
        foreach (['action', 'method', 'path'] as $k) {
            if (self::truthy($ev[$k] ?? null)) {
                $s .= ' ' . self::str($ev[$k]);
            }
        }
        return $s;
    }

    private static function truthy($v): bool
    {
        return !($v === null || $v === false || $v === '' || $v === 0 || (is_float($v) && ($v == 0.0 || is_nan($v))));
    }

    /** JavaScript Object.entries order (array-index keys ascending, then the rest in insertion order), scalar values only */
    private static function entries(array $f): array
    {
        $idx = [];
        $rest = [];
        foreach ($f as $k => $v) {
            if ($v === null || is_array($v) || is_object($v) || is_resource($v)) {
                continue;
            }
            if (is_int($k) && $k >= 0 && $k < 4294967295) {
                $idx[$k] = [(string) $k, $v];
            } else {
                $rest[] = [(string) $k, $v];
            }
        }
        ksort($idx);
        return array_merge(array_values($idx), $rest);
    }

    private static function sdValue($v): string
    {
        return strtr(self::inert($v, 512), ['\\' => '\\\\', '"' => '\\"', ']' => '\\]']);
    }

    private static function sdName($k): string
    {
        preg_match_all(self::UTF8, self::inert($k, 32), $m);
        $out = '';
        foreach ($m[0] as $c) {
            if (strlen($c) === 1) {
                $b = ord($c);
                $out .= $b >= 0x21 && $b <= 0x7E && strpbrk($c, '= ]"') === false ? $c : '_';
            } else {
                $out .= strlen($c) === 4 ? '__' : '_';
            }
        }
        return $out === '' ? '_' : $out;
    }

    private static function printUs($s, int $max, string $d): string
    {
        $out = preg_replace('/[^\x21-\x7e]/', '', self::inert($s, $max));
        return $out === '' || $out === null ? $d : $out;
    }

    /** JavaScript new Date(ts).toISOString() */
    private static function iso($ts): string
    {
        $ms = is_int($ts) ? $ts : (int) $ts; // TimeClip truncates toward zero
        $sec = intdiv($ms, 1000);
        $frac = $ms % 1000;
        if ($frac < 0) {
            $frac += 1000;
            $sec--;
        }
        $d = new \DateTimeImmutable('@' . $sec);
        $y = (int) $d->format('Y');
        $ys = $y >= 0 && $y <= 9999 ? sprintf('%04d', $y) : ($y < 0 ? '-' : '+') . sprintf('%06d', abs($y));
        return $ys . $d->format('-m-d\\TH:i:s') . sprintf('.%03dZ', $frac);
    }

    private static function clamp($v, array $r): int
    {
        [$lo, $hi, $d] = $r;
        if ($v === null || !(is_int($v) || is_float($v) || (is_string($v) && is_numeric($v))) || !is_finite((float) $v)) {
            return $d;
        }
        return (int) min($hi, max($lo, floor((float) $v)));
    }

    private static function caFile(array $o, string $name): ?string
    {
        if (!isset($o['caFile'])) {
            return null;
        }
        if (!is_string($o['caFile']) || !is_file($o['caFile']) || !is_readable($o['caFile'])) {
            throw new \InvalidArgumentException($name . ': caFile must be a readable PEM file');
        }
        return $o['caFile'];
    }
}
