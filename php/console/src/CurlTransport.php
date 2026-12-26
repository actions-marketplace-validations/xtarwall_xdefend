<?php

declare(strict_types=1);

namespace XDefend\Console;

/**
 * The default transport: ext-curl, several calls at once through curl_multi. Never a proxy (CURLOPT_PROXY '' and
 * NOPROXY '*': http_proxy / https_proxy / ALL_PROXY from the environment are ignored), no redirect followed (a 3xx is
 * the status), http and https only, Accept-Encoding identity and no decoding (the HMAC covers the bytes as sent), and ONE
 * deadline per call over connect, TLS, send and the whole answer (CURLOPT_TIMEOUT_MS). A body not wanted (not a 200,
 * declared or actual over 1 MB) is cut off by the write callback, never read to its end.
 */
final class CurlTransport implements Transport
{
    public function send(array $calls, float $timeoutS, int $slots, float $budgetS): array
    {
        $out = [];
        foreach ($calls as $i => $_) {
            $out[$i] = [-1, [], null];
        }
        if (!$calls) {
            return $out;
        }
        $t0 = hrtime(true);
        $stop = $t0 + (int) (max(0.0, $budgetS) * 1e9);
        $mh = curl_multi_init();
        $live = [];     // handle id => [call index, handle, state]
        $fifo = [];
        foreach ($calls as $i => $c) {
            if (!empty($c['reserved'])) {
                $this->start($mh, $live, $i, $c, $timeoutS, $stop);
            } else {
                $fifo[] = $i;
            }
        }
        $busy = 0;
        $fill = function () use (&$fifo, &$busy, $slots, $mh, &$live, $calls, $timeoutS, $stop): void {
            while ($fifo && $busy < max(1, $slots)) {
                $i = array_shift($fifo);
                $this->start($mh, $live, $i, $calls[$i], $timeoutS, $stop);
                $busy++;
            }
        };
        $fill();
        try {
            while ($live) {
                if (hrtime(true) >= $stop) {
                    break;
                }
                do {
                    $rc = curl_multi_exec($mh, $running);
                } while ($rc === CURLM_CALL_MULTI_PERFORM);
                while (($m = curl_multi_info_read($mh)) !== false) {
                    $h = $m['handle'];
                    $id = spl_object_id($h);
                    if (!isset($live[$id])) {
                        continue;
                    }
                    [$i, , $st] = $live[$id];
                    $code = (int) curl_getinfo($h, CURLINFO_RESPONSE_CODE);
                    $ok = $m['result'] === CURLE_OK;
                    $status = $code > 0 && ($ok || $st->cut) ? $code : 0;
                    $body = $ok && $status === 200 && !$st->cut ? $st->body : null;
                    $out[$i] = [$status, $st->headers, $body, (hrtime(true) - $t0) / 1e9];
                    curl_multi_remove_handle($mh, $h);
                    unset($live[$id]);
                    if (empty($calls[$i]['reserved'])) {
                        $busy--;
                    }
                }
                $fill();
                if ($live) {
                    $left = ($stop - hrtime(true)) / 1e9;
                    if ($left <= 0) {
                        break;
                    }
                    if (curl_multi_select($mh, min(0.05, $left)) === -1) {
                        usleep(1000);
                    }
                }
            }
        } finally {
            foreach ($live as [$i, $h]) {
                $out[$i] = [0, [], null]; // cut by the budget: no answer
                curl_multi_remove_handle($mh, $h);
            }
            curl_multi_close($mh);
        }
        return $out;
    }

    private function start($mh, array &$live, int $i, array $c, float $timeoutS, int $stop): void
    {
        $st = new \stdClass();
        $st->headers = [];
        $st->status = 0;
        $st->body = '';
        $st->cut = false;
        $h = curl_init();
        $hdr = ['accept-encoding: identity', 'expect:', 'connection: close'];
        foreach ($c['headers'] as $k => $v) {
            $hdr[] = $k . ': ' . $v;
        }
        $ms = (int) max(1, min($timeoutS * 1000, ($stop - hrtime(true)) / 1e6));
        $protocols = CURLPROTO_HTTP | CURLPROTO_HTTPS;
        curl_setopt_array($h, [
            CURLOPT_URL => $c['url'],
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => $c['body'],
            CURLOPT_HTTPHEADER => $hdr,
            CURLOPT_PROXY => '',
            CURLOPT_NOPROXY => '*',
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_MAXREDIRS => 0,
            CURLOPT_PROTOCOLS => $protocols,
            CURLOPT_REDIR_PROTOCOLS => $protocols,
            CURLOPT_TIMEOUT_MS => $ms,
            CURLOPT_CONNECTTIMEOUT_MS => $ms,
            CURLOPT_NOSIGNAL => true,
            CURLOPT_FORBID_REUSE => true,
            CURLOPT_FRESH_CONNECT => true,
            CURLOPT_HTTP_VERSION => CURL_HTTP_VERSION_1_1,
            CURLOPT_HEADERFUNCTION => static function ($h, string $line) use ($st): int {
                if (preg_match('~^HTTP/\S+\s+(\d{3})~', $line, $m) === 1) {
                    $st->status = (int) $m[1];
                    $st->headers = [];
                } elseif (($p = strpos($line, ':')) !== false) {
                    $st->headers[strtolower(trim(substr($line, 0, $p)))] = trim(substr($line, $p + 1));
                }
                return strlen($line);
            },
            CURLOPT_WRITEFUNCTION => static function ($h, string $chunk) use ($st): int {
                $declared = (string) ($st->headers['content-length'] ?? '');
                if ($st->status !== 200 || (preg_match('/^\d+$/D', $declared) === 1 && (float) $declared > Wire::MAX_ANSWER)
                    || strlen($st->body) + strlen($chunk) > Wire::MAX_ANSWER) {
                    $st->cut = true;
                    return 0; // aborts the transfer: the rest is never read
                }
                $st->body .= $chunk;
                return strlen($chunk);
            },
        ]);
        curl_multi_add_handle($mh, $h);
        $live[spl_object_id($h)] = [$i, $h, $st];
    }
}
