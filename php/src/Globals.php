<?php

declare(strict_types=1);

namespace XDefend;

/**
 * Any PHP app (plain PHP, WordPress, any front controller): XDefend\Globals::guard() as the first line of index.php, or
 * php/prepend.php as auto_prepend_file (one php.ini line, no code change). It reads what the app will read: $_SERVER
 * (REQUEST_URI raw, the HTTP_* headers), php://input, and what PHP's parser already made of the body ($_POST, $_FILES),
 * and in block mode answers 403 / 413 / 415 / 429 / 404 / 401 itself before any app code runs.
 */
final class Globals
{
    /** the last decision in this process (observe mode: ['respond' => null, 'rule' => id|null]) */
    public static ?array $last = null;
    private static bool $done = false;
    private const FIRST_ONLY = ['age', 'authorization', 'content-length', 'content-type', 'etag', 'expires', 'from', 'host', 'if-modified-since',
        'if-unmodified-since', 'last-modified', 'location', 'max-forwards', 'proxy-authorization', 'referer', 'retry-after', 'server', 'user-agent'];

    /**
     * check this request; in block mode a match is answered here and the script ends (exit). $guard: an XDefend, or
     * its options (['mode' => 'block', ...]). Runs once per request (a second call returns the first decision).
     * Fails open: an error inside the guard lets the request through (onError is told).
     */
    public static function guard($guard = null, bool $exit = true): array
    {
        if (self::$done && self::$last !== null) {
            return self::$last;
        }
        self::$done = true;
        $pass = ['respond' => null, 'rule' => null];
        try {
            $g = $guard instanceof XDefend ? $guard : XDefend::create(is_array($guard) ? $guard : []);
        } catch (\Throwable $e) {
            self::$last = $pass;
            return $pass;
        }
        try {
            $d = $g->decide(self::info($g));
        } catch (\Throwable $e) {
            $g->onError($e);
            $d = $pass;
        }
        self::$last = $d;
        if ($d['respond']) {
            self::respond($d['respond']);
            if ($exit) {
                exit;
            }
        }
        return $d;
    }

    /** the request info from the PHP globals */
    public static function info(XDefend $g): array
    {
        $server = $_SERVER;
        $uri = $server['REQUEST_URI'] ?? null;
        if (!is_string($uri) || $uri === '') {
            $p = ($server['SCRIPT_NAME'] ?? '') . ($server['PATH_INFO'] ?? '');
            $qs = (string) ($server['QUERY_STRING'] ?? '');
            $uri = ($p === '' ? '/' : $p) . ($qs !== '' ? '?' . $qs : '');
        }
        $headers = [];
        foreach ($server as $k => $v) {
            if (is_string($k) && strncmp($k, 'HTTP_', 5) === 0 && is_string($v)) {
                $headers[Js::lower(str_replace('_', '-', substr($k, 5)))] = Js::latin1($v);
            }
        }
        foreach (['CONTENT_TYPE' => 'content-type', 'CONTENT_LENGTH' => 'content-length'] as $k => $n) {
            if (isset($server[$k]) && is_string($server[$k]) && $server[$k] !== '') {
                $headers[$n] = Js::latin1($server[$k]);
            }
        }
        $ip = self::ip($g, $server, $server['REMOTE_ADDR'] ?? null, $headers['x-forwarded-for'] ?? null);
        return self::build($g, (string) ($server['REQUEST_METHOD'] ?? 'GET'), Js::latin1($uri), $headers, $ip, $_POST,
            Body::flattenFiles($_FILES), static fn () => @fopen('php://input', 'rb'), null);
    }

    /** ipOf(server) when given (an ipOf that throws is reported and the request still checked, with no IP), else
     *  the proxyHops-th X-Forwarded-For entry from the right, else the peer */
    public static function ip(XDefend $g, $x, $peer, $xff): ?string
    {
        if ($g->ipOf) {
            try {
                $v = ($g->ipOf)($x);
                return is_string($v) && $v !== '' ? $v : null;
            } catch (\Throwable $e) {
                $g->onError($e);
                return null;
            }
        }
        return $g->ipFrom(is_string($peer) ? $peer : null, is_string($xff) ? $xff : null);
    }

    /** headers given as name => list of values, joined the way Node's http module joins them (the rules' reading) */
    public static function nodeHeaders(array $multi): array
    {
        $h = [];
        foreach ($multi as $name => $values) {
            $n = Js::lower((string) $name);
            $vals = array_map(static fn ($v) => Js::latin1((string) $v), is_array($values) ? array_values($values) : [$values]);
            if (!$vals) {
                continue;
            }
            if ($n === 'set-cookie') {
                $h[$n] = $vals;
            } elseif (in_array($n, self::FIRST_ONLY, true)) {
                $h[$n] = $vals[0];
            } else {
                $h[$n] = implode($n === 'cookie' ? '; ' : ', ', $vals);
            }
        }
        return $h;
    }

    /**
     * the info every adapter hands the guard. $post: what the app's parser made of the body (or null); $files: a flat
     * list from Body::flattenFiles (or an adapter); $openInput(): a stream of the raw body (null when there is none);
     * $rawHeaders: every value per header name (decoy canaries are checked in each).
     */
    public static function build(XDefend $g, string $method, string $url, array $headers, ?string $ip, $post, array $files, ?callable $openInput, ?array $rawHeaders): array
    {
        $info = ['method' => $method, 'url' => $url, 'headers' => $headers, 'ip' => $ip];
        if ($rawHeaders) {
            $info['rawHeaders'] = $rawHeaders;
        }
        [$kind, $enc, $unread] = Body::plan($g, $headers);
        if ($kind === null) {
            return $info;
        }
        $views = [];
        $bad = false;
        $tooLarge = false;
        $ct = $headers['content-type'] ?? '';
        $cl = Body::contentLength($headers['content-length'] ?? null);
        if ($unread === null) {
            if ($kind === 'multipart') {
                $scan = Body::startMultipart($ct, $g->maxRead, $g->maxUpload);
                if ($scan === false) {
                    $bad = true;
                } elseif ($cl !== null && $cl > $g->maxUpload) {
                    $unread = 'too-large'; // never read: the app reads it uninspected (413 in block mode)
                } else {
                    $fh = $openInput ? $openInput() : null;
                    if (is_resource($fh)) {
                        if ($scan === null) {
                            [$data, $complete] = self::readUpTo($fh, $g->maxRead + 1);
                            if ($data !== '') {
                                [$v, $u, $b] = Body::info('any', null, $data, $complete, $ct, $g->maxRead);
                                $views = $v ?? [];
                                $unread = $u;
                                $bad = $b;
                            }
                        } else {
                            while (!feof($fh)) {
                                $c = fread($fh, 65536);
                                if ($c === false || $c === '') {
                                    break;
                                }
                                $scan->feed($c);
                                if ($scan->overLimit()) {
                                    break;
                                }
                            }
                            if ($scan->overLimit()) {
                                $unread = 'too-large';
                            } elseif ($scan->seen > 0) {
                                // raw multipart bytes reached PHP code (PUT / PATCH, enable_post_data_reading=Off, a
                                // PSR-7 stream): the strict parser reads them; under POST the SAPI already consumed them
                                $scan->feed('', true);
                                [$v, $u] = $scan->result();
                                $bad = $v === null;
                                $views = $v ?? [];
                                $unread = $u;
                            }
                        }
                    }
                }
            } elseif (Body::skipRead($g, $kind, $cl)) {
                $unread = 'too-large';
            } else {
                $fh = $openInput ? $openInput() : null;
                if (is_resource($fh)) {
                    [$data, $complete] = self::readUpTo($fh, $g->maxRead + 1);
                    if ($data !== '' || !$complete) {
                        [$v, $u, $b] = Body::info($kind, $enc, $data, $complete, $ct, $g->maxRead);
                        $views = $v ?? [];
                        $unread = $u;
                        $bad = $b;
                    }
                }
            }
        }
        // what PHP's parser handed the app: inspected whatever the Content-Type or Content-Encoding said
        // at most maxRead bytes of it in all, as for any body: past that "too-large" (413 in block mode)
        $postViews = [];
        if ($post && Body::leafBytes($post) > $g->maxRead) {
            $tooLargePost = true;
        } else {
            $tooLargePost = false;
            $postViews = Body::postViews($post);
        }
        [$fileViews, $tl] = Body::fileViews($files, $g->maxRead);
        if ($fileViews === null) {
            $bad = true;
            $fileViews = [];
        }
        $tooLarge = $tl || $tooLargePost;
        $all = Body::merge($views, $postViews, $fileViews);
        if ($all) {
            $info['views'] = $all;
        }
        if ($bad) {
            $info['uninspectable'] = true;
        }
        if ($unread !== null) {
            $info['unread'] = $unread;
        } elseif ($tooLarge) {
            $info['unread'] = 'too-large';
        }
        return $info;
    }

    /** [at most $n bytes, whether that is the whole stream] */
    public static function readUpTo($fh, int $n): array
    {
        $d = '';
        while (strlen($d) < $n && !feof($fh)) {
            $c = fread($fh, min(65536, $n - strlen($d)));
            if ($c === false || $c === '') {
                break;
            }
            $d .= $c;
        }
        return [$d, strlen($d) < $n];
    }

    /** send a guard answer (status, text/plain, its headers, its text) */
    public static function respond(array $r): void
    {
        if (!headers_sent()) {
            http_response_code((int) $r['status']);
            header('Content-Type: ' . Rules::$SPEC['guard']['responses']['contentType']);
            foreach ($r['headers'] ?? [] as $k => $v) {
                header($k . ': ' . $v);
            }
        }
        echo $r['text'];
    }

    /** options from the environment, for php/prepend.php: XDEFEND_MODE, XDEFEND_DISABLE (comma list), XDEFEND_HINTS
     *  (0 / false = off), XDEFEND_PROXY_HOPS, XDEFEND_MAX_READ, XDEFEND_MAX_UPLOAD */
    public static function optionsFromEnv(): array
    {
        $env = static function (string $k) {
            $v = getenv($k);
            if ($v === false) {
                $v = $_SERVER[$k] ?? $_ENV[$k] ?? null;
            }
            return is_string($v) && $v !== '' ? $v : null;
        };
        $o = [];
        if (($m = $env('XDEFEND_MODE')) !== null) {
            $o['mode'] = Js::lower(trim($m)) === 'block' ? 'block' : 'observe';
        }
        if (($d = $env('XDEFEND_DISABLE')) !== null) {
            $o['disable'] = array_values(array_filter(array_map('trim', explode(',', $d))));
        }
        if (($h = $env('XDEFEND_HINTS')) !== null) {
            $o['hints'] = !in_array(Js::lower(trim($h)), ['0', 'false', 'off', 'no'], true);
        }
        foreach (['XDEFEND_PROXY_HOPS' => 'proxyHops', 'XDEFEND_MAX_READ' => 'maxRead', 'XDEFEND_MAX_UPLOAD' => 'maxUpload'] as $k => $n) {
            if (($v = $env($k)) !== null) {
                $o[$n] = $v;
            }
        }
        return $o;
    }

    /** for tests: let guard() run again in this process */
    public static function resetForTests(): void
    {
        self::$done = false;
        self::$last = null;
    }
}
