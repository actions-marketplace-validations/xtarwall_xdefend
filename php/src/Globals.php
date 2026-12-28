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
    /** the last decision made in this process (for reading only; never reused for another request) */
    public static ?array $last = null;
    /** where guard() keeps this request's decision: in $_SERVER, which lives exactly as long as the request it describes */
    public const DECISION_KEY = 'XDEFEND_DECISION';
    private const FIRST_ONLY = ['age', 'authorization', 'content-length', 'content-type', 'etag', 'expires', 'from', 'host', 'if-modified-since',
        'if-unmodified-since', 'last-modified', 'location', 'max-forwards', 'proxy-authorization', 'referer', 'retry-after', 'server', 'user-agent'];

    /**
     * check this request; in block mode a match is answered here and the script ends (exit). $guard: an XDefend, or
     * its options (['mode' => 'block', ...]). Runs once per request: the decision is kept in
     * $_SERVER['XDEFEND_DECISION'] (a second call in the same request, e.g. prepend.php then index.php, returns it), never
     * in a process static, so a worker runtime that resets $_SERVER per request gets a fresh decision each time.
     * An error while reading the request is body.uninspectable (403 in block mode), never a pass; only an XDefend that
     * cannot be created at all (bad options) lets the request through.
     */
    public static function guard(#[\SensitiveParameter] $guard = null, bool $exit = true): array
    {
        $prev = $_SERVER[self::DECISION_KEY] ?? null;
        if (is_array($prev) && array_key_exists('respond', $prev) && array_key_exists('rule', $prev)) {
            return self::$last = $prev;
        }
        $pass = ['respond' => null, 'rule' => null];
        try {
            $g = $guard instanceof XDefend ? $guard : XDefend::create(is_array($guard) ? $guard : []);
        } catch (\Throwable $e) {
            $_SERVER[self::DECISION_KEY] = $pass;
            return self::$last = $pass;
        }
        try {
            $info = self::info($g);
        } catch (\Throwable $e) {
            $g->onError($e);
            $info = self::failInfo($_SERVER['REQUEST_METHOD'] ?? null, $_SERVER['REQUEST_URI'] ?? null);
        }
        $d = $g->decide($info);
        $_SERVER[self::DECISION_KEY] = $d;
        self::$last = $d;
        if ($d['respond']) {
            if (!empty($d['tarpit'])) {
                $g->tarpit(); // CONTAIN tarpit: one bounded wait (the after-response hook runner is already registered)
            }
            self::respond($d['respond']);
            if ($exit) {
                exit;
            }
        } elseif (PHP_SAPI !== 'cli' && ($trip = $g->tripwire()) !== null) {
            // RESPONSE TRIPWIRE (opt-in): an output-buffer handler scans what the app sends (TripBuffer). In block mode
            // the app sees no Range / If-Range / Accept-Charset and Accept-Encoding: identity in $_SERVER, so the body it
            // writes is whole and plain (getallheaders() still shows the client's originals: a residual).
            try {
                $block = $g->mode() === 'block';
                if ($block) {
                    foreach (Tripwire::STRIP as $h) {
                        unset($_SERVER['HTTP_' . strtoupper(str_replace('-', '_', $h))]);
                    }
                    $_SERVER['HTTP_ACCEPT_ENCODING'] = 'identity';
                    $acc = $_SERVER['HTTP_ACCEPT'] ?? null;
                    if (is_string($acc) && stripos($acc, 'charset') !== false) {
                        $_SERVER['HTTP_ACCEPT'] = Tripwire::stripAcceptCharset($acc);
                    }
                }
                if (!TripBuffer::start($trip, $info, $block)) {
                    $trip->notScannable($info, 'buffer', 'output buffering unavailable');
                }
            } catch (\Throwable $e) {
                $g->onError($e);
            }
        }
        return $d;
    }

    /** the info for a request whose reading threw: uninspectable (403 in block mode), checked on its request line only */
    public static function failInfo($method, $url): array
    {
        return ['method' => is_string($method) && $method !== '' ? $method : 'GET', 'url' => is_string($url) && $url !== '' ? Js::latin1($url) : '/',
            'headers' => [], 'ip' => null, 'uninspectable' => true, 'requestUnread' => true];
    }

    /**
     * the headers PHP code can read from $_SERVER, as Symfony's ServerBag::getHeaders() builds them: HTTP_*, CONTENT_TYPE
     * / CONTENT_LENGTH / CONTENT_MD5, and Authorization from HTTP_AUTHORIZATION, else REDIRECT_HTTP_AUTHORIZATION (Apache +
     * FPM rewrites), else PHP_AUTH_USER / PHP_AUTH_PW (mod_php Basic) rebuilt as Basic, else PHP_AUTH_DIGEST.
     * [headers, every Authorization value found (for the decoy canaries)]
     */
    /**
     * AUTO-SEC-W11D2 4: a framework header bag built from $_SERVER-style params (Symfony ServerBag, a PSR-7 request made
     * from globals) folds a client header "Content_Length" (HTTP_CONTENT_LENGTH) into content-length, and when the real
     * CONTENT_LENGTH is there too, whichever key comes later in the params wins (under FPM usually the client's).
     * AUTO-SEC-W11D2 6: whenever HTTP_CONTENT_LENGTH is present, content-length comes ONLY from the real CONTENT_LENGTH
     * (the length the server framed the body by), or is dropped when there is none. Servers whose params carry neither
     * (ReactPHP, RoadRunner, Swoole) keep the header they parsed.
     */
    public static function dropAliasLength(array $headers, array $server): array
    {
        if (isset($server['HTTP_CONTENT_LENGTH'])) {
            $real = $server['CONTENT_LENGTH'] ?? null;
            if (is_int($real)) {
                $headers['content-length'] = (string) $real;
            } elseif (is_string($real) && $real !== '') {
                $headers['content-length'] = Js::latin1($real);
            } else {
                unset($headers['content-length']);
            }
        }
        return $headers;
    }

    public static function serverHeaders(array $server): array
    {
        $headers = [];
        foreach ($server as $k => $v) {
            // a client header "Content_Length" / "Content_Type" folds to HTTP_CONTENT_LENGTH / HTTP_CONTENT_TYPE: the
            // length and type come only from the real CONTENT_LENGTH / CONTENT_TYPE (AUTO-SEC-W11D2 4)
            if (is_string($k) && strncmp($k, 'HTTP_', 5) === 0 && is_string($v) && $k !== 'HTTP_CONTENT_LENGTH' && $k !== 'HTTP_CONTENT_TYPE') {
                $headers[Js::lower(str_replace('_', '-', substr($k, 5)))] = Js::latin1($v);
            }
        }
        foreach (['CONTENT_TYPE' => 'content-type', 'CONTENT_LENGTH' => 'content-length', 'CONTENT_MD5' => 'content-md5'] as $k => $n) {
            if (isset($server[$k]) && is_string($server[$k]) && $server[$k] !== '') {
                $headers[$n] = Js::latin1($server[$k]);
            }
        }
        $auth = [];
        $str = static fn ($k) => isset($server[$k]) && is_string($server[$k]) && $server[$k] !== '' ? $server[$k] : null;
        foreach (['HTTP_AUTHORIZATION', 'REDIRECT_HTTP_AUTHORIZATION'] as $k) {
            if (($v = $str($k)) !== null) {
                $auth[] = Js::latin1($v);
            }
        }
        if (($u = $str('PHP_AUTH_USER')) !== null) {
            $auth[] = Js::latin1('Basic ' . base64_encode($u . ':' . ($str('PHP_AUTH_PW') ?? '')));
        }
        if (($v = $str('PHP_AUTH_DIGEST')) !== null) {
            $auth[] = Js::latin1($v);
        }
        $auth = array_values(array_unique($auth));
        if ($auth && !isset($headers['authorization'])) {
            $headers['authorization'] = $auth[0];
        }
        return [$headers, $auth];
    }

    /**
     * row 78: the server says the request came over HTTP/1.0 or 1.1 (SERVER_PROTOCOL, matched exactly; HTTP/2.0, a
     * missing value or anything else is no signal). There a request with neither Content-Length nor Transfer-Encoding
     * has no body at all (RFC 9112 section 6.3), so nothing can have been drained before the guard. Never use a PSR-7
     * getProtocolVersion(): Nyholm and Guzzle default it to '1.1' whatever the transport was.
     */
    public static function h1($protocol): bool
    {
        return $protocol === 'HTTP/1.1' || $protocol === 'HTTP/1.0';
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
        [$headers, $auth] = self::serverHeaders($server);
        [$ip, $src] = self::ipAndSource($g, $server, $server['REMOTE_ADDR'] ?? null, $headers['x-forwarded-for'] ?? null);
        return ['ipSource' => $src] + self::build($g, (string) ($server['REQUEST_METHOD'] ?? 'GET'), Js::latin1($uri), $headers, $ip, $_POST,
            Body::flattenFiles($_FILES), static fn () => @fopen('php://input', 'rb'), count($auth) > 1 ? ['authorization' => $auth] : null,
            self::h1($server['SERVER_PROTOCOL'] ?? null));
    }

    /** [ip(), where it came from: 'ipOf' | 'xff' (the proxyHops-th entry) | 'peer' (proxyHops 0, or too few entries)] */
    public static function ipAndSource(XDefend $g, $x, $peer, $xff): array
    {
        if ($g->ipOf) {
            return [self::ip($g, $x, $peer, $xff), 'ipOf'];
        }
        $v = $g->ipFromXff(is_string($xff) ? $xff : null);
        return $v !== null ? [$v, 'xff'] : [is_string($peer) ? $peer : null, 'peer'];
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
    public static function build(XDefend $g, string $method, string $url, array $headers, ?string $ip, $post, array $files, ?callable $openInput, ?array $rawHeaders, bool $noBody = false): array
    {
        $info = ['method' => $method, 'url' => $url, 'headers' => $headers, 'ip' => $ip];
        if ($rawHeaders) {
            $info['rawHeaders'] = $rawHeaders;
        }
        try {
            return self::withBody($g, $info, $headers, $post, $files, $openInput, $noBody);
        } catch (\Throwable $e) {
            // a throw while reading the body (a key PHP cannot hold, a broken stream, a parser error): never a pass
            $g->onError($e);
            $info['uninspectable'] = true;
            return $info;
        }
    }

    private static function withBody(XDefend $g, array $info, array $headers, $post, array $files, ?callable $openInput, bool $noBody): array
    {
        [$kind, $enc, $unread] = Body::plan($g, $headers);
        if ($kind === null) {
            return $info;
        }
        $views = [];
        $bad = false;
        $tooLarge = false;
        $unscanned = false; // a part the guard could not fully inspect (opaque binary): strict uploads turns it into body.unscanned
        $short = false; // no input, or fewer bytes than Content-Length: unread for a slammed body rule (bodyUnread)
        $ct = $headers['content-type'] ?? '';
        $cl = Body::contentLength($headers['content-length'] ?? null);
        // failClosedUnknownLength (AUTO-SEC-W11D2 3, 5): no Content-Length and no Transfer-Encoding, yet a Content-Type
        // says the request has a body; when no bytes reach the guard (an earlier reader drained it: a non-seekable PSR-7
        // stream, HTTP/2) the body is of unknown length (a flag the core reads only with the option on)
        $noLength = trim((string) ($headers['content-length'] ?? ''), " \t") === '' && trim((string) ($headers['transfer-encoding'] ?? ''), " \t") === '';
        if ($unread === null) {
            if ($kind === 'multipart') {
                $scan = Body::startMultipart($ct, $g->maxRead, $g->maxUpload);
                if ($scan === false) {
                    $bad = true;
                } elseif ($cl !== null && $cl > $g->maxUpload) {
                    // never read: the app reads it uninspected. Hard size cap; strict + body.too-large off still fails
                    // closed so an un-scanned over-cap body is not released (F5 sibling).
                    $unread = $g->strictUploads() && !$g->tooLargeOn() && $g->unscannedOn() ? 'unscanned' : 'too-large';
                } else {
                    $fh = $openInput ? $openInput() : null;
                    if (is_resource($fh)) {
                        if ($scan === null) {
                            [$data, $complete] = self::readUpTo($fh, $g->maxRead + 1);
                            if ($data !== '') {
                                $bi = Body::info('any', null, $data, $complete, $ct, $g->maxRead);
                                [$v, $u, $b] = $bi;
                                $views = $v ?? [];
                                $unread = $u;
                                $bad = $b;
                                $unscanned = $unscanned || ($bi[3] ?? false);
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
                                // stopped at maxUpload: strict + body.too-large off still fails closed (F5 sibling)
                                $unread = $g->strictUploads() && !$g->tooLargeOn() && $g->unscannedOn() ? 'unscanned' : 'too-large';
                            } elseif ($scan->seen > 0) {
                                // raw multipart bytes reached PHP code (PUT / PATCH, enable_post_data_reading=Off, a
                                // PSR-7 stream): the strict parser reads them; under POST the SAPI already consumed them
                                $scan->feed('', true);
                                [$v, $u] = $scan->result();
                                $bad = $v === null;
                                $views = $v ?? [];
                                // a scanned multipart body past the read budget is a part not fully inspected: carry it
                                // in $tooLarge (the "past the budget" bucket), NOT $unread, so strict uploads can fail
                                // it closed as body.unscanned INDEPENDENTLY of body.too-large (F5). The pre-read
                                // maxUpload/overLimit too-large above stays in $unread, untouched.
                                $tooLarge = $tooLarge || $u === 'too-large';
                                $unscanned = $unscanned || $scan->unscanned();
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
                    $short = $complete && $cl !== null && strlen($data) < $cl && !$post;
                    if ($data !== '' || !$complete) {
                        $bi = Body::info($kind, $enc, $data, $complete, $ct, $g->maxRead);
                        [$v, $u, $b] = $bi;
                        $views = $v ?? [];
                        $unread = $u;
                        $bad = $b;
                        $unscanned = $unscanned || ($bi[3] ?? false);
                    }
                } else {
                    $short = $cl !== null && $cl > 0 && !$post; // a body was declared and there is no input to read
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
        [$fileViews, $tl, $fileUnscanned] = Body::fileViews($files, $g->maxRead);
        if ($fileViews === null) {
            $bad = true;
            $fileViews = [];
        }
        // accumulate: a raw-path over-budget signal ($tooLarge set at the multipart scan above, on PUT/PATCH/PSR-7
        // streams where $_POST/$_FILES are empty) must NOT be discarded by a plain assignment, or the raw body is
        // released (F5: PHP raw PUT regressed 413->200). Fold it in, as $unscanned already does on the next line.
        $tooLarge = $tooLarge || $tl || $tooLargePost;
        $unscanned = $unscanned || $fileUnscanned;
        $all = Body::merge($views, $postViews, $fileViews);
        if ($all) {
            $info['views'] = $all;
        } elseif (!$bad && $noLength && !$noBody && trim((string) $ct) !== '') {
            // no bytes reached the guard (see $noLength). $noBody (row 78): the adapter has a trustworthy signal that a
            // request with no length headers has no body (HTTP/1.x, a seekable PSR-7 body read from offset 0), so the
            // Content-Type heuristic is not needed and a genuinely empty POST passes
            $info['lengthUnknown'] = true;
        }
        if ($bad) {
            $info['uninspectable'] = true;
        }
        // A pre-read unread ($unread: encoding, or a maxUpload/overLimit mark the guard never read) keeps its own
        // answer. Otherwise, under strict uploads, a part the guard could not fully inspect — an opaque binary part
        // ($unscanned) OR a scanned field past the read budget ($tooLarge, within maxUpload) — fails closed as
        // body.unscanned (403) ENABLED-AWARE: only when that rule is on, so the downstream gate cannot drop the block.
        // When body.unscanned is off the too-large signal keeps its own answer (413 if that rule is on), so disabling
        // body.unscanned loses no too-large block (F5). Outside strict, too-large stands.
        // body.encoding disabled: an unknown Content-Encoding is no answer of its own, so fall through to the
        // too-large / unscanned checks below (an oversized $_POST stays 413, never an uninspected pass)
        if ($unread === 'encoding' && !$g->encodingOn()) {
            $unread = null;
            $info['bodyUnread'] = true; // still unread for a slammed body rule (XDefend::bodyUnread)
        }
        if ($unread !== null) {
            $info['unread'] = $unread;
        } elseif (!$bad && $g->strictUploads() && $g->unscannedOn() && ($unscanned || $tooLarge)) {
            $info['unread'] = 'unscanned';
        } elseif ($tooLarge) {
            $info['unread'] = 'too-large';
        }
        // an opaque binary body or part, or a body shorter than declared / with no input: no rule read it; a slammed
        // body-reading rule refuses it (403 body.unscanned, any mode); nothing changes without a slam
        if (($unscanned && ($info['unread'] ?? null) !== 'unscanned') || $short) {
            $info['bodyUnread'] = true;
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
     *  (0 / false = off), XDEFEND_PROXY_HOPS, XDEFEND_MAX_READ, XDEFEND_MAX_UPLOAD, and the response tripwire:
     *  XDEFEND_TRIPWIRE_MARKERS (comma list) or XDEFEND_TRIPWIRE_MARKERS_FILE (one per line), XDEFEND_TRIPWIRE_MAX_SCAN
     *  (see tripwireFromEnv; a bad tripwire setting is logged and leaves only the tripwire off), and the shared store
     *  for decoy blocks and rate limits: XDEFEND_SHARED_STATE (0 / false / off = per-process state only; 1 / true / on
     *  = on even under plain CLI; file = the file store; apcu = APCu, opt-in only) and XDEFEND_SHARED_STATE_DIR (the
     *  folder of the file store and of the HMAC key), and decoy routes: XDEFEND_DECOYS (comma list of exact paths, see
     *  decoysFromEnv; a bad entry is skipped on its own and named in the log, the valid ones stay on; past 256 the
     *  first 256 stay on). A bad tripwire or decoy setting is
     *  logged once per process, and once per 24 h across requests with the shared store (logOnce), not per request */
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
        $ss = $env('XDEFEND_SHARED_STATE');
        $ssDir = $env('XDEFEND_SHARED_STATE_DIR');
        $ssv = $ss !== null ? Js::lower(trim($ss)) : null;
        if ($ssv !== null && in_array($ssv, ['0', 'false', 'off', 'no'], true)) {
            $o['sharedState'] = false;
        } elseif ($ssv === 'apcu' || $ssv === 'file') {
            // APCu only by this explicit opt-in (safe only with a single-tenant FPM pool); 'file' is the default
            $o['sharedState'] = ['backend' => $ssv] + ($ssDir !== null ? ['dir' => $ssDir] : []);
        } elseif ($ssDir !== null) {
            $o['sharedState'] = ['dir' => $ssDir];
        } elseif ($ssv !== null && in_array($ssv, ['1', 'true', 'on', 'yes'], true)) {
            $o['sharedState'] = true;
        }
        $dr = self::decoysFromEnv($env, $problem);
        if ($dr !== null) {
            $o['decoys'] = $dr;
        }
        if ($problem !== null) {
            // 0.1.9 item 18: a bad entry is skipped on its own (the valid ones stay on, never the whole guard off for a
            // typo); the message names the skipped entries and is logged once (see logOnce)
            self::logOnce($problem, $o['sharedState'] ?? null);
        }
        try {
            $t = self::tripwireFromEnv($env);
            if ($t !== null) {
                $o['responseTripwire'] = $t;
            }
        } catch (\InvalidArgumentException $e) {
            // never silently ignored, and never the whole guard off for a tripwire typo (a bad option to
            // XDefend::create would let every request through): the message names the variable and entry, never a marker
            self::logOnce($e->getMessage() . '; the response tripwire is OFF (the request guard still runs)', $o['sharedState'] ?? null);
        }
        return $o;
    }

    /**
     * write a bad-setting message to the error log once, not on every request (0.1.9 item 17: prepend.php reads the
     * environment per request, so a bad XDEFEND_DECOYS entry flooded FPM logs): once per process, and with the shared
     * store this environment selects, once per 24 h across requests and workers (a marker file in the store folder, as
     * SharedState::tellOnce does for the store's own warnings). Fails open: no usable store means the per-process part only.
     * The store is only opened here, on the bad-setting path; a good environment costs nothing.
     */
    private static function logOnce(string $msg, $sharedState): void
    {
        $store = null;
        try {
            $store = SharedState::fromOption($sharedState);
        } catch (\Throwable $e) {
            // a bad store setting is XDefend::create's to report; here it only means per-process
        }
        SharedState::tellOnce(static function (\Throwable $e): void {
            error_log('[xdefend] ' . $e->getMessage());
        }, $msg, $store);
    }

    /** most decoy routes XDEFEND_DECOYS takes, and the longest one in bytes */
    public const ENV_DECOYS_MAX = 256;
    public const ENV_DECOY_MAX_BYTES = 2048;

    /**
     * decoy routes from the environment (0.1.8 item 9): XDEFEND_DECOYS="/admin-old,/wp-login.php", a comma-separated list
     * of exact request paths (no query string: '/admin-old?x=1' still matches '/admin-old'; a path with a query or
     * fragment is refused). Each entry is trimmed; blanks and repeats are dropped; each must start with '/', hold no
     * whitespace, control character, '?' or '#', not be '/' alone (every home-page visitor would be blocked), and be at
     * most ENV_DECOY_MAX_BYTES; at most ENV_DECOYS_MAX entries.
     * A touch answers 404 and, with the shared store, the source's next request 403 (the decoyId is 'env:' + the path).
     * 0.1.9 item 18: a bad entry is SKIPPED on its own (the valid entries stay on), and past ENV_DECOYS_MAX the first
     * ENV_DECOYS_MAX stay on; $problem is then set to one message naming the variable and the skipped entry numbers (never
     * the entry text: it may hold control characters), else null. Null when unset, blank, or no entry is valid.
     * @param callable(string): ?string $env
     */
    public static function decoysFromEnv(callable $env, ?string &$problem = null): ?array
    {
        $problem = null;
        $v = $env('XDEFEND_DECOYS');
        if ($v === null) {
            return null;
        }
        $routes = [];
        $bad = [];
        $over = 0;
        foreach (explode(',', $v) as $i => $p) {
            $p = trim($p);
            if ($p === '' || isset($routes[$p])) {
                continue;
            }
            if ($p[0] !== '/' || $p === '/' || strlen($p) > self::ENV_DECOY_MAX_BYTES || preg_match('/[\x00-\x20\x7f?#]/', $p)) {
                $bad[] = $i + 1;
                continue;
            }
            if (count($routes) >= self::ENV_DECOYS_MAX) {
                $over++;
                continue;
            }
            $routes[$p] = ['path' => $p, 'decoyId' => 'env:' . $p];
        }
        $parts = [];
        if ($bad) {
            $n = count($bad);
            $list = implode(', ', array_slice($bad, 0, 10)) . ($n > 10 ? ' and ' . ($n - 10) . ' more' : '');
            $parts[] = 'XDEFEND_DECOYS ' . ($n === 1 ? 'entry ' : 'entries ') . $list . ' skipped: a decoy route is a path starting'
                . ' with /, not / alone (the home page; no spaces, control characters, ? or #), at most ' . self::ENV_DECOY_MAX_BYTES . ' bytes';
        }
        if ($over > 0) {
            $parts[] = 'XDEFEND_DECOYS: at most ' . self::ENV_DECOYS_MAX . ' decoy routes, the first ' . self::ENV_DECOYS_MAX
                . ' are on and ' . $over . ' more skipped';
        }
        if ($parts) {
            $problem = implode('; ', $parts) . ($routes ? '; the other decoy routes stay on' : '; the decoy routes are OFF')
                . ' (the request guard still runs)';
        }
        return $routes ? ['routes' => array_values($routes)] : null;
    }

    /**
     * the response tripwire from the environment (same rules as the front door's XDEFEND_TRIPWIRE_* settings):
     * XDEFEND_TRIPWIRE_MARKERS (comma-separated) or XDEFEND_TRIPWIRE_MARKERS_FILE (one marker per line; blank lines and
     * lines starting with '#' skipped; at most 1 MiB), not both; each marker at least 8 characters and at most 512 bytes
     * in UTF-8, at most 256; XDEFEND_TRIPWIRE_MAX_SCAN a whole number from 256 to 262144, only with markers, and no
     * shorter than the longest marker. Null when no marker is set; throws InvalidArgumentException (naming the variable
     * and the entry number, never a marker) on a bad setting. Markers are never logged.
     * @param callable(string): ?string $env
     */
    public static function tripwireFromEnv(callable $env): ?array
    {
        $name = 'XDEFEND_TRIPWIRE_MARKERS';
        $fileName = $name . '_FILE';
        $inline = $env($name);
        $path = $env($fileName);
        $given = static fn (?string $v): bool => $v !== null && trim($v) !== '';
        if ($given($inline) && $given($path)) {
            throw new \InvalidArgumentException("set $name or $fileName, not both");
        }
        $from = $name;
        $items = [];
        if ($given($path)) {
            $from = $fileName;
            $p = trim((string) $path);
            $size = @filesize($p);
            if ($size === false || !is_file($p) || !is_readable($p)) {
                throw new \InvalidArgumentException("$fileName: cannot read " . substr($p, 0, 200));
            }
            if ($size > 1048576) {
                throw new \InvalidArgumentException("$fileName: the file is larger than 1048576 bytes");
            }
            $buf = @file_get_contents($p);
            if ($buf === false) {
                throw new \InvalidArgumentException("$fileName: cannot read " . substr($p, 0, 200));
            }
            if (str_starts_with($buf, "\xEF\xBB\xBF")) {
                $buf = substr($buf, 3);
            }
            foreach (preg_split('/\r?\n/', $buf) as $l) {
                $l = trim($l);
                if ($l !== '' && $l[0] !== '#') {
                    $items[] = $l;
                }
            }
        } elseif ($given($inline)) {
            $items = array_values(array_filter(array_map('trim', explode(',', (string) $inline)), static fn ($x) => $x !== ''));
        }
        if (count($items) > Tripwire::MARKER_COUNT) {
            throw new \InvalidArgumentException("$from: at most " . Tripwire::MARKER_COUNT . ' markers (got ' . count($items) . ')');
        }
        foreach ($items as $i => $m) {
            $chars = preg_match('//u', $m) === 1 ? Js::len($m) : -1;
            if ($chars < Tripwire::MARKER_MIN || strlen($m) > Tripwire::MARKER_MAX) {
                throw new \InvalidArgumentException("$from: entry " . ($i + 1) . ($chars < 0 ? ' is not valid UTF-8' : " is $chars characters")
                    . '; each marker must be ' . Tripwire::MARKER_MIN . '-' . Tripwire::MARKER_MAX . ' characters and at most '
                    . Tripwire::MARKER_MAX . ' bytes in UTF-8 (this one is ' . strlen($m) . ' bytes)');
            }
        }
        $markers = array_values(array_unique($items));
        $maxScan = Tripwire::MAX_SCAN['default'];
        $ms = $env('XDEFEND_TRIPWIRE_MAX_SCAN');
        if ($given($ms)) {
            if (!$markers) {
                throw new \InvalidArgumentException("XDEFEND_TRIPWIRE_MAX_SCAN is set but no markers are ($name or $fileName)");
            }
            $v = trim((string) $ms);
            if (preg_match('/^\d{1,7}$/', $v) !== 1 || (int) $v < Tripwire::MAX_SCAN['min'] || (int) $v > Tripwire::MAX_SCAN['max']) {
                throw new \InvalidArgumentException('XDEFEND_TRIPWIRE_MAX_SCAN must be a whole number from ' . Tripwire::MAX_SCAN['min'] . ' to '
                    . Tripwire::MAX_SCAN['max'] . ' (got "' . substr(preg_replace('/[^\x20-\x7e]/', '?', $v), 0, 40) . '")');
            }
            $maxScan = (int) $v;
        }
        if (!$markers) {
            return null;
        }
        $longest = max(array_map('strlen', $markers));
        if ($longest > $maxScan) {
            throw new \InvalidArgumentException("$from: a marker is $longest bytes, longer than XDEFEND_TRIPWIRE_MAX_SCAN ($maxScan): it could never be found");
        }
        return ['markers' => $markers, 'maxScan' => $maxScan];
    }

    /** for tests: let guard() run again for the same $_SERVER */
    public static function resetForTests(): void
    {
        unset($_SERVER[self::DECISION_KEY]);
        self::$last = null;
    }
}
