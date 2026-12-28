<?php

declare(strict_types=1);

namespace XDefend\Symfony;

use Symfony\Component\HttpFoundation\File\UploadedFile;
use Symfony\Component\HttpFoundation\Request;
use XDefend\Globals;
use XDefend\Js;
use XDefend\XDefend;

/**
 * The guard's info from a Symfony HttpFoundation Request (also Laravel's Illuminate\Http\Request, which extends it):
 * REQUEST_URI raw, the headers, the client IP the app reads (getClientIp, which honours your trusted proxies; with
 * proxyHops 0 and no ipOf the block is keyed on REMOTE_ADDR unless the peer is an explicitly trusted proxy, see
 * XDefend::blockSource / persist), the
 * parsed form ($request->request), the uploaded files and the raw content (read through getContent(true), so the app
 * can still read it).
 */
final class RequestInfo
{
    public static function build(XDefend $g, Request $r): array
    {
        $uri = $r->server->get('REQUEST_URI');
        if (!is_string($uri) || $uri === '') {
            $uri = $r->getRequestUri();
        }
        $multi = $r->headers->all();
        $headers = Globals::dropAliasLength(Globals::nodeHeaders($multi), $r->server->all());
        $raw = [];
        foreach ($multi as $n => $vals) {
            $raw[Js::lower((string) $n)] = array_map(static fn ($v) => Js::latin1((string) $v), (array) $vals);
        }
        if ($g->ipOf || $g->proxyHops > 0) {
            [$ip, $ipSource] = Globals::ipAndSource($g, $r, $r->server->get('REMOTE_ADDR'), $headers['x-forwarded-for'] ?? null);
        } else {
            $ip = $r->getClientIp(); // what the app reads (logs, hints); the block itself is keyed on the peer below
            $ipSource = 'peer';
        }
        $files = [];
        self::flatFiles($r->files->all(), '', $files);
        $open = static function () use ($r) {
            try {
                $res = $r->getContent(true);
            } catch (\LogicException $e) {
                $s = $r->getContent();
                $res = fopen('php://temp', 'w+b');
                fwrite($res, $s);
                rewind($res);
            }
            return $res;
        };
        // row 78: SERVER_PROTOCOL HTTP/1.x = a request with no length headers has no body (Globals::h1)
        $info = Globals::build($g, $r->getRealMethod(), Js::latin1($uri), $headers, $ip, $r->request->all(), $files, $open, $raw,
            Globals::h1($r->server->get('SERVER_PROTOCOL')));
        $info['ipSource'] = $ipSource;
        if (!$g->ipOf && $g->proxyHops <= 0) {
            // the shared-store ambiguity check judges the framework's peer (REMOTE_ADDR), never getClientIp(), and a
            // public peer is also the address the block is keyed on (getClientIp() can be forged per request when
            // every proxy is trusted); a getClientIp() that differs is reported once
            $peer = $r->server->get('REMOTE_ADDR');
            $info['peer'] = is_string($peer) ? $peer : null;
            // the peer is one of your trusted proxies: an EXPLICIT list (addresses / ranges you named) makes
            // getClientIp() the client behind it, so the block is keyed on that; a CATCH-ALL list (0.0.0.0/0, ::/0,
            // Laravel '*' / '**' or a 'REMOTE_ADDR' entry, which both put the caller's own address in the list)
            // lets any caller pick getClientIp(), see XDefend::persist()
            if (is_string($peer) && $r->isFromTrustedProxy()) {
                $info['proxyTrust'] = self::catchAll(Request::getTrustedProxies(), $peer) ? 'catchAll' : 'explicit';
            }
        }
        return $info;
    }

    /**
     * true when the trusted-proxy list trusts any caller: a /0 range, '*', '**', a literal 'REMOTE_ADDR', or a bare
     * address equal to the peer (Laravel's '*' and a 'REMOTE_ADDR' entry are turned into the caller's own address at
     * request time, which cannot be told apart from naming that one address: name a single proxy as a range, e.g.
     * 203.0.113.10/32, to have it read as explicit).
     */
    public static function catchAll(array $trusted, string $peer): bool
    {
        $p = @inet_pton($peer);
        foreach ($trusted as $t) {
            $t = trim((string) $t);
            if ($t === '*' || $t === '**' || $t === 'REMOTE_ADDR') {
                return true;
            }
            if (strpos($t, '/') !== false) {
                if (trim(substr($t, strrpos($t, '/') + 1)) === '0') {
                    return true;
                }
                continue;
            }
            if ($p !== false && @inet_pton($t) === $p) {
                return true;
            }
        }
        return false;
    }

    /** the info for a request whose reading threw (Globals::failInfo with what can still be read safely) */
    public static function failInfo($r): array
    {
        $m = null;
        $u = null;
        try {
            $m = $r->server->get('REQUEST_METHOD');
            $u = $r->server->get('REQUEST_URI');
        } catch (\Throwable $e) {
            // the request line stays '/'
        }
        return Globals::failInfo($m, $u);
    }

    private static function flatFiles(array $files, string $prefix, array &$out): void
    {
        foreach ($files as $k => $f) {
            $field = $prefix === '' ? (string) $k : $prefix . '[' . $k . ']';
            if (is_array($f)) {
                self::flatFiles($f, $field, $out);
            } elseif ($f instanceof UploadedFile) {
                $full = method_exists($f, 'getClientOriginalPath') ? $f->getClientOriginalPath() : null;
                $out[] = [$field, (string) $f->getClientOriginalName(), (string) $f->getClientMimeType(), $full, $f->getPathname(), $f->getError()];
            }
        }
    }
}
