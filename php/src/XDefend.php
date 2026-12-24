<?php

declare(strict_types=1);

namespace XDefend;

/**
 * The XDefend in-app guard, ported from guard.js: local-only (no reporter, no console, no network code).
 *
 * XDefend::create(['mode' => 'block'])->decide($info) checks one request against the rules in your own process. In
 * "observe" mode (the default) a match lets the request through and records the rule; in "block" mode it is answered
 * 403, a source that keeps matching gets 429 for a while, and a source that touched one of your decoys gets 403 for
 * blockSeconds. Any error inside the guard lets the request through (fail open; onError is told), except a regex
 * engine error on request input, which is answered as body.uninspectable (never a silent pass).
 *
 * The 429 / decoy-block tables live in this object. Under PHP-FPM, mod_php, CGI or `php -S` every request starts with
 * fresh state, so there they are also kept in a shared store (SharedState: a locked file, APCu by opt-in; option
 * sharedState, on by default in those SAPIs, off under plain CLI where a long-running server keeps this object).
 */
final class XDefend
{
    public const MAX_READ_LIMIT = 64 * 1024 * 1024;
    public const MAX_UPLOAD = 25 * 1024 * 1024;
    private const CONSOLE_OPTIONS = ['consoleUrl', 'orgId', 'tripKey', 'fetch', 'reporter', 'trap'];
    private const KNOWN = ['mode', 'allowBlock', 'disable', 'decoys', 'blockSeconds', 'rateLimit', 'inspectBody', 'maxBody', 'maxRead',
        'maxUpload', 'ipOf', 'proxyHops', 'maxSources', 'strictUploads', 'hints', 'now', 'onError',
        'onEvent', 'denyList', 'identityOf', 'identityTimeoutMs', 'responseTripwire', 'sharedState'];
    // identityOf's result is bounded by this many ms in the async ports (guard.js IDENTITY_TIMEOUT_MS). PHP has no
    // async/threads, so identityOf is called synchronously and this is accepted for PARITY only (clamped, never raced).
    private const IDENTITY_TIMEOUT_MS = ['default' => 50, 'min' => 1, 'max' => 5000];
    /** what onError is told (once) about the shared store's source address */
    public const MSG_SKIPPED = 'xdefend: shared block skipped: set proxyHops or ipOf';
    public const MSG_FEW_HOPS = 'xdefend: shared block skipped: fewer X-Forwarded-For entries than proxyHops and the peer is not public';
    public const MSG_FORWARDED = 'xdefend: forwarding headers seen from a public peer: set proxyHops or ipOf';
    public const MSG_PEER_DIFFERS = 'xdefend: getClientIp() differs from REMOTE_ADDR; the shared block is keyed on REMOTE_ADDR: set proxyHops or ipOf';
    public const MSG_CATCH_ALL = 'xdefend: catch-all trusted proxies: cross-request blocking off; set proxyHops or ipOf';
    public const MSG_TRUSTED_SHARED = 'xdefend: shared block skipped: the client behind your trusted proxy is a shared address (private, CGNAT or a CDN edge): trust that hop too or set proxyHops or ipOf';
    public const MSG_AFTER_TRUST_PROXIES = 'xdefend: forwarding headers from a private or CDN edge peer and no trusted proxies yet: register XDefend after TrustProxies or set proxyHops/ipOf';
    /** request headers that mean a proxy (or a caller posing as one) chose the client address or the request's origin */
    private const FORWARDING = ['forwarded', 'x-real-ip', 'x-original-forwarded-for', 'cf-connecting-ip', 'true-client-ip',
        'x-client-ip', 'x-cluster-client-ip', 'fastly-client-ip'];
    public const MSG_TRUSTED_NO_FWD = 'xdefend: shared block skipped: a trusted proxy sent no client address';
    /**
     * Cloudflare's published edge ranges, as served at https://www.cloudflare.com/ips-v4 and /ips-v6 on 2026-12-24.
     * A static list on purpose (the guard makes no network calls). A peer in these ranges is a CDN edge, shared by
     * every visitor on it, so with proxyHops 0 and no ipOf a block is never shared for it. Update with the source.
     */
    public const EDGE_V4 = ['173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18',
        '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15',
        '104.16.0.0/13', '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22'];
    public const EDGE_V6 = ['2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32', '2405:8100::/32',
        '2a06:98c0::/29', '2c0f:f248::/32'];
    private static bool $hinted = false;

    private string $localMode;
    private bool $allowBlock;
    private bool $hints;
    /** @var list<string> */
    private array $rules;
    private bool $uninspectableOn;
    private bool $tooLargeOn;
    private bool $encodingOn;
    private bool $unscannedOn;
    private bool $strictUploads;
    private ?DecoyGuard $decoys;
    private float $blockMs;
    private ?array $rl;
    public bool $inspectBody;
    private $maxBody;
    public int $maxRead;
    public int $maxUpload;
    /** @var callable */
    private $clock;
    private float $lastNow = 0;
    /** @var callable|null */
    private $userOnError;
    public int $proxyHops;
    private float $maxSources;
    /** @var callable|null */
    public $ipOf;
    private array $blocked = [];
    private \SplMinHeap $heap;
    private array $holds = [];
    private array $counts = [];
    private array $nets = [];
    private array $bucket = ['tokens' => 0.0, 'at' => 0.0];
    /** @var callable|null the local, fast, PII-light event sink (opt-in, default off); never network, never async */
    private $onEvent = null;
    private ?Tripwire $trip = null;
    private ?SharedState $store = null;
    /** @var array<string,true>|null the opaque deny-list as a set (null = feature off) */
    private ?array $denySet = null;
    /** @var callable|null returns the request's opaque identity token(s) (null = feature off) */
    private $identityOf = null;
    private bool $identityDeny = false;
    private float $identityTimeoutMs;

    public static function create(#[\SensitiveParameter] array $options = []): self
    {
        return new self($options);
    }

    public function __construct(#[\SensitiveParameter] array $o = [])
    {
        Rules::load();
        $g = Rules::$SPEC['guard'];
        $given = array_values(array_intersect(array_keys(array_filter($o, static fn ($v) => $v !== null)), self::CONSOLE_OPTIONS));
        if ($given) {
            throw new \InvalidArgumentException('xdefend: ' . implode(', ', $given) . ': the PHP guard is local-only (no console reporter); leave them out');
        }
        $unknown = array_diff(array_keys($o), self::KNOWN);
        if ($unknown) {
            throw new \InvalidArgumentException('xdefend: unknown option(s): ' . implode(', ', $unknown));
        }
        $this->localMode = ($o['mode'] ?? null) === 'block' ? 'block' : 'observe';
        $this->allowBlock = ($o['allowBlock'] ?? null) !== false;
        $this->hints = ($o['hints'] ?? null) !== false;
        $off = array_map('strval', (array) ($o['disable'] ?? []));
        $this->rules = array_values(array_filter(Rules::$IDS, static fn ($id) => !in_array($id, $off, true)));
        $this->uninspectableOn = !in_array(Rules::UNINSPECTABLE, $off, true);
        $this->tooLargeOn = !in_array(Rules::TOO_LARGE, $off, true);
        $this->encodingOn = !in_array(Rules::ENCODING, $off, true);
        $this->unscannedOn = !in_array(Rules::UNSCANNED, $off, true);
        $this->strictUploads = ($o['strictUploads'] ?? null) === true; // opt-in, default off
        $d = $o['decoys'] ?? null;
        $this->decoys = $d instanceof DecoyGuard ? $d : (is_array($d) ? new DecoyGuard($d) : null);
        $this->blockMs = self::clamp($o['blockSeconds'] ?? null, $g['blockSeconds']) * 1000;
        $rl = $o['rateLimit'] ?? null;
        if ($rl === false) {
            $this->rl = null;
        } else {
            $rl = is_array($rl) ? $rl : [];
            $this->rl = [
                'matches' => self::clamp($rl['matches'] ?? null, $g['rateLimit']['matches']),
                'perMs' => self::clamp($rl['perSeconds'] ?? null, $g['rateLimit']['perSeconds']) * 1000,
                'holdMs' => self::clamp($rl['holdSeconds'] ?? null, $g['rateLimit']['holdSeconds']) * 1000,
            ];
        }
        $this->inspectBody = ($o['inspectBody'] ?? null) !== false;
        $this->maxBody = $o['maxBody'] ?? null;
        $mr = self::jsNumber($o['maxRead'] ?? null);
        $this->maxRead = is_finite($mr) ? (int) max(1, min($mr, self::MAX_READ_LIMIT)) : (int) $g['bodyReadCap'];
        $mu = self::jsNumber($o['maxUpload'] ?? null);
        $this->maxUpload = is_finite($mu) ? (int) max(1, min($mu, PHP_INT_MAX / 2)) : self::MAX_UPLOAD;
        $this->clock = is_callable($o['now'] ?? null) ? $o['now'] : static fn () => microtime(true) * 1000;
        $this->userOnError = is_callable($o['onError'] ?? null) ? $o['onError'] : null;
        $this->proxyHops = (int) self::clamp($o['proxyHops'] ?? null, $g['proxyHops']);
        $this->maxSources = self::clamp($o['maxSources'] ?? null, $g['maxSources']);
        $this->ipOf = is_callable($o['ipOf'] ?? null) ? $o['ipOf'] : null;

        // onEvent (opt-in, default OFF): a local sink called once per security event with only the minimal, PII-light
        // fields (never a body, never a query). It stays out of the guard's network story (there is none) and adds none.
        // No onEvent = nothing happens, zero overhead. Unlike ipOf/onError, a non-callable (non-null) onEvent is REFUSED.
        $onEvent = $o['onEvent'] ?? null;
        if ($onEvent !== null && !is_callable($onEvent)) {
            throw new \InvalidArgumentException('xdefend: onEvent must be a function');
        }
        $this->onEvent = $onEvent;
        // RESPONSE TRIPWIRE (opt-in, default OFF): see Tripwire. Throws on a misconfigured option (as guard.js does).
        $this->trip = Tripwire::create($this, $o['responseTripwire'] ?? null);

        // IDENTITY DENY-LIST (opt-in, default OFF): block an inbound request whose identity token(s) are on the
        // operator's own local deny-list. The guard does no crypto and never sees a raw identity: identityOf(info)
        // returns the already-opaque token(s) (hash them with Identity::hashIdentity) in the SAME form the deny-list
        // holds. The list is a snapshot taken once here; updating it means building a new guard. OFF unless BOTH an
        // identityOf callable and a non-empty deny-list are given.
        $identityOf = $o['identityOf'] ?? null;
        if ($identityOf !== null && !is_callable($identityOf)) {
            throw new \InvalidArgumentException('xdefend: identityOf must be a function');
        }
        $this->identityOf = $identityOf;
        if (array_key_exists('denyList', $o) && $o['denyList'] !== null) {
            $deny = $o['denyList'];
            if (!is_iterable($deny)) { // a string / int is not iterable, so it is refused here (JS: not a non-string iterable)
                throw new \InvalidArgumentException('xdefend: denyList must be a non-string iterable of opaque string tokens');
            }
            $set = [];
            $seen = 0;
            foreach ($deny as $x) {
                $seen++;
                if (is_string($x) && $x !== '') {
                    $set[$x] = true;
                }
            }
            // fail LOUD on a misconfigured list: a non-empty deny-list that yields no usable token (all numbers / bytes /
            // empty strings) is almost certainly a bug the operator wants to hear about, not a silent no-op.
            if ($seen > 0 && $set === []) {
                throw new \InvalidArgumentException('xdefend: denyList must be an iterable of non-empty string tokens (received a non-empty list with no valid string tokens)');
            }
            $this->denySet = $set;
        }
        $this->identityDeny = $this->identityOf !== null && $this->denySet !== null && $this->denySet !== [];
        $this->identityTimeoutMs = self::clamp($o['identityTimeoutMs'] ?? null, self::IDENTITY_TIMEOUT_MS);

        $this->heap = new \SplMinHeap();
        // SHARED STATE (decoy blocks + rate limits across requests): see SharedState. A bad option throws here; a
        // store that fails at run time reaches onError and the guard carries on with per-process state.
        $this->store = SharedState::fromOption($o['sharedState'] ?? null);
        if ($this->store !== null) {
            $this->store->setReporter(fn (\Throwable $e) => $this->onError($e));
        }
    }

    /** which shared store this guard uses: 'apcu', 'file' or null (per-process state only) */
    public function sharedState(): ?string
    {
        return $this->store !== null ? $this->store->backend() : null;
    }

    /** the source keys as the tables hold them: HMAC-hashed when a shared store is on (it never stores an address) */
    private function srcKeys($ip): ?array
    {
        $k = self::sourceKeys($ip);
        if ($k === null || $this->store === null) {
            return $k;
        }
        try {
            return array_map([$this->store, 'hashKey'], $k);
        } catch (\Throwable $e) {
            $this->storeFailed($e);
            return $k;
        }
    }

    private function srcKey($ip): ?string
    {
        $k = $this->srcKeys($ip);
        return $k ? $k[0] : null;
    }

    private function storeFailed(\Throwable $e): void
    {
        $this->onError($e);
        $this->store = null; // per-process state from here on (fail open), never a shut door
    }

    /** load the shared tables before a block-mode decision (a shared lock; any failure = per-process state) */
    private function pull(): void
    {
        if ($this->store === null) {
            return;
        }
        try {
            $this->store->hashKey('');  // the key first: a store that cannot hash is turned off before any table is read
            $this->import($this->store->read());
        } catch (\Throwable $e) {
            $this->storeFailed($e);
        }
    }

    /**
     * run one table change (a decoy block, a repeat match) as a locked read-modify-write of the shared store. The
     * answer to this request is the same in every case below; only the carry-over to later requests differs.
     * - DROPPED entirely, not even kept in memory (noCarryOver(), reported once), Symfony / Laravel with proxyHops 0
     *   and no ipOf: (a) CATCH-ALL trusted proxies (0.0.0.0/0, ::/0, Laravel '*' / '**', a REMOTE_ADDR entry) with
     *   getClientIp() other than the peer or ANY forwarding header (X-Forwarded-*, Forwarded, X-Real-IP, ...): the
     *   framework already trusts any client address a caller forges, so cross-request blocking and rate limiting are
     *   OFF by design there (no peer-keyed counter either: it would hold every user behind a public load balancer);
     *   (b) an EXPLICITLY trusted proxy that forwarded no client, or whose resolved client is itself a shared address
     *   (private, CGNAT, a CDN edge).
     * - kept in this request only, never written to the shared store (ambiguousSource(), reported once): with
     *   proxyHops 0 and no ipOf, a peer (REMOTE_ADDR) that is private, loopback, link-local, unique-local, CGNAT or a
     *   CDN edge (a proxy we were not told about; every visitor behind it shares one IP, so one decoy touch would block
     *   them all); with proxyHops > 0, a fallback to such a peer.
     * - persisted otherwise. A peer that is not a trusted proxy is judged by itself, never by headers: a public peer is
     *   persisted whatever X-Forwarded-For / Forwarded say (a direct attacker adding them must not dodge the block).
     */
    private function persist(callable $change, array $info = []): void
    {
        $tell = $this->userOnError ? fn (\Throwable $e) => $this->onError($e) : null;
        $no = $this->noCarryOver($info);
        if ($no !== null) {
            // no carry-over at all, not even in this process: neither the caller-chosen getClientIp() nor the
            // proxy's own address may hold a block (the answer to this request is unchanged)
            SharedState::tellOnce($tell, $no);
            return;
        }
        if ($this->store === null) {
            $change();
            return;
        }
        $skip = $this->ambiguousSource($info);
        if ($skip !== null) {
            SharedState::tellOnce($tell, $skip);
            $change();
            return;
        }
        if ($this->ipOf === null && $this->proxyHops <= 0 && $this->proxyTrust($info) !== 'explicit') {
            if (self::forwarding($info)) {
                SharedState::tellOnce($tell, self::MSG_FORWARDED); // persisted all the same (see above)
            }
            if (array_key_exists('peer', $info) && $this->srcKey($info['ip'] ?? null) !== $this->srcKey($info['peer'])) {
                SharedState::tellOnce($tell, self::MSG_PEER_DIFFERS);
            }
        }
        $ran = false;
        try {
            $this->store->update(function (?array $cur) use ($change, &$ran): array {
                $this->import($cur);
                $ran = true;
                $change();
                return $this->export();
            });
        } catch (\Throwable $e) {
            $this->storeFailed($e);
            if (!$ran) {
                $change();
            }
        }
    }

    /**
     * see persist(): the reason to skip the shared store when the source IP may be shared by many visitors, else null.
     * proxyHops 0 and no ipOf: the PEER decides ($info['peer'], set by the Symfony / Laravel adapter from
     * REMOTE_ADDR, else $info['ip'], which is then the peer); headers never do. proxyHops > 0: an address taken from
     * X-Forwarded-For (ipSource 'xff') or ipOf is trusted; a FALLBACK to the peer (ipSource 'peer': fewer
     * X-Forwarded-For entries than proxyHops) is judged like a peer under proxyHops 0.
     */
    /**
     * Symfony / Laravel with proxyHops 0 and no ipOf, the peer in your trusted proxies ($info['proxyTrust'], set by
     * RequestInfo): 'explicit' (addresses / ranges you named) or 'catchAll' (any caller trusted); else null.
     */
    private function proxyTrust(array $info): ?string
    {
        if ($this->ipOf !== null || $this->proxyHops > 0 || !array_key_exists('peer', $info)) {
            return null;
        }
        $t = $info['proxyTrust'] ?? null;
        return $t === 'explicit' || $t === 'catchAll' ? $t : null;
    }

    /** true when the request carries any forwarding header: X-Forwarded-* (every header the frameworks trust is one
     * of them or Forwarded), Forwarded, X-Real-IP or another client-address header (self::FORWARDING) */
    public static function forwarding(array $info): bool
    {
        foreach (array_keys((array) ($info['headers'] ?? [])) as $h) {
            $h = Js::lower((string) $h);
            if (strncmp($h, 'x-forwarded-', 12) === 0 || in_array($h, self::FORWARDING, true)) {
                return true;
            }
        }
        return false;
    }

    /** tell onError once per process (once per request under FPM / php -S); nothing when no onError was given */
    public function reportOnce(string $msg): void
    {
        SharedState::tellOnce($this->userOnError ? fn (\Throwable $e) => $this->onError($e) : null, $msg);
    }

    /** true when getClientIp() is not the peer itself (normalised) */
    private static function clientDiffers(array $info): bool
    {
        return self::sourceKeys($info['ip'] ?? null) !== self::sourceKeys($info['peer'] ?? null);
    }

    /**
     * the reason a table change is dropped entirely (store and memory), else null: catch-all trusted proxies with a
     * getClientIp() other than the peer or any forwarding header (any caller could have chosen it, and the peer may be
     * a proxy shared by all), or an explicitly trusted proxy that forwarded no client (its own address stands for every
     * visitor) or whose resolved client is a shared address (a CDN edge or private hop it was not told to trust).
     */
    private function noCarryOver(array $info): ?string
    {
        $t = $this->proxyTrust($info);
        if ($t === 'catchAll' && (self::clientDiffers($info) || self::forwarding($info))) {
            // a forwarding header under catch-all trust: getClientIp() was chosen by the caller even when it
            // equals the peer (X-Forwarded-For: <the proxy's own address> must not block everyone behind it)
            return self::MSG_CATCH_ALL;
        }
        if ($t === 'explicit' && !self::clientDiffers($info)) {
            return self::MSG_TRUSTED_NO_FWD;
        }
        if ($t === 'explicit' && self::sharedAddress($info['ip'] ?? null)) {
            return self::MSG_TRUSTED_SHARED;
        }
        return null;
    }

    private function ambiguousSource(array $info): ?string
    {
        if ($this->proxyTrust($info) === 'explicit') {
            return null; // getClientIp() is the client behind a proxy you named (noCarryOver() took the rest)
        }
        if ($this->ipOf !== null) {
            return null; // the operator told us how to find the client address
        }
        if ($this->proxyHops > 0) {
            return ($info['ipSource'] ?? null) === 'peer' && self::sharedAddress($info['ip'] ?? null) ? self::MSG_FEW_HOPS : null;
        }
        return self::sharedAddress(array_key_exists('peer', $info) ? $info['peer'] : ($info['ip'] ?? null)) ? self::MSG_SKIPPED : null;
    }

    /**
     * the address the block tables use: with proxyHops 0 and no ipOf, an adapter's peer (REMOTE_ADDR) when it is
     * not a shared address, so the block lands on the same address the ambiguity check judged (Symfony / Laravel's
     * getClientIp() follows X-Forwarded-For under trusted proxies and can be forged per request); else the client ip.
     */
    private function blockSource(array $info)
    {
        if ($this->proxyTrust($info) === 'explicit') {
            return $info['ip'] ?? null; // the client behind a proxy you named
        }
        if ($this->ipOf === null && $this->proxyHops <= 0 && array_key_exists('peer', $info) && !self::sharedAddress($info['peer'])) {
            return $info['peer'];
        }
        return $info['ip'] ?? null;
    }

    /**
     * true when $ip may stand for many visitors: not an IP, private, loopback, link-local, unique-local, reserved,
     * CGNAT 100.64.0.0/10, or a published CDN edge range (EDGE_V4 / EDGE_V6). IPv4-mapped IPv6 is judged as its IPv4.
     */
    public static function sharedAddress($ip): bool
    {
        if (!is_string($ip) || filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return true;
        }
        if (strpos($ip, ':') !== false) {
            $k = self::sourceKeys($ip);
            if ($k !== null && strpos($k[0], ':') === false) {
                $ip = $k[0]; // IPv4-mapped IPv6 (::ffff:a.b.c.d or the hex form) is judged as its IPv4
            }
        }
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
            return true; // the peer is private, loopback, link-local, unique-local or reserved: likely a proxy
        }
        $bin = inet_pton($ip);
        if ($bin === false) {
            return true;
        }
        if (strlen($bin) === 4 && (ord($bin[0]) === 100 && (ord($bin[1]) & 0xC0) === 64)) {
            return true; // CGNAT 100.64.0.0/10 (not in PHP's ranges)
        }
        foreach (strlen($bin) === 4 ? self::EDGE_V4 : self::EDGE_V6 as $cidr) {
            [$net, $bits] = explode('/', $cidr);
            $n = inet_pton($net);
            $full = intdiv((int) $bits, 8);
            $rem = (int) $bits % 8;
            if (substr($bin, 0, $full) === substr($n, 0, $full)
                && ($rem === 0 || ((ord($bin[$full]) ^ ord($n[$full])) & (0xFF << (8 - $rem)) & 0xFF) === 0)) {
                return true; // a CDN edge: every visitor on that edge arrives from it
            }
        }
        return false;
    }

    private function import(?array $t): void
    {
        $num = static fn ($v) => (is_int($v) || is_float($v)) && is_finite((float) $v);
        $this->blocked = [];
        $this->holds = [];
        $this->counts = [];
        $this->nets = [];
        foreach ((array) ($t['b'] ?? []) as $k => $u) {
            if ($num($u)) {
                $this->blocked[(string) $k] = (float) $u;
            }
        }
        foreach ((array) ($t['h'] ?? []) as $k => $u) {
            if ($num($u)) {
                $this->holds[(string) $k] = (float) $u;
            }
        }
        foreach ((array) ($t['c'] ?? []) as $k => $w) {
            if (is_array($w) && count($w) === 4 && $num($w[0] ?? null) && $num($w[1] ?? null) && $num($w[2] ?? null)
                && is_array($w[3] ?? null) && count($w[3]) === 2 && is_string($w[3][0] ?? null) && is_string($w[3][1] ?? null)) {
                $k = (string) $k;
                $this->counts[$k] = [(float) $w[0], (float) $w[1], (float) $w[2], [$w[3][0], $w[3][1]]];
                foreach ($this->counts[$k][3] as $p) {
                    $this->nets[$p][$k] = true;
                }
            }
        }
        $this->heap = new \SplMinHeap();
        foreach ($this->blocked as $key => $u) {
            $this->heap->insert([$u, (string) $key]);
        }
    }

    /** the tables to store: expired entries dropped, at most SharedState::MAX_ENTRIES each (the newest kept) */
    private function export(): array
    {
        $t = $this->now();
        $max = SharedState::MAX_ENTRIES;
        $b = array_filter($this->blocked, static fn ($u) => $u > $t);
        if (count($b) > $max) {
            arsort($b);
            $b = array_slice($b, 0, $max, true);
        }
        $h = array_filter($this->holds, static fn ($u) => $u > $t);
        $c = $this->counts;
        if ($this->rl) {
            $span = 2 * $this->rl['perMs'];
            $c = array_filter($c, static fn ($w) => $t - $w[0] < $span);
        }
        $h = array_slice($h, -$max, null, true);
        $c = array_slice($c, -$max, null, true);
        // 'x': seconds the stored tables must live (APCu TTL): the latest block / hold end and repeat-match window end
        $end = $t;
        foreach ($b as $u) {
            $end = max($end, (float) $u);
        }
        foreach ($h as $u) {
            $end = max($end, (float) $u);
        }
        if ($this->rl) {
            foreach ($c as $w) {
                $end = max($end, (float) $w[0] + 2 * $this->rl['perMs']);
            }
        }
        return ['b' => $b, 'h' => $h, 'c' => $c, 'x' => (int) ceil(($end - $t) / 1000)];
    }

    // ---- option numbers (JavaScript Number(v), then guard.js clamp) ----------------------------------------------

    public static function jsNumber($v): float
    {
        if ($v === null) {
            return NAN;
        }
        if (is_bool($v)) {
            return $v ? 1.0 : 0.0;
        }
        if (is_int($v) || is_float($v)) {
            return (float) $v;
        }
        if (!is_string($v)) {
            return NAN;
        }
        $t = Js::trim(Js::scrub($v));
        if ($t === '') {
            return 0.0;
        }
        $radix = ['0x' => 16, '0o' => 8, '0b' => 2][Js::lower(substr($t, 0, 2))] ?? null;
        if ($radix) {
            $d = substr($t, 2);
            $ok = $d !== '' && ($radix === 16 ? (preg_match("/^[0-9A-Fa-f]+$/D", $d) === 1) : ($radix === 8 ? preg_match('/^[0-7]+$/D', $d) : preg_match('/^[01]+$/D', $d)));
            return $ok ? (float) base_convert($d, $radix, 10) : NAN;
        }
        if (in_array($t, ['Infinity', '+Infinity'], true)) {
            return INF;
        }
        if ($t === '-Infinity') {
            return -INF;
        }
        if (!preg_match('/^[+-]?(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?$/D', $t)) {
            return NAN;
        }
        return (float) $t;
    }

    private static function clamp($v, array $spec): float
    {
        $n = self::jsNumber($v);
        if (!is_finite($n)) {
            return (float) $spec['default'];
        }
        return (float) max($spec['min'], min($n, $spec['max']));
    }

    // ---- source keys ---------------------------------------------------------------------------------------------

    private static function v4Keys(string $s): array
    {
        $o = explode('.', $s);
        return [$s, "{$o[0]}.{$o[1]}.{$o[2]}.0/24", "{$o[0]}.{$o[1]}.0.0/16"];
    }

    /** the source key and its two networks: IPv4 /32, /24, /16; IPv6 /64, /48, /32 (IPv4-mapped IPv6 as IPv4) */
    public static function sourceKeys($ip): ?array
    {
        if (!is_string($ip) || !preg_match('/^[0-9a-fA-F:.]{2,45}$/D', $ip)) {
            return null;
        }
        $s = Js::lower($ip);
        if (strpos($s, ':') === false) {
            return preg_match('/^[0-9]{1,3}(?:\.[0-9]{1,3}){3}$/D', $s) ? self::v4Keys($s) : null;
        }
        if (preg_match('/^::ffff:([0-9]{1,3}(?:\.[0-9]{1,3}){3})$/D', $s, $m)) {
            return self::v4Keys($m[1]);
        }
        $v = $s;
        if (preg_match('/:([0-9]{1,3}(?:\.[0-9]{1,3}){3})$/D', $v, $t, PREG_OFFSET_CAPTURE)) {
            $o = array_map('intval', explode('.', $t[1][0]));
            $v = substr($v, 0, $t[0][1] + 1) . dechex(($o[0] << 8) | $o[1]) . ':' . dechex(($o[2] << 8) | $o[3]);
        }
        $halves = explode('::', $v);
        if (count($halves) > 2) {
            return null;
        }
        $head = $halves[0] !== '' ? explode(':', $halves[0]) : [];
        $rest = count($halves) === 2 ? ($halves[1] !== '' ? explode(':', $halves[1]) : []) : [];
        $groups = count($halves) === 2 ? array_merge($head, array_fill(0, max(0, 8 - count($head) - count($rest)), '0'), $rest) : $head;
        if (count($groups) !== 8) {
            return null;
        }
        foreach ($groups as $gr) {
            if (!preg_match('/^[0-9a-f]{1,4}$/D', $gr)) {
                return null;
            }
        }
        $mapped = true;
        for ($i = 0; $i < 6; $i++) {
            if ($i < 5 ? !preg_match('/^0+$/D', $groups[$i]) : $groups[$i] !== 'ffff') {
                $mapped = false;
                break;
            }
        }
        if ($mapped) {
            $a = (int) hexdec($groups[6]);
            $b = (int) hexdec($groups[7]);
            return self::v4Keys(($a >> 8) . '.' . ($a & 255) . '.' . ($b >> 8) . '.' . ($b & 255));
        }
        $g = array_map(static fn ($x) => dechex((int) hexdec($x)), $groups);
        return [implode(':', array_slice($g, 0, 4)) . '::/64', implode(':', array_slice($g, 0, 3)) . '::/48', implode(':', array_slice($g, 0, 2)) . '::/32'];
    }

    public static function sourceKey($ip): ?string
    {
        $k = self::sourceKeys($ip);
        return $k ? $k[0] : null;
    }

    // ---- helpers -------------------------------------------------------------------------------------------------

    private function now(): float
    {
        try {
            $v = (float) ($this->clock)();
        } catch (\Throwable $e) {
            $v = NAN;
        }
        if (is_finite($v)) {
            $this->lastNow = $v;
        }
        return $this->lastNow;
    }

    public function onError(\Throwable $e): void
    {
        if ($this->userOnError) {
            try {
                ($this->userOnError)($e);
            } catch (\Throwable $ignored) {
            }
        }
    }

    public function mode(): string
    {
        return !$this->allowBlock ? 'observe' : $this->localMode;
    }

    /** @return list<string> the rule ids in use, in match order */
    public function rules(): array
    {
        return $this->rules;
    }

    public function tooLargeOn(): bool
    {
        return $this->tooLargeOn;
    }

    public function encodingOn(): bool
    {
        return $this->encodingOn;
    }

    public function unscannedOn(): bool
    {
        return $this->unscannedOn;
    }

    /** strict uploads (opt-in, default off): refuse a multipart part the guard could not fully inspect (opaque binary) */
    public function strictUploads(): bool
    {
        return $this->strictUploads;
    }

    private function blockRoom(string $k, float $until): bool
    {
        if (isset($this->blocked[$k]) || count($this->blocked) < $this->maxSources) {
            return true;
        }
        $t = $this->now();
        while (!$this->heap->isEmpty()) {
            [$r, $key] = $this->heap->top();
            if (($this->blocked[$key] ?? null) !== $r) {
                $this->heap->extract();
                continue;
            }
            if ($r <= $t || $r < $until) {
                $this->heap->extract();
                unset($this->blocked[$key]);
                return true;
            }
            return false;
        }
        return false;
    }

    private function blockIp($ip, float $ms): void
    {
        $k = $this->srcKey($ip);
        if (!$k || $ms <= 0) {
            return;
        }
        $until = $this->now() + $ms;
        if (($this->blocked[$k] ?? 0) >= $until) {
            return;
        }
        if (!$this->blockRoom($k, $until)) {
            $this->onError(new \RuntimeException('live guard: block table full of longer blocks; block not added'));
            return;
        }
        $this->blocked[$k] = $until;
        $this->heap->insert([$until, $k]);
        if ($this->heap->count() > 4 * count($this->blocked) + 1024) {
            $this->heap = new \SplMinHeap();
            foreach ($this->blocked as $key => $u) {
                $this->heap->insert([$u, (string) $key]);
            }
        }
    }

    public function isBlocked($ip): bool
    {
        $k = $this->srcKey($ip);
        if (!$k || !isset($this->blocked[$k])) {
            return false;
        }
        if ($this->blocked[$k] <= $this->now()) {
            unset($this->blocked[$k]);
            return false;
        }
        return true;
    }

    public function isHeld($ip): bool
    {
        $k = $this->srcKey($ip);
        return $k !== null && isset($this->holds[$k]) && $this->holds[$k] > $this->now();
    }

    private function purgeHolds(float $t): void
    {
        foreach ($this->holds as $k => $until) {
            if ($until > $t) {
                return;
            }
            unset($this->holds[$k]);
        }
    }

    private function uncount(string $k): void
    {
        $w = $this->counts[$k] ?? null;
        if (!$w) {
            return;
        }
        unset($this->counts[$k]);
        foreach ($w[3] as $p) {
            if (!isset($this->nets[$p])) {
                continue;
            }
            unset($this->nets[$p][$k]);
            if (!$this->nets[$p]) {
                unset($this->nets[$p]);
            }
        }
    }

    private function refill(float $t): float
    {
        $rl = $this->rl;
        if (!$this->bucket['at']) {
            $this->bucket = ['tokens' => $rl['matches'], 'at' => $t];
        }
        if ($t > $this->bucket['at']) {
            $this->bucket['tokens'] = min($rl['matches'], $this->bucket['tokens'] + (($t - $this->bucket['at']) * $rl['matches']) / $rl['perMs']);
            $this->bucket['at'] = $t;
        }
        return $this->bucket['tokens'];
    }

    private function noteMatch($ip): void
    {
        $keys = $this->srcKeys($ip);
        $rl = $this->rl;
        if (!$rl || !$keys) {
            return;
        }
        $t = $this->now();
        $k = $keys[0];
        $this->purgeHolds($t);
        if (isset($this->holds[$k])) {
            if ($this->holds[$k] > $t) {
                return;
            }
            unset($this->holds[$k]);
        }
        $w = $this->counts[$k] ?? null;
        if ($w) {
            unset($this->counts[$k]);
            $this->counts[$k] = $w;
            foreach ($w[3] as $p) {
                unset($this->nets[$p][$k]);
                $this->nets[$p][$k] = true;
            }
        } else {
            foreach ([1, 2] as $i) {
                $s = $this->nets[$keys[$i]] ?? null;
                if ($s && count($s) >= Rules::$SPEC['guard'][$i === 1 ? 'netCap' : 'wideCap']) {
                    $this->uncount((string) array_key_first($s));
                }
            }
            if (count($this->counts) + count($this->holds) >= $this->maxSources) {
                if (!$this->counts) {
                    $this->refill($t);
                    $this->bucket['tokens'] = max(0, $this->bucket['tokens'] - 1);
                    return;
                }
                $this->uncount((string) array_key_first($this->counts));
            }
            $w = [$t, 0, 0, [$keys[1], $keys[2]]];
            $this->counts[$k] = $w;
            foreach ($w[3] as $p) {
                $this->nets[$p][$k] = true;
            }
        }
        $w = $this->counts[$k];
        $d = $t - $w[0];
        if ($d >= 2 * $rl['perMs']) {
            $w[1] = 0;
            $w[2] = 0;
            $w[0] = $t;
        } elseif ($d >= $rl['perMs']) {
            $w[1] = $w[2];
            $w[2] = 0;
            $w[0] = $w[0] + $rl['perMs'];
        }
        $w[2]++;
        $this->counts[$k] = $w;
        $inside = min(1, max(0, 1 - ($t - $w[0]) / $rl['perMs']));
        if ($w[1] * $inside + $w[2] >= $rl['matches']) {
            $this->uncount($k);
            unset($this->holds[$k]);
            $this->holds[$k] = $t + $rl['holdMs'];
        }
    }

    private function limitedFor($ip): float
    {
        $rl = $this->rl;
        if (!$rl) {
            return 0;
        }
        $k = $this->srcKey($ip);
        if (!$k) {
            return 0;
        }
        $t = $this->now();
        if (isset($this->holds[$k])) {
            if ($this->holds[$k] > $t) {
                return $this->holds[$k] - $t;
            }
            unset($this->holds[$k]);
        }
        if (isset($this->counts[$k]) || count($this->holds) < $this->maxSources) {
            return 0;
        }
        $this->purgeHolds($t);
        if (count($this->holds) < $this->maxSources) {
            return 0;
        }
        $tokens = $this->refill($t);
        return $tokens >= 1 ? 0 : ceil(((1 - $tokens) * $rl['perMs']) / $rl['matches']);
    }

    public function sources(): array
    {
        return ['blocked' => count($this->blocked), 'held' => count($this->holds), 'counting' => count($this->counts),
            'networks' => count($this->nets), 'heapNodes' => $this->heap->count(), 'overflowTokens' => $this->bucket['tokens']];
    }

    private static function hintOnce(string $id, string $action): void
    {
        if (self::$hinted) {
            return;
        }
        self::$hinted = true;
        try {
            $h = Rules::$SPEC['hint'];
            $rid = substr((string) preg_replace('/[^\w.:-]/', '', $id), 0, 64);
            $what = str_replace('{id}', $rid, $action === 'blocked' ? $h['blocked'] : $h['observed']);
            $line = str_replace(['{what}', '{off}'], [$what, "'hints' => false"], $h['line']);
            $f = @fopen('php://stderr', 'wb');
            if ($f) {
                @fwrite($f, $line . "\n");
                @fclose($f);
            }
        } catch (\Throwable $e) {
            // fail open: a broken stderr never touches the request
        }
    }

    // ---- onEvent sink + identity deny-list (ported from guard.js) -------------------------------------------------

    /** the event timestamp: the guard's own clock in whole ms (Date.now() is an integer in JS). */
    private function evNow(): int
    {
        return (int) $this->now();
    }

    /**
     * hand one security event to the local onEvent sink (if set), fire-and-forget; never raises into decide. `$build`
     * is a thunk: with no sink set it is NEVER called, so no event is built and no request field (e.g. the user-agent)
     * is read on the match path; a throw while building it (a hostile encoding, a regex-engine error) is caught
     * (onError told) and can never flip decide's response open — an uncaught throw here would reach decide's outer
     * catch and be rewritten to body.uninspectable (failClosed). onEvent must be local and fast (no network, no async).
     */
    private function emit(callable $build): void
    {
        if ($this->onEvent === null) {
            return;
        }
        try {
            ($this->onEvent)($build());
        } catch (\Throwable $e) {
            $this->onError($e);
        }
    }

    /** (method, sanitized path, user-agent) for an event: the path has no query, is printable ASCII and <= 512 chars;
     *  the user-agent is <= 512 chars. Parses info at most once; a throw (hostile encoding) is handled by the emit()
     *  try/catch around the thunk, so an event can never turn a deny/match into a pass. */
    private function evRequest(array $info): array
    {
        $c = null;
        try {
            $c = Rules::requestContext($info, false);
        } catch (\Throwable $e) {
            $c = null; // a hostile url / encoding: fall back rather than drop the event (matches Python _ev_request)
        }
        if ($c !== null) {
            $p = (is_string($c->path) && strncmp($c->path, '/', 1) === 0) ? $c->path : '/';
            $p = (string) preg_replace('/[^!-~]/', '', $p); // strip anything outside printable ASCII 0x21..0x7E
            $p = $p === '' ? '/' : Js::slice($p, 512);
            return [$c->method, $p, self::evText(Js::slice($c->header('user-agent'), 512), 512)];
        }
        // fallback: method uppercased (else GET), path "/", user-agent read from the raw headers, each capped at 512
        $m = $info['method'] ?? null;
        $method = (is_string($m) && $m !== '') ? Js::upper($m) : 'GET';
        $headers = $info['headers'] ?? null;
        $ua = is_array($headers) ? self::evText(Js::slice(Rules::headerOf($headers, 'user-agent'), 512), 512) : '';
        return [$method, '/', $ua];
    }

    /** the response tripwire, null when off (no `responseTripwire` option, or an empty marker list) */
    public function tripwire(): ?Tripwire
    {
        return $this->trip;
    }

    /** a response_tripwire event to the onEvent sink: ref = the marker count ("blocked" / "observed"), null for not_scannable */
    public function tripEvent(string $action, array $info, ?string $ref, ?string $reason = null): void
    {
        $this->emit(function () use ($action, $info, $ref, $reason): array {
            $e = $this->ev('response_tripwire', $action, $info, null, $ref);
            if ($reason !== null) {
                // guard.js key order: ... ref, reason, method ...
                $e = array_slice($e, 0, 4, true) + ['reason' => $reason] + $e;
            }
            return $e;
        });
    }

    /** one event array with exactly the minimal, PII-light fields (the same keys as guard.js / the other ports). */
    private function ev(string $type, string $action, array $info, ?string $ruleId = null, ?string $ref = null): array
    {
        [$method, $path, $ua] = $this->evRequest($info);
        $t = static fn ($v) => is_string($v) ? self::evText($v) : $v;
        return ['type' => $type, 'action' => $action, 'ruleId' => $ruleId, 'ref' => $ref, 'method' => $t($method),
            'path' => $t($path), 'ip' => $t($info['ip'] ?? null), 'asn' => $t($info['asn'] ?? null),
            'country' => $t($info['country'] ?? null), 'userAgent' => $t($ua), 'timestamp' => $this->evNow()];
    }

    /** an event string as valid UTF-8, applied AFTER truncation: a valid string is returned byte-for-byte unchanged;
     *  otherwise every byte >= 0x80 becomes "?" (no mbstring needed, so `php -n` behaves the same), then the result is
     *  re-capped at $max UTF-16 units. Without it a raw invalid-UTF-8 User-Agent (or ip / method) makes json_encode of
     *  the feed row return false, and an attacker could keep their own requests out of the SIEM feed. */
    private static function evText(string $s, int $max = 0): string
    {
        if ($s === '' || preg_match('//u', $s) === 1) {
            return $s;
        }
        $s = (string) preg_replace('/[\x80-\xFF]/', '?', $s);
        return $max > 0 ? Js::slice($s, $max) : $s;
    }

    /** print_r / var_dump never show the callables (identityOf / onEvent may capture the HMAC secret), the deny tokens or
     *  the per-source state: only the settings and a deny-list count. var_export and an (array) cast bypass this. */
    public function __debugInfo(): array
    {
        return ['mode' => $this->mode(), 'rules' => count($this->rules), 'strictUploads' => $this->strictUploads,
            'maxRead' => $this->maxRead, 'maxUpload' => $this->maxUpload, 'proxyHops' => $this->proxyHops,
            'decoys' => $this->decoys !== null, 'onEvent' => $this->onEvent !== null ? '[callable]' : null,
            'identityOf' => $this->identityOf !== null ? '[callable]' : null,
            'denyList' => $this->denySet !== null ? count($this->denySet) . ' token(s)' : null];
    }

    // ---- the decision ------------------------------------------------------------------------------------------

    /**
     * decide one request. info = [method, url, headers, ip, body?, views?, unread?, uninspectable?, rawHeaders?].
     * Returns ['respond' => null | ['status', 'text', 'headers'?], 'rule' => null | id]. Never throws.
     */
    public function decide(array $info): array
    {
        try {
            $resp = Rules::$SPEC['guard']['responses'];
            $ip = $this->blockSource($info);
            if ($this->proxyTrust($info) === 'catchAll' && self::forwarding($info)) {
                $this->reportOnce(self::MSG_CATCH_ALL); // on the first such request, not only at a decoy or a match
            }
            $blocking = $this->mode() === 'block';
            $wait = 0;
            if ($blocking) {
                $this->pull();
                if ($this->isBlocked($ip)) {
                    return ['respond' => self::resp($resp['blocked']), 'rule' => null];
                }
                $wait = $this->limitedFor($ip);
            }
            if ($wait > 0) {
                $lim = $resp['limited'];
                return ['respond' => ['status' => $lim['status'], 'text' => $lim['text'], 'headers' => [$lim['retryAfterHeader'] => (string) (int) ceil($wait / 1000)]], 'rule' => null];
            }
            $decoyFailed = false;
            if ($this->decoys !== null) {
                $hit = null;
                try {
                    $hit = $this->decoys->inspect($info);
                } catch (\Throwable $e) {
                    $this->onError($e);
                    $decoyFailed = true; // a canary check that could not run: uninspectable, never "no hit"
                }
                if ($hit) {
                    try {
                        if ($blocking) {
                            $this->persist(fn () => $this->blockIp($ip, $this->blockMs), $info);
                        } else {
                            $this->blockIp($ip, $this->blockMs);
                        }
                    } catch (\Throwable $e) {  // the decoy answer is decided: a bookkeeping error never undoes it
                        $this->onError($e);
                    }
                    // onEvent sink (built lazily): a decoy touch, ref = the decoy id, ruleId null. This is the ONLY
                    // emit on the decoy path, so an early decoy answer never also emits a phantom body.unscanned below.
                    $decoyId = $hit['decoyId'] ?? null;
                    $this->emit(fn () => $this->ev('decoy_hit', 'blocked', $info, null, is_string($decoyId) ? $decoyId : null));
                    return ['respond' => self::resp($hit['kind'] === 'route' ? $resp['decoyRoute'] : $resp['decoyCanary']), 'rule' => null];
                }
            }
            // IDENTITY DENY-LIST (opt-in): an inbound request whose identity token is on the operator's local deny-list
            // is blocked (block mode) or recorded (observe mode), before the body is parsed. It never sees or records
            // the raw token (only action/method/path/ip + the usual PII-light fields), never rate-limit-counts, never
            // blockIp()s, and fails OPEN: a throw in identityOf reaches onError and the request falls through to the
            // ordinary rule checks, so decide's response is never flipped shut by an identity error. The deny is
            // delivered ONLY via the local onEvent sink — never logged, never over any network (privacy gate G2): the
            // PHP port has no reporter path at all, so this is local by construction. identityOf is SYNCHRONOUS in PHP
            // (no async/threads): the operator must keep it fast; identityTimeoutMs is accepted for parity but unused.
            if ($this->identityDeny) {
                $found = false;
                try {
                    $found = Identity::hit(($this->identityOf)($info), $this->denySet);
                } catch (\Throwable $e) {
                    $this->onError($e); // fail OPEN: fall through to the ordinary rule checks
                    $found = false;
                }
                if ($found) {
                    $action = $blocking ? 'blocked' : 'observed';
                    $this->emit(fn () => $this->ev('identity_denied', $action, $info, null, null));
                    if ($blocking) {
                        return ['respond' => self::resp($resp['blocked']), 'rule' => 'identity.denied'];
                    }
                    // observe mode: do NOT block; fall through to the ordinary rule checks
                }
            }
            $ib = $this->inspectBody;
            $r = null;
            try {
                $views = $ib ? ($info['views'] ?? null) : null;
                if (is_array($views) && $views) {
                    // an adapter's body views: each runs through the rules whole and on its own, never joined to another
                    // and cut; the first view that matches decides
                    foreach ($views as $v) {
                        $one = $info;
                        $one['body'] = $v;
                        $r = Rules::match(Rules::requestContext($one, true, $this->maxBody, true), $this->rules);
                        if ($r) {
                            break;
                        }
                    }
                    if (!$r) {
                        // the request line and headers are checked even when no view fires (a view-less pass of them)
                        $one = $info;
                        unset($one['body']);
                        $r = Rules::match(Rules::requestContext($one, false, $this->maxBody), $this->rules);
                    }
                } else {
                    $r = Rules::match(Rules::requestContext($info, $ib, $this->maxBody), $this->rules);
                }
            } catch (\Throwable $e) {
                // any engine error on request input (PCRE limit, a key PHP cannot hold, a TypeError): never a pass
                $this->onError($e);
                $r = $this->uninspectableOn ? Rules::UNINSPECTABLE : null;
            }
            if (!$r && $decoyFailed && $this->uninspectableOn) {
                $r = Rules::UNINSPECTABLE;
            }
            if (!$r && $ib) {
                $unread = $info['unread'] ?? null;
                if ($this->uninspectableOn && !empty($info['uninspectable'])) {
                    $r = Rules::UNINSPECTABLE;
                } elseif ($unread === 'too-large' && $this->tooLargeOn) {
                    $r = Rules::TOO_LARGE;
                } elseif ($unread === 'encoding' && $this->encodingOn) {
                    $r = Rules::ENCODING;
                } elseif ($unread === 'unscanned' && $this->strictUploads && $this->unscannedOn) {
                    $r = Rules::UNSCANNED; // strict uploads: a part the guard could not fully inspect (403 in block mode)
                }
            }
            if (!$r) {
                return ['respond' => null, 'rule' => null];
            }
            if ($this->hints && !self::$hinted) {
                self::hintOnce($r, $blocking ? 'blocked' : 'observed');
            }
            // onEvent sink (built lazily): a rule match (synthetic body.* rules included), ref null, ruleId = the rule
            // id, fired in BOTH modes. Match the JS oracle + Go + Python: among the synthetic body.* rules ONLY
            // body.unscanned reaches onEvent (body.too-large / body.encoding / body.uninspectable do NOT); every real
            // rule still emits. This sits after all early returns (blocked IP, rate limit, decoy), so one request =
            // one event — an early answer never also emits a phantom body.unscanned here.
            $action = $blocking ? 'blocked' : 'observed';
            if ($r !== Rules::TOO_LARGE && $r !== Rules::ENCODING && $r !== Rules::UNINSPECTABLE) {
                $rid = $r;
                $this->emit(fn () => $this->ev('rule_match', $action, $info, $rid, null));
            }
            if (!$blocking) {
                return ['respond' => null, 'rule' => $r];
            }
            if ($r === Rules::TOO_LARGE) {
                return ['respond' => ['status' => 413, 'text' => 'Payload Too Large'], 'rule' => $r];
            }
            if ($r === Rules::ENCODING) {
                return ['respond' => ['status' => 415, 'text' => 'Unsupported Media Type'], 'rule' => $r];
            }
            if ($r === Rules::UNSCANNED) {
                // 403 Forbidden, matching body.uninspectable (an un-inspectable part); never rate-limit-counted
                return ['respond' => self::resp($resp['blocked']), 'rule' => $r];
            }
            try {
                $this->persist(fn () => $this->noteMatch($ip), $info);
            } catch (\Throwable $e) {
                $this->onError($e);
            }
            return ['respond' => self::resp($resp['blocked']), 'rule' => $r];
        } catch (\Throwable $e) {
            try {
                $this->onError($e);
            } catch (\Throwable $e2) {
                // the decision below still stands
            }
            return $this->failClosed();
        }
    }

    /** an error inside decide() itself: body.uninspectable (403 in block mode, reported in observe), never a pass */
    private function failClosed(): array
    {
        if (!$this->uninspectableOn) {
            return ['respond' => null, 'rule' => null];
        }
        try {
            $blocking = $this->mode() === 'block';
            $text = Rules::$SPEC['guard']['responses']['blocked'];
            $blocked = self::resp($text);
        } catch (\Throwable $e) {
            $blocking = true;
            $blocked = ['status' => 403, 'text' => 'Forbidden'];
        }
        return ['respond' => $blocking ? $blocked : null, 'rule' => Rules::UNINSPECTABLE];
    }

    private static function resp(array $r): array
    {
        return ['status' => $r['status'], 'text' => $r['text']];
    }

    /** the source IP: ipOf(...) when given, else the proxyHops-th X-Forwarded-For entry from the RIGHT, else the peer */
    public function ipFrom(?string $peer, ?string $xff): ?string
    {
        return $this->ipFromXff($xff) ?? $peer;
    }

    /** the proxyHops-th X-Forwarded-For entry from the RIGHT, or null (proxyHops 0, too few entries, not an address) */
    public function ipFromXff(?string $xff): ?string
    {
        if ($this->proxyHops > 0) {
            $parts = array_values(array_filter(array_map('trim', explode(',', (string) $xff)), static fn ($x) => $x !== ''));
            $ip = count($parts) >= $this->proxyHops ? $parts[count($parts) - $this->proxyHops] : null;
            if ($ip !== null && preg_match('/^[0-9a-fA-F:.]{2,45}$/D', $ip)) {
                return $ip;
            }
        }
        return null;
    }

    /** for tests: let the one-time hint line show again */
    public static function resetHintForTests(): void
    {
        self::$hinted = false;
    }
}
