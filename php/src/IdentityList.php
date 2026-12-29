<?php

declare(strict_types=1);

namespace XDefend;

/**
 * ONE list of opaque identity tokens shared by every guard you run (PHP port of identity-list.js; AVAD 0.2 section 6
 * identity_quarantine). Off by default: nothing uses it until you hand the list to each guard as 'identityList' (with
 * that guard's 'identityOf').
 *
 * A token is the 64 lower-case hex HMAC-SHA-256 that Identity::hashIdentity makes; a raw id, an email or anything else
 * is refused, so the list never holds a raw identity. Bounds: at most maxEntries tokens (the soonest expiry makes room),
 * every entry expires, none lives past maxTtlSeconds.
 *
 * Three sources, kept apart so one never wipes another: add() (a guard that caught an identity on a near-certain decoy
 * trigger, or your own code), applySignedOrder() (your console's full list; an empty list clears the console's entries
 * only) and load() (this list's own restart cache). The ONLY cross-guard path is your console's signed order, sequenced
 * per org by issuedAt (one at or below the last applied is a replay): an older order never undoes a newer one.
 * snapshot() / load() are a local restart cache: load() takes only this list's own origin, merges (an empty or older
 * copy erases nothing) and refuses a generation not above one this list made or loaded. A release keeps a tombstone for
 * maxTtlSeconds.
 *
 * SHARED-NOTHING PHP (PHP-FPM, mod_php, CGI, `php -S`): every request starts fresh, so the list lives in the SAME
 * shared store the guard uses for decoy blocks (SharedState: the locked file backend by default under those SAPIs, APCu
 * by opt-in), in ONE record of its own ('identity-list', beside the 256 source records; never read by a decoy or rule
 * lookup). Every change is a read-modify-write of that record under its exclusive lock (the record lock is this port's
 * list lock); has() / expiresAt() read it without a lock (a reader sees the old record or the new one, never half).
 * One list per store (per app, or per sharedState namespace): every worker of the pool shares it and its origin, which
 * is kept in the record. A store record is capped at SharedState::MAX_BYTES, so a shared list holds at most
 * SHARED_MAX_ENTRIES tokens and as many releases (onError told once when maxEntries is lowered to it). The store
 * failing (busy past the lock budget, unusable) fails OPEN: the change is kept in this request only and onError is told;
 * a list never blocks or unblocks anyone by failing. Under plain CLI (RoadRunner, Swoole, workers, tests) there is no
 * store unless you ask for one: the list is this process's own, in memory.
 *
 * Every answer is the one identity-list.js gives (conformance/avad-l2-l3-cases.json). Times are ms since the epoch and
 * the snapshot is the JavaScript wire format.
 */
final class IdentityList
{
    public const FORMAT = 'xdefend-identity-list/1';
    public const LIMITS = [
        'maxEntries' => ['default' => 10000, 'min' => 1, 'max' => 100000],
        'maxTtlSeconds' => ['default' => 86400, 'min' => 60, 'max' => 604800],
        'defaultTtlSeconds' => ['default' => 3600, 'min' => 1, 'max' => 604800],
        'orderSkewSeconds' => 300,
        'maxOrderBytes' => 4 * 1024 * 1024,
    ];
    /** the most tokens (and releases) a list kept in a shared store holds: both tables fit one SharedState record */
    public const SHARED_MAX_ENTRIES = 1000;
    public const RECORD = 'identity-list';
    private const SAFE_MAX = 9007199254740991;
    private const KNOWN = ['maxEntries', 'maxTtlSeconds', 'defaultTtlSeconds', 'orgId', 'orderKey', 'originId', 'now', 'sharedState', 'onError'];
    // String.prototype.trim's whitespace set (not PHP's trim() set, which strips NUL and misses NBSP and U+FEFF)
    private const TRIM_RE = '/\A[\t\n\x{0B}\f\r \x{00A0}\x{1680}\x{2000}-\x{200A}\x{2028}\x{2029}\x{202F}\x{205F}\x{3000}\x{FEFF}]+|[\t\n\x{0B}\f\r \x{00A0}\x{1680}\x{2000}-\x{200A}\x{2028}\x{2029}\x{202F}\x{205F}\x{3000}\x{FEFF}]+\z/u';

    private int $maxEntries;
    private int $maxTtl;
    private int $defTtl;
    /** @var callable */
    private $now;
    private ?string $orderKey;
    private ?string $orgId;
    private string $origin;
    private bool $originGiven;
    /** @var array<string, array{0: int|float, 1: int|float, 2: int|float}> token => [local, localAt, order] (ms; 0 = none) */
    private array $entries = [];
    /** @var array<string, array{0: int|float, 1: int|float}> token => [at, until]: a release made here */
    private array $tombs = [];
    /** issuedAt of the last order applied (seconds); null = none (below every order) */
    private ?int $lastOrderAt = null;
    private int $generation = 0;
    private ?SharedState $store;
    /** the process that made this list (an in-memory list in a forked CLI worker takes a fresh origin, AUTO-SEC 8) */
    private int $pid;
    /** @var callable|null */
    private $onError;

    /**
     * Build one list. Options: maxEntries, maxTtlSeconds, defaultTtlSeconds, orgId + orderKey (only for
     * applySignedOrder: the key that signs your console's orders, never the report key), originId (this list's
     * restart-cache id; random by default), now (ms since the epoch, tests), sharedState (as the guard's option: give
     * the guard and the list the same value), onError (told when the store fails; never throws into you).
     */
    public static function create(#[\SensitiveParameter] array $o = []): self
    {
        $unknown = array_diff(array_keys($o), self::KNOWN);
        if ($unknown) {
            throw new \InvalidArgumentException('identity list: unknown option(s): ' . implode(', ', $unknown));
        }
        return new self($o);
    }

    private function __construct(#[\SensitiveParameter] array $o)
    {
        $L = self::LIMITS;
        $this->maxEntries = self::clampInt($o['maxEntries'] ?? null, $L['maxEntries']['default'], $L['maxEntries']['min'], $L['maxEntries']['max']);
        $this->maxTtl = self::clampInt($o['maxTtlSeconds'] ?? null, $L['maxTtlSeconds']['default'], $L['maxTtlSeconds']['min'], $L['maxTtlSeconds']['max']);
        $this->defTtl = min($this->maxTtl, self::clampInt($o['defaultTtlSeconds'] ?? null, $L['defaultTtlSeconds']['default'], $L['defaultTtlSeconds']['min'], $L['defaultTtlSeconds']['max']));
        $now = $o['now'] ?? null;
        $this->now = is_callable($now) ? $now : static fn (): int => (int) floor(microtime(true) * 1000);
        $key = $o['orderKey'] ?? null;
        if ($key !== null && (!is_string($key) || self::jsLength($key) < 16)) {
            throw new \InvalidArgumentException('identity list: orderKey must be a string of at least 16 characters');
        }
        $org = $o['orgId'] ?? null;
        if ($org !== null && (!is_string($org) || $org === '')) {
            throw new \InvalidArgumentException('identity list: orgId must be a non-empty string');
        }
        $origin = $o['originId'] ?? null;
        if ($origin !== null && !self::isOrigin($origin)) {
            throw new \InvalidArgumentException('identity list: originId must be 1-64 characters of A-Z a-z 0-9 . _ : -');
        }
        $onError = $o['onError'] ?? null;
        if ($onError !== null && !is_callable($onError)) {
            throw new \InvalidArgumentException('identity list: onError must be a function');
        }
        $this->onError = $onError;
        $this->orderKey = $key;
        $this->orgId = $org;
        $this->originGiven = $origin !== null;
        $this->origin = $origin ?? self::randomOrigin();
        $this->pid = (int) getmypid();
        $this->store = SharedState::fromOption($o['sharedState'] ?? null);
        if ($this->store !== null) {
            $this->store->setReporter(fn (\Throwable $e) => $this->tell($e));
            if ($this->maxEntries > self::SHARED_MAX_ENTRIES) {
                $this->maxEntries = self::SHARED_MAX_ENTRIES;
                if (array_key_exists('maxEntries', $o)) {
                    $this->tell(new \RuntimeException('identity list: a list in the shared store holds at most ' . self::SHARED_MAX_ENTRIES . ' tokens (one store record); maxEntries lowered to it'));
                }
            }
        }
    }

    /** print_r / var_dump never show the order key (or the tokens): origin, backend and counts only */
    public function __debugInfo(): array
    {
        return ['origin' => $this->origin, 'sharedState' => $this->sharedState(), 'entries' => count($this->entries),
            'releases' => count($this->tombs), 'maxEntries' => $this->maxEntries, 'orders' => $this->orderKey !== null];
    }

    /** true for a token this list accepts: 64 lower-case hex (an HMAC-SHA-256 from Identity::hashIdentity) */
    public static function isToken($t): bool
    {
        return is_string($t) && preg_match('/\A[0-9a-f]{64}\z/', $t) === 1;
    }

    /** this list's origin id: its snapshots carry it and load() takes only its own */
    public function origin(): string
    {
        $this->tx(static fn () => null, false);
        return $this->origin;
    }

    /** which shared store keeps this list: 'apcu', 'file' or null (this process's memory) */
    public function sharedState(): ?string
    {
        return $this->store !== null ? $this->store->backend() : null;
    }

    /** put one token on the list for $ttlSeconds (default defaultTtlSeconds, capped at maxTtlSeconds). false = refused,
     *  or the shared store did not keep it (AUTO-SEC-W13M 17: the guard then sends no quarantine event).
     *  A release (tombstone) of that token stays; the new catch is stamped strictly after it. */
    public function add($token, $ttlSeconds = null): bool
    {
        if (!self::isToken($token)) {
            return false;
        }
        return $this->tx(function () use ($token, $ttlSeconds): bool {
            $t = $this->t();
            if (!$this->entry($token, $t, true)) {
                $this->tell(new \RuntimeException('identity list: full of live console entries; a local catch never evicts one (not added)'));
                return false;
            }
            $d = $this->tombs[$token] ?? null;
            $e = &$this->entries[$token];
            $e[0] = max($e[0], $t + $this->ttlOf($ttlSeconds) * 1000);
            $e[1] = max($e[1], $t, $d !== null ? $d[0] + 1 : 0);
            return true;
        }, true, false);
    }

    /** true while the token is on the list (any source) and not expired. Never throws. */
    public function has($token): bool
    {
        if (!is_string($token)) {
            return false;
        }
        try {
            return $this->tx(function () use ($token): bool {
                $e = $this->entries[$token] ?? null;
                if ($e === null) {
                    return false;
                }
                if (self::expiry($e) > $this->t()) {
                    return true;
                }
                unset($this->entries[$token]); // expired: gone from this copy (as identity-list.js has())
                return false;
            }, false);
        } catch (\Throwable $e) {
            $this->tell($e);
            return false;
        }
    }

    /** true when any of $tokens is on the list: ONE read of the shared store for all of them (the guard's identityOf
     *  check, AUTO-SEC-W13M 16). Never throws. */
    public function hasAny(array $tokens): bool
    {
        $tokens = array_values(array_filter($tokens, static fn ($x) => self::isToken($x)));
        if ($tokens === []) {
            return false;
        }
        try {
            return $this->tx(function () use ($tokens): bool {
                $t = $this->t();
                foreach ($tokens as $k) {
                    $e = $this->entries[$k] ?? null;
                    if ($e !== null && self::expiry($e) > $t) {
                        return true;
                    }
                }
                return false;
            }, false);
        } catch (\Throwable $e) {
            $this->tell($e);
            return false;
        }
    }

    /** when the token comes off the list (ms epoch), or null when it is not on it */
    public function expiresAt($token)
    {
        if (!is_string($token)) {
            return null;
        }
        return $this->tx(function () use ($token) {
            $e = $this->entries[$token] ?? null;
            if ($e === null) {
                return null;
            }
            $x = self::expiry($e);
            return $x > $this->t() ? $x : null;
        }, false);
    }

    /** take one token off every source (your one-step release, AVAD section 6) and keep a tombstone for maxTtlSeconds:
     *  a restart cache made before the release never brings it back. true = it was on the list, false = it was not,
     *  null = the shared store did not keep the release (every other worker still blocks it; onError told): retry. */
    public function remove($token): ?bool
    {
        if (!self::isToken($token)) {
            return false;
        }
        $failed = new \stdClass();
        $r = $this->tx(function () use ($token): bool {
            $t = $this->t();
            $e = $this->entries[$token] ?? null;
            $x = $e !== null ? self::expiry($e) : 0;
            unset($this->entries[$token]);
            $this->tomb($token, $t, $this->capAt($t), $t);
            return $x > $t;
        }, true, $failed);
        return $r === $failed ? null : $r; // AUTO-SEC-W13M 17: store failure is not "not listed"
    }

    public function size(): int
    {
        return $this->tx(function (): int {
            $this->purge($this->t());
            return count($this->entries);
        }, false);
    }

    /** a LOCAL restart cache of this list, JSON-safe: [format, origin, generation, entries: [{token, expires, at}],
     *  removed: [{token, at, until}], orderAt, orders: [{token, expires}]] (ms epoch; orderAt = issuedAt of the last
     *  console order applied, null when none). Each call is numbered above any generation this list made or loaded.
     *  In the shared store, when the store fails the generation step is kept in this request only (onError told). */
    public function snapshot(): array
    {
        return $this->tx(function (): array {
            $t = $this->t();
            $this->purge($t);
            $out = [];
            $ord = [];
            $gone = [];
            $keys = array_map('strval', array_keys($this->entries));
            sort($keys, SORT_STRING);
            foreach ($keys as $k) {
                $e = $this->entries[$k];
                if ($e[0] > $t) {
                    $out[] = ['token' => $k, 'expires' => $e[0], 'at' => $e[1]];
                }
                if ($e[2] > $t) {
                    $ord[] = ['token' => $k, 'expires' => $e[2]];
                }
            }
            $keys = array_map('strval', array_keys($this->tombs));
            sort($keys, SORT_STRING);
            foreach ($keys as $k) {
                $x = $this->tombs[$k];
                if ($x[1] > $t) {
                    $gone[] = ['token' => $k, 'at' => $x[0], 'until' => $x[1]];
                }
            }
            $this->generation++;
            return ['format' => self::FORMAT, 'origin' => $this->origin, 'generation' => $this->generation, 'entries' => $out,
                'removed' => $gone, 'orderAt' => $this->lastOrderAt, 'orders' => $ord];
        }, true);
    }

    /**
     * restore this list's OWN snapshot (an array, or the object json_decode gives). Another origin, a bad format, a
     * missing generation or one not above every generation this list made or loaded = InvalidArgumentException, nothing
     * changed. It MERGES: nothing held is erased; its releases drop only entries caught at or before them; an entry
     * caught at or before a known release is skipped; the console part is taken only when its orderAt is newer than the
     * last order applied here (and not more than 300 s ahead). The whole snapshot is validated before anything changes.
     * Returns how many entries were taken. In the shared store, when the store fails what it took is kept in this
     * request only (onError told).
     */
    public function load($snap): int
    {
        $s = self::obj($snap);
        if ($s === null || ($s['format'] ?? null) !== self::FORMAT || !self::isList($s['entries'] ?? null)) {
            throw new \InvalidArgumentException('identity list: load needs a ' . self::FORMAT . ' snapshot');
        }
        if (!self::isOrigin($s['origin'] ?? null)) {
            throw new \InvalidArgumentException('identity list: load needs a snapshot with an origin');
        }
        if ($s['origin'] !== $this->origin()) {
            throw new \InvalidArgumentException("identity list: load takes only this list's own snapshot (same originId); share across guards with signed console orders");
        }
        if (array_key_exists('removed', $s) && !self::isList($s['removed'])) {
            throw new \InvalidArgumentException('identity list: snapshot removed must be a list');
        }
        if (array_key_exists('orders', $s) && !self::isList($s['orders'])) {
            throw new \InvalidArgumentException('identity list: snapshot orders must be a list');
        }
        $gen = $s['generation'] ?? null;
        if (!self::isCount($gen)) {
            throw new \InvalidArgumentException('identity list: snapshot generation must be a whole number');
        }
        $orderAt = $s['orderAt'] ?? null;
        if ($orderAt !== null && !self::isCount($orderAt)) {
            throw new \InvalidArgumentException('identity list: snapshot orderAt must be a whole number or null');
        }
        $removed = $s['removed'] ?? [];
        $orders = $s['orders'] ?? [];
        return $this->tx(function () use ($s, $gen, $orderAt, $removed, $orders): int {
            if ($gen <= $this->generation) {
                throw new \InvalidArgumentException('identity list: snapshot is not newer than one this list already made or loaded');
            }
            $t = $this->t();
            $skew = self::LIMITS['orderSkewSeconds'] * 1000;
            $gone = [];
            $take = [];
            $ord = [];
            foreach (array_slice($removed, 0, $this->maxEntries) as $r) {
                $r = self::obj($r);
                if ($r === null || !self::isToken($r['token'] ?? null) || !self::isTime($r['at'] ?? null) || !self::isTime($r['until'] ?? null)) {
                    continue;
                }
                if ($r['until'] <= $t || $r['at'] > $t) {
                    continue; // dated after now: skipped, never clamped (never removes a later catch)
                }
                $gone[] = [$r['token'], $r['at'], min($r['until'], $this->capAt($t))];
            }
            foreach (array_slice($s['entries'], 0, $this->maxEntries) as $x) {
                $x = self::obj($x);
                if ($x === null || !self::isToken($x['token'] ?? null) || !self::isTime($x['expires'] ?? null) || $x['expires'] <= $t
                    || !self::isTime($x['at'] ?? null) || $x['at'] > $t + $skew) {
                    continue;
                }
                $take[] = [$x['token'], min($x['expires'], $this->capAt($t)), $x['at']];
            }
            $oa = $orderAt === null ? null : (int) $orderAt;
            $newer = $oa !== null && ($this->lastOrderAt === null || $oa > $this->lastOrderAt)
                && $oa <= intdiv((int) floor($t), 1000) + self::LIMITS['orderSkewSeconds'];
            if ($newer) {
                foreach (array_slice($orders, 0, $this->maxEntries) as $x) {
                    $x = self::obj($x);
                    if ($x === null || !self::isToken($x['token'] ?? null) || !self::isTime($x['expires'] ?? null) || $x['expires'] <= $t) {
                        continue;
                    }
                    $d = $this->tombs[$x['token']] ?? null;
                    if ($d !== null && $oa * 1000 <= $d[0]) {
                        continue; // released here after that order was issued (seconds vs ms): stale
                    }
                    $ord[] = [$x['token'], min($x['expires'], $this->capAt($t))];
                }
            }
            // validated: now mutate
            $this->generation = (int) $gen;
            foreach ($gone as [$token, $at, $until]) {
                $this->tomb($token, $at, $until, $t);
                $this->honour($token, $at);
            }
            $n = 0;
            foreach ($take as [$token, $exp, $at]) {
                $d = $this->tombs[$token] ?? null;
                if ($d !== null && $at <= $d[0]) {
                    continue; // caught before a release we know of: stale
                }
                $this->entry($token, $t);
                $this->entries[$token][0] = max($this->entries[$token][0], $exp);
                $this->entries[$token][1] = max($this->entries[$token][1], $at);
                $n++;
            }
            if ($newer) {
                $this->clearOrder();
                foreach ($ord as [$token, $exp]) {
                    $this->entry($token, $t);
                    $this->entries[$token][2] = max($this->entries[$token][2], $exp);
                }
                $this->lastOrderAt = $oa;
            }
            return $n;
        }, true);
    }

    /**
     * apply your console's signed order: {orgId, issuedAt (unix s), identities: [{token, ttlSeconds}]} with the header
     * "t=<unix s>,v1=<hex HMAC-SHA-256(orderKey, t + '.' + rawBody)>". Returns ['ok' => true, 'applied' => n] or
     * ['ok' => false, 'reason' => ...]; never throws; on any failure the list is unchanged. The signed order is your
     * console's word: it is applied even over a local release (tombstone).
     */
    public function applySignedOrder($rawBody, $header): array
    {
        try {
            if (!is_string($this->orderKey) || !is_string($this->orgId)) {
                return ['ok' => false, 'reason' => 'not_configured'];
            }
            if (!is_string($rawBody) || strlen($rawBody) > self::LIMITS['maxOrderBytes']) {
                return ['ok' => false, 'reason' => 'bad_body'];
            }
            $h = is_string($header) ? preg_replace(self::TRIM_RE, '', $header) : '';
            if (!is_string($h) || preg_match('/\At=([0-9]{1,12}),v1=([0-9a-f]{64})\z/', $h, $m) !== 1) {
                return ['ok' => false, 'reason' => 'bad_signature'];
            }
            $ts = (int) $m[1];
            $nowS = intdiv((int) floor(($this->now)()), 1000);
            if (abs($nowS - $ts) > self::LIMITS['orderSkewSeconds']) {
                return ['ok' => false, 'reason' => 'stale'];
            }
            if (!hash_equals(hash_hmac('sha256', $m[1] . '.' . $rawBody, $this->orderKey), $m[2])) {
                return ['ok' => false, 'reason' => 'bad_signature'];
            }
            $j = json_decode($rawBody, false, 0x7fffffff);
            if (json_last_error() !== JSON_ERROR_NONE) {
                return ['ok' => false, 'reason' => 'bad_body'];
            }
            if (!($j instanceof \stdClass) || !is_string($j->orgId ?? null) || $j->orgId !== $this->orgId) {
                return ['ok' => false, 'reason' => 'wrong_org'];
            }
            $ia = $j->issuedAt ?? null;
            if (!(is_int($ia) || (is_float($ia) && is_finite($ia) && floor($ia) === $ia)) || $ia != $ts) {
                return ['ok' => false, 'reason' => 'bad_body'];
            }
            $ids = $j->identities ?? null;
            return $this->tx(function () use ($ts, $ids): array {
                if ($this->lastOrderAt !== null && $ts <= $this->lastOrderAt) {
                    return ['ok' => false, 'reason' => 'replay'];
                }
                if (!is_array($ids)) {
                    return ['ok' => false, 'reason' => 'bad_body'];
                }
                $t = $this->t();
                $take = [];
                foreach (array_slice($ids, 0, $this->maxEntries) as $x) {
                    if ($x instanceof \stdClass && self::isToken($x->token ?? null)) {
                        $take[] = [$x->token, $this->ttlOf($x->ttlSeconds ?? null)];
                    }
                }
                $this->clearOrder();
                foreach ($take as [$token, $ttl]) {
                    $this->entry($token, $t);
                    $this->entries[$token][2] = max($this->entries[$token][2], $t + $ttl * 1000);
                }
                $this->lastOrderAt = $ts;
                $held = [];
                foreach ($take as [$token]) {
                    if (($this->entries[$token][2] ?? 0) > $t) {
                        $held[$token] = true; // AUTO-SEC-W13M 18: count the tokens actually on the list
                    }
                }
                return ['ok' => true, 'applied' => count($held)];
            }, true, ['ok' => false, 'reason' => 'store'], 250000000);
        } catch (\Throwable $e) {
            return ['ok' => false, 'reason' => 'error'];
        }
    }

    // ---- the shared store -----------------------------------------------------------------------------------------

    /**
     * run $fn over the list's state: in memory, or (with a store) over the record just read; $write = under the record's
     * exclusive lock and written back. The store failing = $fn runs over the state this request already holds and the
     * change stays in this request (onError told): fail open.
     */
    private function tx(callable $fn, bool $write, $failed = null, int $budgetNs = SharedState::DECOY_LOCK_BUDGET_NS)
    {
        if ($this->store === null) {
            $pid = (int) getmypid();
            if ($pid !== $this->pid) { // forked (pcntl_fork, Swoole workers): each worker its own origin unless given
                $this->pid = $pid;
                if (!$this->originGiven) {
                    $this->origin = self::randomOrigin();
                }
            }
            return $fn();
        }
        if (!$write) {
            try {
                $this->import($this->store->read(self::RECORD));
            } catch (\Throwable $e) {
                $this->tell($e);
            }
            return $fn();
        }
        $done = false;
        $out = null;
        $err = null;
        try {
            $this->store->update(self::RECORD, function (?array $rec) use ($fn, &$done, &$out, &$err): ?array {
                $this->import($rec);
                try {
                    $out = $fn();
                } catch (\InvalidArgumentException $e) {
                    $err = $e; // load() refused: nothing changed, nothing written
                    return null;
                }
                $done = true;
                return $this->export();
            }, $budgetNs);
            $stored = true;
        } catch (\Throwable $e) {
            $this->tell($e);
            $stored = false;
        }
        if ($err !== null) {
            throw $err;
        }
        if (!$stored && $failed !== null) {
            return $failed; // AUTO-SEC-W13M 14: a change the store did not keep is reported as not made (add, orders)
        }
        return $done ? $out : $fn();
    }

    private function export(): array
    {
        $t = $this->t();
        $last = 0;
        foreach ($this->entries as $e) {
            $last = max($last, self::expiry($e));
        }
        foreach ($this->tombs as $x) {
            $last = max($last, $x[1]);
        }
        $left = max(0, ($last - $t) / 1000);
        if ($this->lastOrderAt !== null) {
            // the replay watermark outlives the skew window and the longest a cached order entry can live (a stale
            // restart cache never passes the generation check after the record expired)
            $left = max($left, 2 * self::LIMITS['orderSkewSeconds'], $this->maxTtl);
        }
        // 'x' = seconds the record must live (SharedState::ttl: the APCu TTL), AUTO-SEC-W13M 13
        return ['x' => (int) ceil($left), 'il' => ['origin' => $this->origin, 'generation' => $this->generation, 'orderAt' => $this->lastOrderAt,
            'e' => $this->entries === [] ? new \stdClass() : $this->entries, 't' => $this->tombs === [] ? new \stdClass() : $this->tombs]];
    }

    /** the record's list (a missing or unusable record = an empty list, as SharedState treats it); bad rows skipped */
    private function import(?array $rec): void
    {
        $l = is_array($rec['il'] ?? null) ? $rec['il'] : [];
        if (!$this->originGiven && self::isOrigin($l['origin'] ?? null)) {
            $this->origin = $l['origin']; // one list per store: every worker shares its origin
        }
        $this->generation = self::isCount($l['generation'] ?? null) ? (int) $l['generation'] : 0;
        $this->lastOrderAt = self::isCount($l['orderAt'] ?? null) ? (int) $l['orderAt'] : null;
        $this->entries = [];
        foreach (is_array($l['e'] ?? null) ? $l['e'] : [] as $k => $e) {
            if (count($this->entries) < $this->maxEntries && self::isToken((string) $k) && is_array($e) && count($e) === 3
                && self::isTime($e[0] ?? null) && self::isTime($e[1] ?? null) && self::isTime($e[2] ?? null)) {
                $this->entries[(string) $k] = [$e[0], $e[1], $e[2]];
            }
        }
        $this->tombs = [];
        foreach (is_array($l['t'] ?? null) ? $l['t'] : [] as $k => $x) {
            if (count($this->tombs) < $this->maxEntries && self::isToken((string) $k) && is_array($x) && count($x) === 2
                && self::isTime($x[0] ?? null) && self::isTime($x[1] ?? null)) {
                $this->tombs[(string) $k] = [$x[0], $x[1]];
            }
        }
    }

    private function tell(\Throwable $e): void
    {
        if ($this->onError === null) {
            return;
        }
        try {
            ($this->onError)($e);
        } catch (\Throwable $ignored) {
            // a raising onError never reaches the guard
        }
    }

    // ---- internals ------------------------------------------------------------------------------------------------

    /** @return int|float */
    private function t()
    {
        $v = ($this->now)();
        return is_float($v) && floor($v) === $v && abs($v) < 1e15 ? (int) $v : $v;
    }

    private function capAt($t)
    {
        return $t + $this->maxTtl * 1000;
    }

    private static function expiry(array $e)
    {
        return max($e[0], $e[2]);
    }

    private function ttlOf($v): int
    {
        return self::isTime($v) ? self::clampInt($v, $this->defTtl, 1, $this->maxTtl) : $this->defTtl;
    }

    private function purge($t): void
    {
        foreach ($this->entries as $k => $e) {
            if ($e[0] <= $t) {
                $e[0] = 0;
                $e[1] = 0;
            }
            if ($e[2] <= $t) {
                $e[2] = 0;
            }
            if (self::expiry($e) == 0) {
                unset($this->entries[$k]);
            } else {
                $this->entries[$k] = $e;
            }
        }
        foreach ($this->tombs as $k => $x) {
            if ($x[1] <= $t) {
                unset($this->tombs[$k]);
            }
        }
    }

    /** at the cap the soonest local-only entry makes room (AUTO-SEC-W13M 18); for a console order or a load, when every
     *  entry is held by the order, the soonest of any; for a local catch never an entry the console's order holds
     *  (AUTO-SEC-W13M 15): false = no room */
    private function makeRoom($t, bool $local = false): bool
    {
        if (count($this->entries) < $this->maxEntries) {
            return true;
        }
        $this->purge($t);
        if (count($this->entries) < $this->maxEntries) {
            return true;
        }
        $worst = null;
        $w = INF;
        foreach ([true, false] as $localOnly) {
            foreach ($this->entries as $k => $e) {
                if ($localOnly && $e[2] > $t) {
                    continue;
                }
                $x = self::expiry($e);
                if ($x < $w) {
                    $w = $x;
                    $worst = $k;
                }
            }
            if ($worst !== null || $local) {
                break;
            }
        }
        if ($worst === null) {
            return false;
        }
        unset($this->entries[$worst]);
        return true;
    }

    private function entry(string $token, $t, bool $local = false): bool
    {
        if (!isset($this->entries[$token])) {
            if (!$this->makeRoom($t, $local)) {
                return false;
            }
            $this->entries[$token] = [0, 0, 0];
        }
        return true;
    }

    private function tomb(string $token, $at, $until, $t): void
    {
        if (isset($this->tombs[$token])) {
            $this->tombs[$token] = [max($this->tombs[$token][0], $at), max($this->tombs[$token][1], $until)];
            return;
        }
        if (count($this->tombs) >= $this->maxEntries) {
            foreach ($this->tombs as $k => $x) {
                if ($x[1] <= $t) {
                    unset($this->tombs[$k]);
                }
            }
            if (count($this->tombs) >= $this->maxEntries) {
                $worst = null;
                $w = INF;
                foreach ($this->tombs as $k => $x) {
                    if ($x[1] < $w) {
                        $w = $x[1];
                        $worst = $k;
                    }
                }
                if ($worst !== null) {
                    unset($this->tombs[$worst]);
                }
            }
        }
        $this->tombs[$token] = [$at, $until];
    }

    private function honour(string $token, $at): void
    {
        $e = $this->entries[$token] ?? null;
        if ($e === null) {
            return;
        }
        if ($e[0] != 0 && $e[1] <= $at) {
            $e[0] = 0;
            $e[1] = 0;
        }
        if (self::expiry($e) == 0) {
            unset($this->entries[$token]);
        } else {
            $this->entries[$token] = $e;
        }
    }

    private function clearOrder(): void
    {
        foreach ($this->entries as $k => $e) {
            $e[2] = 0;
            if (self::expiry($e) == 0) {
                unset($this->entries[$k]);
            } else {
                $this->entries[$k] = $e;
            }
        }
    }

    private static function clampInt($v, int $d, int $lo, int $hi): int
    {
        if (!self::isTime($v)) {
            return $d;
        }
        $f = floor((float) $v);
        return (int) min($hi, max($lo, $f));
    }

    /** a finite number that is not a boolean (JavaScript typeof number + Number.isFinite; a huge integer literal
     *  json_decodes to INF, which is not a number here either) */
    private static function isTime($v): bool
    {
        return is_int($v) || (is_float($v) && is_finite($v));
    }

    /** a whole number 0..2**53-1 (Number.isSafeInteger and >= 0); 5.0 counts, as JSON.parse reads it as 5 */
    private static function isCount($v): bool
    {
        return self::isTime($v) && floor((float) $v) == $v && $v >= 0 && $v <= self::SAFE_MAX;
    }

    private static function isOrigin($g): bool
    {
        return is_string($g) && preg_match('/\A[A-Za-z0-9._:-]{1,64}\z/', $g) === 1;
    }

    /** a JSON object as an array (an object from json_decode, or an array that is not a non-empty list); else null */
    private static function obj($v): ?array
    {
        if ($v instanceof \stdClass) {
            return get_object_vars($v);
        }
        return is_array($v) && ($v === [] || !array_is_list($v)) ? $v : null;
    }

    /** a JSON array (never an object from json_decode) */
    private static function isList($v): bool
    {
        return is_array($v) && array_is_list($v);
    }

    /** the UTF-16 length JavaScript's String#length gives (no mbstring needed) */
    private static function jsLength(string $s): int
    {
        $chars = preg_match_all('/./su', $s);
        if ($chars === false) {
            return strlen($s);
        }
        return $chars + (int) preg_match_all('/[\x{10000}-\x{10FFFF}]/u', $s);
    }

    private static function randomOrigin(): string
    {
        return 'o-' . bin2hex(random_bytes(8));
    }
}
