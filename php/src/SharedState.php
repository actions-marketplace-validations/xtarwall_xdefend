<?php

declare(strict_types=1);

namespace XDefend;

/**
 * Shared decoy-block / rate-limit state across requests, for the PHP setups where every request starts fresh (PHP-FPM,
 * mod_php, CGI, LiteSpeed, `php -S`). Without it a decoy toucher is never blocked on its next request and the 429 hold
 * never builds, because the guard's tables die with the request.
 *
 * The state is split into 256 small RECORDS, so a request reads one record and a change rewrites one: the record of a
 * source is picked by the first byte of the HMAC of its ADDRESS key (the IPv4 /32, the IPv6 /64), never by a network,
 * so one network's sources spread over every record and cannot fill one record to crowd out a neighbour.
 * - FILE backend (default): 256 record files (`xdefend-<ns>-r-<xx>.json`, xx = the first HMAC byte), each with its own
 *   lock file, in a per-user 0700 folder under sys_get_temp_dir() (or the folder you name), every file 0600. A writer
 *   takes its record's lock with LOCK_NB and a bounded retry with backoff (about 1 ms in all for a rule match, about
 *   25 ms for a decoy block; a busy record = the change is kept in this request only, fail open), writes a temp file in
 *   the same folder, checks every byte landed, then moves the record aside (`-r-<xx>.json.old`), renames the temp file
 *   to the record's name and unlinks the old one: never a rename OVER an existing file, which ext4 turns into a flush
 *   of the new file (auto_da_alloc) that stalled decoy hits 7-9 ms, tail 119 ms, on NVMe-disk Linux VMs (XDefend
 *   0.1.10 items 7 + 14, XD029P). A reader (no lock needed) sees the old record or the new one, never half of one: in
 *   the moment between the two renames it reads the moved-aside old record (see read()).
 * - APCu ONLY when you opt in (`['backend' => 'apcu']` or XDEFEND_SHARED_STATE=apcu): one APCu key per record (256 at
 *   most), with its own TTL. APCu memory belongs to the PHP-FPM master and is shared by ALL pools it forks (other users'
 *   pools included), so use APCu only when the whole PHP-FPM master (every pool) serves this one app; each
 *   blob is MACed with the key from the 0600 file (the key itself is never put in APCu) and written only under an
 *   owned lock (same bounded retry) plus the record's file lock; its freshness counter is a 0600 file beside the key,
 *   raised BEFORE the blob is stored (see fresh()), so an APCu writer cannot get an older blob of a record trusted again
 *   (limits in fresh()); a reader that is not sure (a write in flight, a counter file caught mid-rename) never reads
 *   an active block as gone: it settles under the record's lock, else reads the newest MAC-valid blob it saw (the
 *   one rule, see apcuRead()); a counter file that still cannot be read with the lock held fails closed (that record
 *   empty and not written).
 *
 * What a record holds: per source key, the time a decoy block ends, the time a 429 hold ends and the repeat-match window,
 * with the source's two network keys. Never a body, a path, a header or a secret: source keys (the IP, its /24 and
 * /16, or /64 /48 /32) are stored as HMAC-SHA-256 under a random key kept in a 0600 file beside it, so the store does not
 * list your visitors' addresses. Every write drops expired entries. Caps (FIX-LIST item 22): at most RECORD_CAP live
 * blocks, holds and repeat-match windows per table in a record (MAX_ENTRIES / 256), split by address family: FAMILY_CAP
 * (half) for IPv4 and FAMILY_CAP for IPv6, so an IPv6 flood never touches IPv4 carry-over (or the reverse). Within a
 * family, once its half holds SHARE_FROM (3/4) live blocks or holds, one wide network (/16, /32) gets no new one past
 * WIDE_SHARE (1/8 of the half) and one /24 or /48 none past NET_SHARE (1/16); below 3/4 a network may go past its
 * WIDE_SHARE only while the half's wide networks together hold fewer than WIDE_EXCESS (3) past theirs (0.1.8 items 6 and
 * 12), so a lone rotating /48 carries up to 7 and filling a half still takes 8 or more distinct /16s or /32s
 * (the network keys carry a '4.' / '6.' family tag outside the HMAC; an untagged older key counts only toward
 * RECORD_CAP, and a key with no family keeps its shares always). A live block or hold is NEVER evicted to
 * make room and a network is never blocked as a
 * whole: at a cap the NEW block or hold is not carried over (told once, CAP), so a flood can neither unblock itself or
 * anyone else nor lock out a shared network; a decoy block refused at a cap takes no lock and writes nothing. Repeat-
 * match windows are counts, not blocks (FIX-LIST item 24; 0.1.9 items 13 + 15, crowdedness first): a network at its
 * share drops one of its OWN windows (its oldest below the threshold, else its threshold window closest to expiry), and a
 * family's full window half drops from that family's most crowded network, threshold windows counted, the same way
 * inside it; a less crowded network's window never goes while a more crowded one exists, and no table grows past its
 * cap, so a new source is always counted. A source whose hold
 * is refused at a cap keeps its own repeat-match window and gets 429 while that window is at the threshold (FIX-LIST
 * item 27): no record- or network-wide bucket, so a full table never limits an unrelated source. An 'o' field in an
 * older record is ignored and dropped on the next write. A record over MAX_BYTES, unreadable,
 * corrupt or failing its MAC is treated as EMPTY (reported once to onError) and the next write replaces it: it never
 * turns the guard off. Any other store error reaches onError and the guard carries on with per-process state (fail
 * open): the store never changes a decision by failing.
 */
final class SharedState
{
    public const MAX_ENTRIES = 16384;
    public const RECORDS = 256;
    /** live entries per table in one record (MAX_ENTRIES / RECORDS); raised from 20 on 24 Dec: a full store measured 0.22 ms clean / 0.63 ms decoy median, records ~24 KB */
    public const RECORD_CAP = 64;
    /** each address family's half of a record's table (XD-REVIEW2 finding 1): an IPv6 flood never fills the IPv4 half */
    public const FAMILY_CAP = 32;
    /** one wide network (IPv4 /16, IPv6 /32) in a family's half: 1/8 of it (past it below SHARE_FROM only within WIDE_EXCESS; filling a half takes 8+ such networks) */
    public const WIDE_SHARE = 4;
    /** one IPv4 /24 or IPv6 /48 in a family's half: 1/16 of it */
    public const NET_SHARE = 2;
    /**
     * the small shares (WIDE_SHARE, NET_SHARE) apply to blocks and holds only once a family's half holds this many live
     * entries (3/4 of FAMILY_CAP; XDefend 0.1.8 item 6): below that a network may use free slots, so a rotating /48 in an
     * otherwise empty record keeps carrying blocks. Never by eviction: at a cap the NEW entry is still not carried over.
     */
    public const SHARE_FROM = 24;
    /**
     * below SHARE_FROM, the slots that wide networks (/16, /32) together may hold past their WIDE_SHARE in a family's
     * half (XDefend 0.1.8 item 12): 3, so a lone network carries up to 7 and filling a half still takes 8 or more
     * distinct /16s or /32s (7 networks hold at most 7 x 4 + 3 = 31 of 32; XD-REVIEW2 finding 1's bar)
     */
    public const WIDE_EXCESS = 3;
    /** one record's size limit (a full record is about 24 KB) */
    public const MAX_BYTES = 256 * 1024;
    /** a record's lock was not free within the retry budget: the change is kept in this request only (fail open) */
    public const BUSY = 'xdefend shared state: store busy; this change kept in this request only';
    /** a cap was reached (a record's table, or one network's share of it): the NEW entry is not carried over */
    public const CAP = 'xdefend shared state: store cap reached for a network; this new block / hold is not carried over (existing ones stay)';
    /** none of the default folders is usable (another local user owns it, or it is open to others or a symlink; the home one also when it is, holds or sits under the document root) */
    public const NO_FOLDER = 'xdefend shared state: the default store folders are refused (owned by another user, open to others or a symlink; ~/.cache/xdefend also when the home folder is, holds or sits under the document root); set XDEFEND_SHARED_STATE_DIR (or the sharedState dir option) to a 0700 folder of yours';
    /** an APCu blob older than its record's freshness counter (a replayed blob; the counter is a file, 0.1.9) */
    public const STALE = 'xdefend shared state: APCu store older than its freshness counter (replayed?); treated as empty';
    /** a record's counter file exists but cannot be read or holds no count: that record is empty and not written (fail closed) */
    public const COUNTER_BAD = 'xdefend shared state: a record\'s APCu freshness counter file cannot be read or holds no count; that record is treated as empty and not written (remove the file to reset it)';
    /** the next count would pass COUNT_MAX (18 digits): not written */
    public const COUNTER_FULL = 'xdefend shared state: a record\'s APCu freshness counter is at its limit; this change kept in this request only (remove the counter file to reset it)';
    /** the largest count a counter file holds (18 digits; fileCount() reads no more) */
    private const COUNT_MAX = 999999999999999999;
    /** a seed part (the APCu copy, a blob's count) is taken only below this (REVIEW-AUTO-XD024 5) */
    private const SEED_MAX = 1000000000000000;
    /** fileCount(): the open + inode check is tried this many times (a rename between them is a write, not a fault) */
    private const COUNT_TRIES = 4;
    /** apcu_store() refused the record (APCu memory full or the entry too big) */
    public const APCU_FULL = 'xdefend shared state: APCu refused the write (cache full?); this change kept in this request only';
    private const VERSION = 2;
    /** the bounded lock wait (FIX-LIST item 23): a rule match waits about 1 ms in all, a decoy block about 25 ms */
    public const LOCK_BUDGET_NS = 1000000;
    public const DECOY_LOCK_BUDGET_NS = 25000000;
    /** the backoff between tries: from this many microseconds, doubling, at most LOCK_SLEEP_MAX_US */
    private const LOCK_SLEEP_US = 20;
    private const LOCK_SLEEP_MAX_US = 2000;
    /** a temp file older than this (seconds) was left by a killed worker and is swept */
    private const TMP_AGE = 300;
    /** a once-only message is told again after this long (seconds) */
    private const TOLD_TTL = 86400;
    /** the longest an APCu blob lives (a block or window longer than this is still dropped by the guard on read) */
    private const MAX_TTL = 7 * 86400;
    /** SAPIs where every request starts with fresh PHP state: the store is on there unless turned off */
    private const FRESH_SAPIS = ['cli-server', 'fpm-fcgi', 'apache2handler', 'cgi-fcgi', 'cgi', 'litespeed', 'apache2filter'];

    /** tests only: an object with fetch/store/add/delete methods standing in for the APCu extension */
    public static $apcuFake = null;
    /** tests only: every source in this one record (the worst case of a crowded record) */
    public static ?string $forceRecordForTests = null;
    /** tests only: the default folders (see defaultDirsFor()) */
    public static ?array $defaultDirsForTests = null;
    /** a write sweeps stale temp files once in this many writes (1 = every write) */
    public static int $sweepEvery = 64;
    /** messages already reported in this process (a corrupt store is reported once, not on every request) */
    private static array $told = [];

    private string $backend;
    private string $ns;
    /** @var list<string|\Closure> the folders to try, in order (two or three when defaulted; a Closure resolves one late, null = none) */
    private array $dirs;
    private ?string $dir = null;
    private ?string $key = null;
    /** @var callable|null */
    private $reporter = null;

    private function __construct(string $backend, string $ns, array $dirs)
    {
        $this->backend = $backend;
        $this->ns = $ns;
        $this->dirs = $dirs;
    }

    /**
     * sharedState option: null = auto (on in a fresh-per-request SAPI, off under plain CLI, where long-running servers
     * keep state in the guard object), false = off, true = on, or ['backend' => 'auto'|'file'|'apcu', 'dir' => path,
     * 'namespace' => string]. 'auto' is the file backend; APCu only when asked here (prepend.php: XDEFEND_SHARED_STATE=apcu).
     * Throws InvalidArgumentException on a bad value (as every other option does).
     */
    public static function fromOption($o): ?self
    {
        if ($o === false) {
            return null;
        }
        if ($o === null) {
            if (!in_array(PHP_SAPI, self::FRESH_SAPIS, true)) {
                return null;
            }
            $o = [];
        } elseif ($o === true) {
            $o = [];
        } elseif (!is_array($o)) {
            throw new \InvalidArgumentException('xdefend: sharedState must be true, false or an array (backend, dir, namespace)');
        }
        $unknown = array_diff(array_keys($o), ['backend', 'dir', 'namespace']);
        if ($unknown) {
            throw new \InvalidArgumentException('xdefend: unknown sharedState option(s): ' . implode(', ', $unknown));
        }
        $backend = $o['backend'] ?? 'auto';
        if (!in_array($backend, ['auto', 'apcu', 'file'], true)) {
            throw new \InvalidArgumentException('xdefend: sharedState backend must be auto, file or apcu');
        }
        $dir = $o['dir'] ?? null;
        if ($dir !== null && (!is_string($dir) || $dir === '')) {
            throw new \InvalidArgumentException('xdefend: sharedState dir must be a non-empty string');
        }
        $ns = $o['namespace'] ?? null;
        if ($ns !== null && (!is_string($ns) || $ns === '')) {
            throw new \InvalidArgumentException('xdefend: sharedState namespace must be a non-empty string');
        }
        if ($backend === 'apcu' && !self::apcuAvailable()) {
            throw new \InvalidArgumentException('xdefend: sharedState backend apcu: the APCu extension is not loaded or not enabled');
        }
        if ($backend === 'auto') {
            $backend = 'file'; // never APCu by default: it is shared across every app in an FPM pool
        }
        // one store per app unless named: the app root above vendor/ (every worker of one app shares it). A release-
        // directory deploy (Deployer, Envoyer, Capistrano) has a new root per release: name a namespace there.
        $root = self::appRoot(__DIR__);
        $ns = substr(hash('sha256', $ns ?? ('lib:' . $root)), 0, 24);
        // the folder holds the HMAC key for both backends (the key never goes into APCu)
        return new self($backend, $ns, $dir !== null ? [$dir] : (self::$defaultDirsForTests ?? self::defaultDirs($root)));
    }

    /** the app root: the folder above the nearest vendor/ in $dir (Composer installs), else $dir itself */
    public static function appRoot(string $dir): string
    {
        $p = strrpos($dir, DIRECTORY_SEPARATOR . 'vendor' . DIRECTORY_SEPARATOR);
        if ($p === false && substr($dir, -7) === DIRECTORY_SEPARATOR . 'vendor') {
            $p = strlen($dir) - 7;
        }
        return $p !== false && $p > 0 ? substr($dir, 0, $p) : $dir;
    }

    private static function apcuAvailable(): bool
    {
        return self::$apcuFake !== null
            || (function_exists('apcu_fetch') && function_exists('apcu_enabled') && apcu_enabled());
    }

    /** every APCu call goes through here (the test fake, else the extension) */
    private static function apcu(string $op, ...$a)
    {
        if (self::$apcuFake !== null) {
            return self::$apcuFake->$op(...$a);
        }
        switch ($op) {
            case 'fetch':
                $v = apcu_fetch($a[0], $ok);
                return $ok ? $v : null;
            case 'store':
                return apcu_store($a[0], $a[1], $a[2]);
            case 'add':
                return apcu_add($a[0], $a[1], $a[2]);
            case 'delete':
                return apcu_delete($a[0]);
            case 'inc':
                $v = apcu_inc($a[0], 1, $ok, $a[1]);
                return $ok ? $v : false;
        }
        throw new \LogicException('xdefend shared state: unknown APCu op');
    }

    /** the default folders; the home one is looked up only once both temp folders are refused (no passwd lookup per request) */
    private static function defaultDirs(string $root): array
    {
        $tmp = sys_get_temp_dir();
        $dirs = self::defaultDirsFor($root, $tmp, null);
        $dirs[] = static function () use ($root, $tmp): ?string {
            $doc = $_SERVER['DOCUMENT_ROOT'] ?? null;
            return self::defaultDirsFor($root, $tmp, self::homeDir(), is_string($doc) ? $doc : null)[2] ?? null;
        };
        return $dirs;
    }

    /**
     * the default folders, tried in order: the per-user folder under the temp folder, a second one named for this app
     * too, then ~/.cache/xdefend in this user's home (XD-REVIEW2 finding 4, 0.1.8 item 1). On a shared host another local
     * user can pre-create both temp folders (their names are guessable; refused: not ours), which must not turn the
     * store off: nobody else can create a folder in our home. Each is checked the same way (ours, 0700, not a symlink).
     * No home folder known, or a home that is, holds or sits under the web document root $docRoot (when known; its store
     * and HMAC key could be served, REVIEW-XD-PR72): the two temp folders only, so the defaults end in NO_FOLDER.
     * @return list<string>
     */
    public static function defaultDirsFor(string $root, string $tmp, ?string $home, ?string $docRoot = null): array
    {
        $uid = function_exists('posix_geteuid') ? (string) posix_geteuid() : substr(hash('sha256', (string) get_current_user()), 0, 12);
        $base = rtrim($tmp, '/\\') . DIRECTORY_SEPARATOR . 'xdefend-' . $uid;
        $dirs = [$base, $base . '-' . substr(hash('sha256', $root), 0, 12)];
        $home = $home !== null ? rtrim($home, '/\\') : '';
        if ($home !== '' && !self::overlapsDocRoot($home, $docRoot)) {
            $dirs[] = $home . DIRECTORY_SEPARATOR . '.cache' . DIRECTORY_SEPARATOR . 'xdefend';
        }
        return $dirs;
    }

    /** whether $home is, holds or sits under $docRoot (as given, and with symlinks resolved); an empty $docRoot: unknown */
    private static function overlapsDocRoot(string $home, ?string $docRoot): bool
    {
        if ($docRoot === null || trim($docRoot) === '') {
            return false;
        }
        $pairs = [[$home, $docRoot]];
        $rh = @realpath($home);
        $rd = @realpath($docRoot);
        if (is_string($rh) || is_string($rd)) {
            $pairs[] = [is_string($rh) ? $rh : $home, is_string($rd) ? $rd : $docRoot];
        }
        foreach ($pairs as [$a, $b]) {
            $a = rtrim(str_replace('\\', '/', $a), '/') . '/';
            $b = rtrim(str_replace('\\', '/', $b), '/') . '/';
            if (strncmp($a, $b, strlen($b)) === 0 || strncmp($b, $a, strlen($a)) === 0) {
                return true;
            }
        }
        return false;
    }

    /** this user's home folder: posix_getpwuid(posix_geteuid()) (the passwd entry, not the environment), else $HOME */
    public static function homeDir(): ?string
    {
        if (function_exists('posix_getpwuid') && function_exists('posix_geteuid')) {
            $pw = @posix_getpwuid(posix_geteuid());
            $d = is_array($pw) ? ($pw['dir'] ?? null) : null;
            if (is_string($d) && $d !== '') {
                return $d;
            }
        }
        $h = getenv('HOME');
        return is_string($h) && $h !== '' ? $h : null;
    }

    public function backend(): string
    {
        return $this->backend;
    }

    /** where a corrupt / oversized / tampered store is reported (once per message) */
    public function setReporter(?callable $fn): void
    {
        $this->reporter = $fn;
    }

    /**
     * report a message once: once per process, and with a store, once per 24 h across requests (a marker file in the
     * store folder; under FPM every request is a new process state). Fails open: a marker that cannot be read or made
     * means the message is told.
     */
    public static function tellOnce(?callable $fn, string $msg, ?self $store = null): void
    {
        if ($fn === null || isset(self::$told[$msg])) {
            return;
        }
        self::$told[$msg] = true;
        if ($store !== null && $store->toldRecently($msg)) {
            return;
        }
        $fn(new \RuntimeException($msg));
    }

    /** true when $msg was told from this store folder in the last 24 h; else marks it told now (false) */
    private function toldRecently(string $msg): bool
    {
        try {
            $path = $this->file('told-' . sha1($msg));
            clearstatcache(true, $path);
            if (is_link($path)) {
                return false;
            }
            $m = @filemtime($path);
            if ($m !== false && $m > time() - self::TOLD_TTL) {
                return true;
            }
            $old = umask(0077);
            try {
                @touch($path);
            } finally {
                umask($old);
            }
        } catch (\Throwable $e) {
            // no usable folder: told (per process only)
        }
        return false;
    }

    /** for tests: let once-only messages show again (the per-process part; markers live in the store folder) */
    public static function resetToldForTests(): void
    {
        self::$told = [];
    }

    /** the HMAC of a source key (128 bits, hex), under this store's random key */
    public function hashKey(string $k): string
    {
        return substr(hash_hmac('sha256', $k, $this->secret()), 0, 32);
    }

    /**
     * the record that holds a source: the first byte of the HMAC of its ADDRESS key (the IPv4 /32, the IPv6 /64), for
     * both backends (so APCu holds at most 256 record keys however many /64s a network rotates through)
     */
    public function recordOf(string $addressHash): string
    {
        if (self::$forceRecordForTests !== null) {
            return self::$forceRecordForTests;
        }
        return substr($addressHash, 0, 2);
    }

    /** one record's tables, or null when there is nothing or it is unusable (throws only on an unsafe store) */
    public function read(string $rid): ?array
    {
        return $this->readRecord($rid, false);
    }

    /** $locked: the caller holds the record's LOCK_EX (update()), so the record or its moved-aside copy is always there */
    private function readRecord(string $rid, bool $locked): ?array
    {
        if ($this->backend === 'apcu') {
            return $this->apcuRead($rid);
        }
        $path = $this->file('r-' . $rid . '.json');
        // a writer moves the record aside, renames the new one in, then unlinks the old one (replace() with $aside): a
        // record missing in that moment is read from its moved-aside copy (the previous record, whole), and a reader that
        // misses both (the writer finished in between) looks again; a record never written has neither (nor a lock file)
        for ($try = 0; $try < self::READ_TRIES; $try++) {
            foreach ([$path, $path . '.old'] as $p) {
                $s = $this->readFile($p);
                if ($s !== null) {
                    if ($s === '') {
                        // PR #116 review LOW: a record is never written empty (encode() always writes {"v":..}), so an
                        // empty record file (a delayed-allocation file after an OS crash) is unusable, never "no record"
                        $this->unusable('xdefend shared state: store record empty; treated as empty');
                        return null;
                    }
                    return $this->decode($s);
                }
            }
            if (!file_exists($this->file('r-' . $rid . '.lock'))) {
                return null;
            }
        }
        if ($locked) {
            return null; // under our own LOCK_EX a miss is "no record" (a closure returning null leaves only the lock file)
        }
        // PR #116 review LOW (SharedState.php:397): three misses in a row while the lock file exists straddled a writer
        // (the crash-recovery gap: a leftover .old unlinked, the new record not renamed in yet), never "no record" on
        // their own: wait for the writer with LOCK_SH (non-blocking tries within LOCK_BUDGET_NS, looking again between
        // tries, as apcuRead does) and read once more under it, where a miss is the truth. Not free in time: unusable
        // (told), never a silent "nothing here".
        $h = $this->open($this->file('r-' . $rid . '.lock'));
        $got = false;
        $s = null;
        try {
            self::retry(function () use ($h, $path, &$got, &$s): bool {
                if (flock($h, LOCK_SH | LOCK_NB)) {
                    $got = true;
                    return true;
                }
                $s = $this->readFile($path) ?? $this->readFile($path . '.old');
                return $s !== null;
            }, self::LOCK_BUDGET_NS);
            if ($got) {
                $s = $this->readFile($path) ?? $this->readFile($path . '.old');
            }
        } finally {
            if ($got) {
                flock($h, LOCK_UN);
            }
            fclose($h);
        }
        if ($s === null) {
            if (!$got) {
                $this->unusable('xdefend shared state: store record missing while a write was in flight; treated as empty');
            }
            return null;
        }
        if ($s === '') {
            $this->unusable('xdefend shared state: store record empty; treated as empty');
            return null;
        }
        return $this->decode($s);
    }

    /** read(): rounds of (record, moved-aside record) a reader tries before it reads "nothing" */
    private const READ_TRIES = 3;

    /** one store file's bytes; null when it is not there (or was renamed away between the check and the open) */
    private function readFile(string $path): ?string
    {
        clearstatcache(true, $path);
        if (is_link($path)) {
            throw new \RuntimeException('xdefend shared state: the store file is a symlink; not used');
        }
        if (!file_exists($path)) {
            return null;
        }
        $h = @fopen($path, 'rb');
        if ($h === false) {
            return null;
        }
        try {
            $f = fstat($h);
            $l = @lstat($path);
            if (!$f || !$l || $f['ino'] !== $l['ino'] || $f['dev'] !== $l['dev']) {
                return null; // renamed (aside, or in) between the open and the check: a timing matter, looked at again
            }
            $this->checkHandle($h, $path);
            return self::slurp($h);
        } finally {
            fclose($h);
        }
    }

    /**
     * read-modify-write of one record under its exclusive lock: $fn(?array tables): ?array tables (null = nothing
     * changed: the record is not rewritten). The lock is tried
     * with LOCK_NB and a bounded retry with backoff for at most $budgetNs (LOCK_BUDGET_NS ~1 ms for a rule match,
     * DECOY_LOCK_BUDGET_NS ~25 ms for a decoy block); not free in time = RuntimeException(BUSY) and nothing written (the
     * caller keeps the change in this request only).
     */
    public function update(string $rid, callable $fn, int $budgetNs = self::LOCK_BUDGET_NS): void
    {
        if ($this->backend === 'apcu') {
            $this->apcuUpdate($rid, $fn, $budgetNs);
            return;
        }
        $lock = $this->open($this->file('r-' . $rid . '.lock'));
        $got = false;
        try {
            $got = self::retry(static fn (): bool => flock($lock, LOCK_EX | LOCK_NB), $budgetNs);
            if (!$got) {
                throw new \RuntimeException(self::BUSY);
            }
            $out = $fn($this->readRecord($rid, true));
            if ($out === null) {
                return; // nothing changed: no rewrite
            }
            $this->replace($this->file('r-' . $rid . '.json'), self::encode($out), true);
            if (self::$sweepEvery <= 1 || random_int(1, self::$sweepEvery) === 1) {
                $this->sweep();
            }
        } finally {
            if ($got) {
                flock($lock, LOCK_UN);
            }
            fclose($lock);
        }
    }

    /**
     * try $try until it returns true, within $budgetNs in all: the first try at once, then sleeps from LOCK_SLEEP_US
     * doubling to LOCK_SLEEP_MAX_US, the last one clamped to what is left of the budget
     */
    private static function retry(callable $try, int $budgetNs): bool
    {
        $t0 = hrtime(true);
        $sleep = self::LOCK_SLEEP_US;
        while (true) {
            if ($try()) {
                return true;
            }
            $left = $budgetNs - (hrtime(true) - $t0);
            if ($left <= 0) {
                return false;
            }
            usleep(max(1, min($sleep, intdiv($left, 1000))));
            $sleep = min(self::LOCK_SLEEP_MAX_US, $sleep * 2);
        }
    }

    /** replace() with $aside: $path aside, $tmp in, the old one unlinked; never a rename onto an existing name */
    private function swapIn(string $tmp, string $path): void
    {
        $old = $path . '.old';
        clearstatcache(true, $path);
        clearstatcache(true, $old);
        if (is_link($old) || (file_exists($old) && !@unlink($old))) {
            throw new \RuntimeException('xdefend shared state: cannot clear the moved-aside store file');
        }
        if (is_link($path)) {
            throw new \RuntimeException('xdefend shared state: the store file is a symlink; not used');
        }
        $moved = file_exists($path);
        if ($moved && !self::rename($path, $old)) {
            throw new \RuntimeException('xdefend shared state: cannot move the store file aside');
        }
        if (!self::rename($tmp, $path)) {
            if ($moved) {
                self::rename($old, $path); // the old record back where it was (read from .old meanwhile); nothing new written
            }
            throw new \RuntimeException('xdefend shared state: cannot replace the store file');
        }
        if ($moved) {
            @unlink($old);
        }
    }

    /** test hook: when an array, each store rename appends [from, to, whether `to` existed] (no effect otherwise) */
    public static ?array $renamesForTests = null;

    private static function rename(string $from, string $to): bool
    {
        if (self::$renamesForTests !== null) {
            clearstatcache(true, $to);
            self::$renamesForTests[] = [basename($from), basename($to), file_exists($to)];
        }
        return @rename($from, $to);
    }

    /** unlink this namespace's temp files older than TMP_AGE (left by a worker killed between write and rename) */
    private function sweep(): void
    {
        $cut = time() - self::TMP_AGE;
        foreach (glob($this->dir . DIRECTORY_SEPARATOR . 'xdefend-' . $this->ns . '-tmp-*', GLOB_NOSORT) ?: [] as $f) {
            $st = @lstat($f);
            if ($st && ($st['mode'] & 0170000) === 0100000 && $st['mtime'] < $cut) {
                @unlink($f);
            }
        }
    }

    /**
     * write $data to a temp file in the store folder, check every byte, then rename() it over $path; with $aside (the
     * file backend's records) never over an existing file: $path is first renamed to $path.old (a leftover .old, from a
     * worker killed between the renames, is unlinked first: $path is newer), the temp file renamed to $path, and $path.old
     * unlinked. Renames to a free name and unlinks are metadata only; a rename over an existing file makes ext4 flush the
     * new file first (auto_da_alloc), 7-9 ms per decoy hit on NVMe-disk VMs (0.1.10 items 7 + 14). The APCu counter file
     * keeps the plain rename (its reader reads a missing file as "no counter yet", see fileCount()).
     */
    private function replace(string $path, string $data, bool $aside = false): void
    {
        $tmp = $this->dir . DIRECTORY_SEPARATOR . 'xdefend-' . $this->ns . '-tmp-' . bin2hex(random_bytes(8));
        $old = umask(0077);
        try {
            $h = @fopen($tmp, 'xb');
        } finally {
            umask($old);
        }
        if ($h === false) {
            throw new \RuntimeException('xdefend shared state: cannot create a temp file in the store folder');
        }
        $ok = false;
        try {
            @chmod($tmp, 0600);
            $n = @fwrite($h, $data);
            @fflush($h);
            $st = fstat($h);
            if ($n !== strlen($data) || !$st || $st['size'] !== strlen($data)) {
                throw new \RuntimeException('xdefend shared state: short write to the store; not replaced');
            }
            fclose($h);
            $h = null;
            if ($aside) {
                $this->swapIn($tmp, $path);
            } elseif (!self::rename($tmp, $path)) {
                throw new \RuntimeException('xdefend shared state: cannot replace the store file');
            }
            $ok = true;
        } finally {
            if ($h !== null) {
                fclose($h);
            }
            if (!$ok) {
                @unlink($tmp);
            }
        }
    }

    /**
     * contain (APCu backend only): take a named entry for $ttl seconds (0 = while APCu lives); false = someone holds it.
     * The name is the caller's (hashed with hashKey() where it holds a key); it lives under this store's namespace.
     * $owner (a random token): the entry carries it and release($name, $owner) frees it only for that owner, so a
     * worker whose claim expired while it was still working never frees the claim another worker took since
     * (XDefend 0.1.10 item 1). An owned claim, its release and extend() run under a short per-name APCu lock (APCu has
     * no compare-and-delete for strings), so an entry that expires between the owner check and the delete can never be
     * re-taken in that gap and then freed by the old owner (W11A-4 (d)). Lock busy past CLAIM_LOCK_BUDGET_NS (a worker
     * died inside those few microseconds; the lock lives CLAIM_LOCK_TTL s): an owned claim is refused (someone is
     * claiming or freeing that very name right now).
     */
    public function claim(string $name, int $ttl, ?string $owner = null): bool
    {
        if ($this->backend !== 'apcu') {
            throw new \LogicException('xdefend shared state: claim() needs the APCu backend');
        }
        $n = $this->apcuName('c:' . $name);
        if ($owner === null) {
            return (bool) self::apcu('add', $n, 1, max(0, $ttl));
        }
        return $this->claimLocked($name, static fn (): bool => (bool) self::apcu('add', $n, $owner, max(0, $ttl)), static fn (): bool => false);
    }

    /**
     * contain: keep an owned claim for $ttl seconds from now: true when it is (still, or again) $owner's; false when
     * another owner holds it. A gone entry is taken again. Lock busy: the same steps without the lock (never drops a
     * call that may act)
     */
    public function extend(string $name, int $ttl, string $owner): bool
    {
        if ($this->backend !== 'apcu') {
            throw new \LogicException('xdefend shared state: extend() needs the APCu backend');
        }
        $n = $this->apcuName('c:' . $name);
        $step = static function () use ($n, $ttl, $owner): bool {
            $cur = self::apcu('fetch', $n);
            if ($cur === null) {
                return (bool) self::apcu('add', $n, $owner, max(0, $ttl));
            }
            if (is_string($cur) && hash_equals($owner, $cur)) {
                return (bool) self::apcu('store', $n, $owner, max(0, $ttl));
            }
            return false;
        };
        return $this->claimLocked($name, $step, $step);
    }

    /** contain: whether a named entry is held now */
    public function has(string $name): bool
    {
        return $this->backend === 'apcu' && self::apcu('fetch', $this->apcuName('c:' . $name)) !== null;
    }

    /** contain: give a claimed entry back; with $owner, only when the entry is still that owner's claim (atomic, locked) */
    public function release(string $name, ?string $owner = null): void
    {
        if ($this->backend !== 'apcu') {
            return;
        }
        $n = $this->apcuName('c:' . $name);
        if ($owner === null) {
            self::apcu('delete', $n);
            return;
        }
        $step = static function () use ($n, $owner): bool {
            $cur = self::apcu('fetch', $n);
            if (!is_string($cur) || !hash_equals($owner, $cur)) {
                return false; // expired and taken by another worker (or gone): not ours to free
            }
            self::apcu('delete', $n);
            return true;
        };
        // lock busy: check-then-delete as before 0.1.10 W11A-4 (never leaves our own claim held until its TTL)
        $this->claimLocked($name, $step, $step);
    }

    public const CLAIM_LOCK_BUDGET_NS = 2000000;
    public const CLAIM_LOCK_TTL = 1;

    /** runs $fn under the per-name claim lock; $busy when the lock is not had within CLAIM_LOCK_BUDGET_NS */
    private function claimLocked(string $name, callable $fn, callable $busy): bool
    {
        $l = $this->apcuName('L:' . hash('sha256', $name));
        $tok = bin2hex(random_bytes(8));
        if (!self::retry(static fn (): bool => (bool) self::apcu('add', $l, $tok, self::CLAIM_LOCK_TTL), self::CLAIM_LOCK_BUDGET_NS)) {
            return $busy();
        }
        try {
            return $fn();
        } finally {
            $cur = self::apcu('fetch', $l);
            if (is_string($cur) && hash_equals($tok, $cur)) {
                self::apcu('delete', $l);
            }
        }
    }

    /** contain: raise a named counter (created at 1 with $ttl seconds); null when APCu cannot count it */
    public function count(string $name, int $ttl): ?int
    {
        if ($this->backend !== 'apcu') {
            return null;
        }
        $v = self::apcu('inc', $this->apcuName('c:' . $name), max(1, $ttl));
        return is_int($v) ? $v : null;
    }

    private function apcuName(string $what): string
    {
        return 'xdefend:' . $this->ns . ':' . $what;
    }

    /** APCu: an owned lock per record (random token, released only by its owner); no lock = no write (BUSY) */
    private function apcuUpdate(string $rid, callable $fn, int $budgetNs): void
    {
        $lock = $this->apcuName('lock:' . $rid);
        $token = bin2hex(random_bytes(16));
        if (!self::retry(static fn (): bool => (bool) self::apcu('add', $lock, $token, 2), $budgetNs)) {
            throw new \RuntimeException(self::BUSY);
        }
        $flock = null;
        $got = false;
        try {
            // the record's file lock too (the 0700 store folder): an APCu writer can forge or delete the APCu lock, never
            // this one, so the authoritative counter file below only ever moves forward under it
            $flock = $this->open($this->file('r-' . $rid . '.lock'));
            $got = self::retry(static fn (): bool => flock($flock, LOCK_EX | LOCK_NB), $budgetNs);
            if (!$got) {
                throw new \RuntimeException(self::BUSY);
            }
            $l = $this->apcuLoad($rid);
            if ($l['f'] === null) {
                // an existing counter file that cannot be read or holds no count (REVIEW-AUTO-XD024 5): fail closed for
                // this record (read as empty, nothing written) rather than count on from the APCu copy
                throw new \RuntimeException(self::COUNTER_BAD); // told once by the guard; the store stays on
            }
            $out = $fn($this->settle($l));
            if ($out === null) {
                return; // nothing changed: no rewrite
            }
            // the freshness counter (0.1.8 item 2; 0.1.9: kept in a file, REVIEW-XD-PR81 1): the next count is RESERVED in
            // the counter file first (temp file + rename, 0600) and only then is the blob, carrying that count inside its
            // MAC, stored. A counter write that fails (a full or unwritable tmp) stores nothing, so a count is never
            // given to two blobs; a blob store that fails after the reserve drops the record (empty, never a replay).
            // While the counter is raised and the blob not yet stored, a reader sees blob = counter - 1 and the record
            // lock held: it retries briefly, then reads that last committed blob (REVIEW-AUTO-XD024 6; see apcuRead()).
            // The blob is encoded and MACed BEFORE the counter is raised, so that window is the APCu store alone. The
            // count comes from the file alone (an APCu copy set back or bumped by an APCu writer changes nothing), except
            // with no counter file yet (the first write after the upgrade from 0.1.8, REVIEW-AUTO-XD024 3): a one-time
            // seed from the higher of the APCu copy and the count of the blob that passed its MAC, each taken only as an
            // int 0 < x < 10**15 (REVIEW-AUTO-XD024 5), + 1, so no 0.1.8 count is given out again; from then on blobs
            // carry the v3 MAC, which an earlier blob cannot pass. A counter file that exists but cannot be read was
            // refused above (fail closed). A count past 18 digits (which fileCount() would not read back) is refused.
            if (is_int($l['f'])) {
                $n = $l['f'] + 1;
            } else {
                $a = self::apcu('fetch', $this->apcuName('n:' . $rid));
                $n = max(self::seedPart($a), self::seedPart($l['n'])) + 1;
            }
            if ($n < 1 || $n > self::COUNT_MAX) {
                throw new \RuntimeException(self::COUNTER_FULL);
            }
            $out['n'] = $n;
            $blob = $this->mac(self::encode($out), $rid);
            $ttl = self::ttl($out);
            $this->replace($this->file('n-' . $rid), (string) $n);
            if (!self::apcu('store', $this->apcuName('r:' . $rid), $blob, $ttl)) {
                self::apcu('delete', $this->apcuName('r:' . $rid)); // the old blob is below the reserved count now
                throw new \RuntimeException(self::APCU_FULL);
            }
            // the APCu copy (no TTL): a mirror for the no-file seed above, never the reference while the file exists
            self::apcu('store', $this->apcuName('n:' . $rid), $n, 0);
        } finally {
            if ($got) {
                flock($flock, LOCK_UN);
            }
            if ($flock !== null) {
                fclose($flock);
            }
            $cur = self::apcu('fetch', $lock);
            if (is_string($cur) && hash_equals($token, $cur)) {
                self::apcu('delete', $lock);
            }
        }
    }

    /**
     * the record's counter file (0.1.9): its count; false when there is none (no 0.1.9 write yet: never read as 0, an
     * upgrade from 0.1.8 has counted blobs; an APCu writer cannot delete a file in the 0700 folder); null when it cannot
     * be read or does not hold a count. Written only by temp file + rename under the record's file lock, so a read sees
     * a whole count.
     * @return int|false|null
     */
    private function fileCount(string $rid)
    {
        $path = $this->file('n-' . $rid);
        // a writer replaces the file by rename(), so an open can land on the old inode while the path already names the
        // new one (checkHandle() then sees two inodes): that is a timing matter, so the open and the check are tried
        // again (REVIEW-AUTO-XD024 7). Content that is not a count is never a timing matter (every write is whole).
        for ($try = 0; $try < self::COUNT_TRIES; $try++) {
            clearstatcache(true, $path);
            if (is_link($path)) {
                return null;
            }
            if (!file_exists($path)) {
                return false;
            }
            $h = @fopen($path, 'rb');
            if ($h === false) {
                continue;
            }
            $s = null;
            try {
                $this->checkHandle($h, $path);
                $s = self::slurp($h, 32);
            } catch (\RuntimeException $e) {
                // swapped between the open and the check (or not a plain file of ours: still so on the last try)
            } finally {
                fclose($h);
            }
            if ($s !== null) {
                return preg_match('/^[0-9]{1,18}$/D', $s) === 1 ? (int) $s : null;
            }
        }
        return null;
    }

    /** a seed part (REVIEW-AUTO-XD024 5): an int 0 < x < SEED_MAX, else 0 (ignored) @param mixed $x */
    private static function seedPart($x): int
    {
        return is_int($x) && $x > 0 && $x < self::SEED_MAX ? $x : 0;
    }

    /**
     * the reference and the blob, read in that order, checked but not reported: 'st' = none (no blob) | ok | mac (failed
     * its MAC) | stale (below the reference) | counter (the counter file exists but cannot be read; the blob is still
     * read and checked against the v3 MAC, so 't' / 'n' say whether it is a MAC-valid one); 't' = the tables when the
     * MAC passed (or null when unreadable: decode() told it); 'f' = fileCount(); 'c' = the reference compared against;
     * 'n' = the count of a blob that passed its MAC (null otherwise). With no counter file (the upgrade window from
     * 0.1.8) the reference is the APCu copy only as an int 0 < x < 10**15 (else 0), and never below $floor, the newest
     * MAC-verified count this read has already seen (handoff gap 2: a reference set back cannot let an older blob win).
     * @return array{st:string,t:?array,f:int|false|null,c:?int,n:?int}
     */
    private function apcuLoad(string $rid, int $floor = 0): array
    {
        $f = $this->fileCount($rid);
        $c = is_int($f) ? $f : ($f === false ? max(self::seedPart(self::apcu('fetch', $this->apcuName('n:' . $rid))), $floor) : null);
        $v = self::apcu('fetch', $this->apcuName('r:' . $rid));
        $st = $f === null ? 'counter' : null;
        if (!is_string($v)) {
            return ['st' => $st ?? 'none', 't' => null, 'f' => $f, 'c' => $c, 'n' => null];
        }
        // the MAC of 0.1.8 and earlier only while no counter file exists; from the first 0.1.9 write on, the v3 one
        $t = $this->unmac($v, $rid, $f === false);
        if ($t === false) {
            return ['st' => $st ?? 'mac', 't' => null, 'f' => $f, 'c' => $c, 'n' => null];
        }
        if ($t === null) {
            return ['st' => $st ?? 'none', 't' => null, 'f' => $f, 'c' => $c, 'n' => null];
        }
        // a 0.1.7 blob has no count (0 while no counter file exists); every v3 blob carries one
        $n = $t['n'] ?? ($f === false ? 0 : null);
        unset($t['n']);
        $cn = is_int($n) ? $n : null;
        return ['st' => $st ?? (self::fresh($cn, $c, is_int($f)) ? 'ok' : 'stale'), 't' => $t, 'f' => $f, 'c' => $c, 'n' => $cn];
    }

    /**
     * APCu read, ONE rule (CARD-XD024E): a reader that is not sure never reads an active block as gone. Sure means a
     * load that is 'ok' (blob at or above its reference) or 'none' (no blob at all): returned at once. Anything else
     * (a blob below its counter, a failed MAC, a counter file that would not read, as during a rename) is either a write
     * in flight or a real fault, told apart only under the record's file lock, which every writer holds from reserving
     * the count to storing the blob and which an APCu writer cannot take. So the reader tries LOCK_SH | LOCK_NB and
     * reloads for up to LOCK_BUDGET_NS (~1 ms, the writers' own retry()):
     * - lock taken: no write is in flight, so the load under it is the truth: 'ok' / 'none' returned; a blob below the
     *   counter (STALE: a replay, or a write killed between reserve and store), a failed MAC, or a counter file still
     *   unreadable (COUNTER_BAD) is reported once and that record is empty. Only here is anything reported.
     * - lock busy: each reload that is 'ok' / 'none' ends it; a MAC-valid blob at counter - 1 (the last committed record:
     *   one count is reserved at a time, under that lock) or, while the counter file would not read, any MAC-valid v3
     *   blob, is remembered, the newest count kept;
     * - still busy when the budget ends: one more reload, then the newest remembered MAC-valid blob. Empty only when no
     *   MAC-valid candidate was ever seen (a blob two or more below the counter in flight: no write leaves that).
     * The answer is never a blob older than one this read already verified (the newest wins).
     */
    private function apcuRead(string $rid): ?array
    {
        $l = $this->apcuLoad($rid);
        if ($l['st'] === 'ok' || $l['st'] === 'none') {
            return $l['t'];
        }
        $best = null;
        $floor = 0;
        $keep = static function (array $l) use (&$best, &$floor): void {
            if (!is_array($l['t']) || !is_int($l['n'])) {
                return; // nothing MAC-valid to fall back on
            }
            $floor = max($floor, $l['n']);
            $usable = $l['st'] === 'ok' || $l['st'] === 'counter'
                || ($l['st'] === 'stale' && is_int($l['f']) && $l['n'] === $l['f'] - 1);
            if ($usable && ($best === null || $l['n'] > $best['n'])) {
                $best = ['t' => $l['t'], 'n' => $l['n']];
            }
        };
        $keep($l);
        // NB: this process may hold LOCK_EX on another handle (apcuUpdate); a blocking LOCK_SH would wait on itself
        $h = $this->open($this->file('r-' . $rid . '.lock'));
        $locked = false;
        try {
            self::retry(function () use ($h, $rid, &$l, &$locked, &$floor, $keep): bool {
                if (flock($h, LOCK_SH | LOCK_NB)) {
                    $locked = true;
                    return true;
                }
                $l = $this->apcuLoad($rid, $floor);
                $keep($l);
                return $l['st'] === 'ok' || $l['st'] === 'none';
            }, self::LOCK_BUDGET_NS);
            if ($locked) {
                return $this->settle($this->apcuLoad($rid, $floor)); // no write in flight: the truth, reported
            }
        } finally {
            if ($locked) {
                flock($h, LOCK_UN);
            }
            fclose($h);
        }
        if ($l['st'] !== 'ok' && $l['st'] !== 'none') {
            $l = $this->apcuLoad($rid, $floor); // the budget is spent: one last look
            $keep($l);
        }
        if ($l['st'] === 'ok' || $l['st'] === 'none') {
            // a 'none' after a remembered blob (the writer's store refused) or an older 'ok': the newest MAC-valid one
            return $best !== null && ($l['st'] === 'none' || $best['n'] > $l['n']) ? $best['t'] : $l['t'];
        }
        return $best !== null ? $best['t'] : null; // unsure to the end: the newest MAC-valid blob, never a forgotten block
    }

    /** the tables of a load, or null; a failed MAC, a stale blob or an unreadable counter file is reported (once) and treated as empty */
    private function settle(array $l): ?array
    {
        if ($l['st'] === 'ok' || $l['st'] === 'none') {
            return $l['t'];
        }
        $this->unusable($l['st'] === 'mac' ? 'xdefend shared state: APCu store failed its MAC check; treated as empty'
            : ($l['st'] === 'counter' ? self::COUNTER_BAD : self::STALE));
        return null;
    }

    /**
     * APCu freshness (0.1.8 item 2; 0.1.9: the reference is a counter FILE): a MACed blob whose count 'n' is below the
     * record's counter (a 0600 file beside the HMAC key, raised BEFORE every blob store under the record's file lock) is
     * either a write in flight or an OLDER blob written back (replay); apcuRead() tells them apart under that lock (a
     * replay is not trusted, treated as empty and reported once, STALE, as a failed MAC is; the next write supersedes
     * it). Because the counter is outside APCu and a count is reserved before any blob carries it, no two blobs of a
     * record share a count while the file reads, and an old blob an APCu writer puts back (with or without an old APCu
     * counter) is reported (STALE) and read as empty whenever a reader can take the lock: the same result as a wipe, which
     * an APCu writer can always cause (consistency and a report, not resistance to unblocking). Limit (CARD-XD024E): while the record's lock stays
     * busy for a reader's whole budget (~1 ms), the reader takes the MAC-valid blob at counter - 1 as the last committed
     * one, so a replay of exactly the previous blob can be read during that busy spell: a block or hold added by the
     * latest write can then read as not there for that moment (it needs an APCu co-tenant AND a busy lock; blocks and
     * holds end only by their time, so no live one the current blob lacks comes back). A blob with no count (0.1.7) is read only while no counter exists; a 0.1.8 blob (the old MAC) only
     * while no counter FILE exists, against the APCu counter as 0.1.8 did, taken only as an int 0 < x < 10**15; a
     * missing or out-of-range copy is reference 0 (any 0.1.8 blob that passes its MAC is read, as an APCu writer could
     * get by setting the copy anyway). Limits: whoever can write APCu can still wipe or lock the records (treated as empty / store busy); a
     * counter file that exists but still cannot be read or holds no count with the lock held fails closed
     * (REVIEW-AUTO-XD024 5): its record is empty and not written (COUNTER_BAD, told once) until the file is removed (a
     * rename caught between open and check is retried, never reported); a write that dies between the reserve and the
     * blob store (reported once as STALE when a reader next takes the lock) loses that record's state for good (the next
     * write starts empty); a store APCu refuses leaves the record empty until the next write; a counter file REMOVED (a temp-folder cleaner, or to reset an unreadable one) fails the
     * record's v3 blob (reported as a MAC failure) and the next write restarts the count from the APCu copy (taken only
     * below 10**15), at 1 when that is gone too, after which an older v3 blob captured before can verify again (0.1.9
     * list: a random epoch per counter file bound into the MAC closes this). The first write of a record after the
     * upgrade from 0.1.8 is the one in-flight gap: its 0.1.8 blob fails the v3 MAC once the file exists, so a reader
     * that finds the lock busy for its whole budget in that one write reads the record as empty.
     * @param ?int $n the blob's count
     * @param ?int $c the reference (read BEFORE the blob)
     * @param bool $file the reference is the counter file (every blob then carries a count of 1 or more)
     */
    private static function fresh(?int $n, ?int $c, bool $file): bool
    {
        return $n !== null && $c !== null && $n >= ($file ? 1 : 0) && $n >= $c;
    }

    /**
     * the MAC binds the blob to its record (a blob copied to another record's key fails it) and to the counter-file era
     * ('v3', 0.1.9; REVIEW-AUTO-XD024 3): a blob MACed by 0.1.8 or earlier never verifies once a counter file exists
     */
    private function mac(string $json, string $rid): string
    {
        return hash_hmac('sha256', 'xdefend-state:v3:' . $rid . ':' . $json, $this->secret()) . '.' . $json;
    }

    /**
     * the tables of a MACed blob; false when the MAC fails (not reported here); $legacy: the MAC of 0.1.8 and earlier
     * instead of the v3 one
     * @return array|false|null
     */
    private function unmac(string $v, string $rid, bool $legacy)
    {
        $mac = substr($v, 0, 64);
        $json = (string) substr($v, 65);
        $tag = $legacy ? 'xdefend-state:' : 'xdefend-state:v3:';
        if (strlen($v) < 66 || $v[64] !== '.' || !hash_equals(hash_hmac('sha256', $tag . $rid . ':' . $json, $this->secret()), $mac)) {
            return false;
        }
        return $this->decode($json);
    }

    /**
     * APCu entry life in seconds: long enough for every block / hold end AND every repeat-match window (window start
     * + 2 * perMs), which the guard precomputes as 'x' (seconds from now) because only it knows perMs.
     */
    public static function ttl(array $t): int
    {
        $left = is_int($t['x'] ?? null) || is_float($t['x'] ?? null) ? (float) $t['x'] : 0.0;
        return (int) max(60, min(self::MAX_TTL, ceil($left) + 60));
    }

    /** the record to store; a record over MAX_BYTES is refused (a throw: nothing is written) instead of being stored
     *  and later read back as empty (XD039C M2) */
    private static function encode(array $t): string
    {
        $t['v'] = self::VERSION;
        $s = json_encode($t, JSON_PRESERVE_ZERO_FRACTION);
        if ($s === false) {
            throw new \RuntimeException('shared state record cannot be encoded'); // never write an empty record
        }
        if (strlen($s) > self::MAX_BYTES) {
            throw new \RuntimeException(self::OVERSIZE);
        }
        return $s;
    }

    public const OVERSIZE = 'xdefend shared state: a record over ' . self::MAX_BYTES . ' bytes was refused; not written';

    private function decode(string $s): ?array
    {
        if ($s === '') {
            return null;
        }
        if (strlen($s) > self::MAX_BYTES) {
            $this->unusable('xdefend shared state: store over ' . self::MAX_BYTES . ' bytes; treated as empty');
            return null;
        }
        $t = json_decode($s, true);
        if (!is_array($t) || ($t['v'] ?? null) !== self::VERSION) {
            $this->unusable('xdefend shared state: store unreadable; treated as empty');
            return null;
        }
        return $t;
    }

    private bool $unusableSeen = false;

    /** whether a record read since the last clearUnusable() was unusable (over MAX_BYTES or unreadable) and read as
     *  empty: the console reporter never treats such a record as "no watermark yet" (XD039C M4) */
    public function unusableSeen(): bool
    {
        return $this->unusableSeen;
    }

    public function clearUnusable(): void
    {
        $this->unusableSeen = false;
    }

    private function unusable(string $msg): void
    {
        $this->unusableSeen = true;
        self::tellOnce($this->reporter, $msg, $this);
    }

    /** @param resource $h */
    private static function slurp($h, int $max = self::MAX_BYTES): string
    {
        rewind($h);
        $s = stream_get_contents($h, $max + 1);
        return is_string($s) ? $s : '';
    }

    /** a path in the store folder; the folder is checked once per guard (ours, 0700, not a symlink) */
    private function file(string $name): string
    {
        if ($this->dir === null) {
            $err = null;
            foreach ($this->dirs as $d) {
                if ($d instanceof \Closure && ($d = $d()) === null) {
                    continue;
                }
                try {
                    self::checkDir($d);
                    $this->dir = $d;
                    break;
                } catch (\RuntimeException $e) {
                    $err = $err ?? $e;
                }
            }
            if ($this->dir === null) {
                // one folder you named: its own reason; the defaults: point to the setting that fixes it
                throw count($this->dirs) > 1 ? new \RuntimeException(self::NO_FOLDER) : ($err ?? new \RuntimeException(self::NO_FOLDER));
            }
        }
        return $this->dir . DIRECTORY_SEPARATOR . 'xdefend-' . $this->ns . '-' . $name;
    }

    private static function checkDir(string $d): void
    {
        if (is_link($d)) {
            throw new \RuntimeException('xdefend shared state: the store folder is a symlink; not used');
        }
        if (!is_dir($d)) {
            $old = umask(0077);
            try {
                if (!@mkdir($d, 0700, true) && !is_dir($d)) {
                    throw new \RuntimeException('xdefend shared state: cannot create the store folder');
                }
            } finally {
                umask($old);
            }
        }
        clearstatcache(true, $d);
        $st = @lstat($d);
        if (!$st || ($st['mode'] & 0170000) !== 0040000) {
            throw new \RuntimeException('xdefend shared state: the store folder is not a folder; not used');
        }
        if (($st['mode'] & 0077) !== 0 || $st['uid'] !== self::myUid($d)) {
            throw new \RuntimeException('xdefend shared state: the store folder must be ours and closed to others (0700); not used');
        }
    }

    /** this process's user id: posix when present, else the owner of a file we just made (php -n has no posix) */
    private static function myUid(string $dir): int
    {
        static $uid = null;
        if ($uid !== null) {
            return $uid;
        }
        if (function_exists('posix_geteuid')) {
            return $uid = posix_geteuid();
        }
        $t = @tempnam($dir, 'xd');
        if ($t === false) {
            return -1; // not cached: a later folder may let us find out
        }
        $uid = (int) @fileowner($t);
        @unlink($t);
        return $uid;
    }

    /** the open handle is the plain file of ours at $path (not a symlink, not swapped) @param resource $h */
    private function checkHandle($h, string $path): void
    {
        $f = fstat($h);
        $l = @lstat($path);
        if (!$f || !$l || $f['ino'] !== $l['ino'] || $f['dev'] !== $l['dev'] || ($l['mode'] & 0170000) !== 0100000
            || $f['uid'] !== self::myUid((string) $this->dir)) {
            throw new \RuntimeException('xdefend shared state: the store file is not a plain file of ours; not used');
        }
    }

    /** open (creating 0600) without following a symlink, and only a plain file of ours @return resource */
    private function open(string $path)
    {
        clearstatcache(true, $path);
        if (is_link($path)) {
            throw new \RuntimeException('xdefend shared state: the store file is a symlink; not used');
        }
        $old = umask(0077);
        try {
            $h = @fopen($path, 'c+');
        } finally {
            umask($old);
        }
        if ($h === false) {
            throw new \RuntimeException('xdefend shared state: cannot open the store file');
        }
        try {
            $this->checkHandle($h, $path);
        } catch (\Throwable $e) {
            fclose($h);
            throw $e;
        }
        return $h;
    }

    /**
     * the random HMAC key: made once (random_bytes), kept in a 0600 file beside the store (never in APCu), never logged.
     * Read under a SHARED lock (every request reads it; only the one-time creation takes the exclusive lock).
     */
    private function secret(): string
    {
        if ($this->key !== null) {
            return $this->key;
        }
        $h = $this->open($this->file('key'));
        $valid = static fn (string $k): bool => preg_match('/^[0-9a-f]{64}$/D', $k) === 1;
        try {
            flock($h, LOCK_SH);
            $k = trim(self::slurp($h, 128));
            if (!$valid($k)) {
                flock($h, LOCK_UN);
                flock($h, LOCK_EX);
                $k = trim(self::slurp($h, 128)); // another worker may have made it meanwhile
                if (!$valid($k)) {
                    $k = bin2hex(random_bytes(32));
                    ftruncate($h, 0);
                    rewind($h);
                    if (fwrite($h, $k) !== 64) {
                        throw new \RuntimeException('xdefend shared state: cannot write the key file');
                    }
                    fflush($h);
                }
            }
        } finally {
            flock($h, LOCK_UN);
            fclose($h);
        }
        return $this->key = $k;
    }
}
