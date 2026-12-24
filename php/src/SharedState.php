<?php

declare(strict_types=1);

namespace XDefend;

/**
 * Shared decoy-block / rate-limit state across requests, for the PHP setups where every request starts fresh (PHP-FPM,
 * mod_php, CGI, LiteSpeed, `php -S`). Without it a decoy toucher is never blocked on its next request and the 429 hold
 * never builds, because the guard's tables die with the request.
 *
 * Backends: a JSON FILE by default, in a per-user 0700 folder under sys_get_temp_dir() (or the folder you name), the
 * file 0600. Writers take an exclusive flock on a separate, stable lock file, write a temp file in the same folder,
 * check every byte landed, then rename() it over the store, so a reader (no lock needed) sees the old store or the new
 * one, never half of one. APCu ONLY when you opt in (`['backend' => 'apcu']` or XDEFEND_SHARED_STATE=apcu): APCu is
 * shared by every app in one FPM pool, so it is safe only with a single-tenant pool; the blob is then MACed with the
 * key from the 0600 file (the key itself is never put in APCu) and written only under an owned lock.
 *
 * What it holds: per source key, the time a decoy block ends, the time a 429 hold ends and the repeat-match window.
 * Never a body, a path, a header or a secret: source keys (the IP, its /24 and /16, or /64 /48 /32) are stored as
 * HMAC-SHA-256 under a random key kept in a 0600 file beside it, so the store does not list your visitors' addresses.
 * Every write drops expired entries and keeps at most MAX_ENTRIES per table. A store over MAX_BYTES, unreadable,
 * corrupt or failing its MAC is treated as EMPTY (reported once to onError) and the next write replaces it: it never
 * turns the guard off. Any other store error reaches onError and the guard carries on with per-process state (fail
 * open): the store never changes a decision by failing.
 */
final class SharedState
{
    public const MAX_ENTRIES = 5000;
    public const MAX_BYTES = 2 * 1024 * 1024;
    private const VERSION = 1;
    /** the longest an APCu blob lives (a block or window longer than this is still dropped by the guard on read) */
    private const MAX_TTL = 7 * 86400;
    /** SAPIs where every request starts with fresh PHP state: the store is on there unless turned off */
    private const FRESH_SAPIS = ['cli-server', 'fpm-fcgi', 'apache2handler', 'cgi-fcgi', 'cgi', 'litespeed', 'apache2filter'];

    /** tests only: an object with fetch/store/add/delete methods standing in for the APCu extension */
    public static $apcuFake = null;
    /** messages already reported in this process (a corrupt store is reported once, not on every request) */
    private static array $told = [];

    private string $backend;
    private string $ns;
    private string $dir;
    private ?string $key = null;
    /** @var callable|null */
    private $reporter = null;

    private function __construct(string $backend, string $ns, string $dir)
    {
        $this->backend = $backend;
        $this->ns = $ns;
        $this->dir = $dir;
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
        // one store per installed copy of the library unless named: every worker of one app shares it
        $ns = substr(hash('sha256', $ns ?? ('lib:' . __DIR__)), 0, 24);
        // the folder holds the HMAC key for both backends (the key never goes into APCu)
        return new self($backend, $ns, $dir ?? self::defaultDir());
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
        }
        throw new \LogicException('xdefend shared state: unknown APCu op');
    }

    private static function defaultDir(): string
    {
        $uid = function_exists('posix_geteuid') ? (string) posix_geteuid() : substr(hash('sha256', (string) get_current_user()), 0, 12);
        return rtrim(sys_get_temp_dir(), '/\\') . DIRECTORY_SEPARATOR . 'xdefend-' . $uid;
    }

    public function backend(): string
    {
        return $this->backend;
    }

    /** where a corrupt / oversized / tampered store is reported (once per process per message) */
    public function setReporter(?callable $fn): void
    {
        $this->reporter = $fn;
    }

    /** report a message once per process (also used by the guard for "shared block skipped") */
    public static function tellOnce(?callable $fn, string $msg): void
    {
        if ($fn === null || isset(self::$told[$msg])) {
            return;
        }
        self::$told[$msg] = true;
        $fn(new \RuntimeException($msg));
    }

    /** for tests: let once-only messages show again */
    public static function resetToldForTests(): void
    {
        self::$told = [];
    }

    /** the HMAC of a source key (128 bits, hex), under this store's random key */
    public function hashKey(string $k): string
    {
        return substr(hash_hmac('sha256', $k, $this->secret()), 0, 32);
    }

    /** the stored tables, or null when there is nothing or it is unusable (throws only on an unsafe store) */
    public function read(): ?array
    {
        if ($this->backend === 'apcu') {
            $v = self::apcu('fetch', $this->apcuName('state'));
            return is_string($v) ? $this->unmac($v) : null;
        }
        $path = $this->file('state.json');
        clearstatcache(true, $path);
        if (is_link($path)) {
            throw new \RuntimeException('xdefend shared state: the store file is a symlink; not used');
        }
        if (!file_exists($path)) {
            return null;
        }
        $h = @fopen($path, 'rb');
        if ($h === false) {
            return null; // renamed away between the check and the open: nothing to read this time
        }
        try {
            $this->checkHandle($h, $path);
            return $this->decode(self::slurp($h));
        } finally {
            fclose($h);
        }
    }

    /** read-modify-write under an exclusive lock: $fn(?array tables): array tables */
    public function update(callable $fn): void
    {
        if ($this->backend === 'apcu') {
            $this->apcuUpdate($fn);
            return;
        }
        $lock = $this->open($this->file('state.lock'));
        try {
            if (!flock($lock, LOCK_EX)) {
                throw new \RuntimeException('xdefend shared state: cannot lock the store');
            }
            $out = $fn($this->read());
            $this->replace($this->file('state.json'), self::encode($out));
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    /** write $data to a temp file in the store folder, check every byte, then rename() it over $path */
    private function replace(string $path, string $data): void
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
            if (!@rename($tmp, $path)) {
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

    private function apcuName(string $what): string
    {
        return 'xdefend:' . $this->ns . ':' . $what;
    }

    /** APCu: an owned lock (random token, released only by its owner); no lock = no write (the caller fails open) */
    private function apcuUpdate(callable $fn): void
    {
        $lock = $this->apcuName('lock');
        $token = bin2hex(random_bytes(16));
        $got = false;
        for ($i = 0; $i < 50; $i++) {
            if (self::apcu('add', $lock, $token, 2)) {
                $got = true;
                break;
            }
            usleep(1000);
        }
        if (!$got) {
            throw new \RuntimeException('xdefend shared state: APCu store busy; this change kept per-request only');
        }
        try {
            $out = $fn($this->read());
            self::apcu('store', $this->apcuName('state'), $this->mac(self::encode($out)), self::ttl($out));
        } finally {
            $cur = self::apcu('fetch', $lock);
            if (is_string($cur) && hash_equals($token, $cur)) {
                self::apcu('delete', $lock);
            }
        }
    }

    private function mac(string $json): string
    {
        return hash_hmac('sha256', 'xdefend-state:' . $json, $this->secret()) . '.' . $json;
    }

    private function unmac(string $v): ?array
    {
        $mac = substr($v, 0, 64);
        $json = (string) substr($v, 65);
        if (strlen($v) < 66 || $v[64] !== '.' || !hash_equals(hash_hmac('sha256', 'xdefend-state:' . $json, $this->secret()), $mac)) {
            $this->unusable('xdefend shared state: APCu store failed its MAC check; treated as empty');
            return null;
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

    private static function encode(array $t): string
    {
        $t['v'] = self::VERSION;
        return (string) json_encode($t, JSON_PRESERVE_ZERO_FRACTION);
    }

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

    private function unusable(string $msg): void
    {
        self::tellOnce($this->reporter, $msg);
    }

    /** @param resource $h */
    private static function slurp($h): string
    {
        rewind($h);
        $s = stream_get_contents($h, self::MAX_BYTES + 1);
        return is_string($s) ? $s : '';
    }

    private function file(string $name): string
    {
        $d = $this->dir;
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
        return $d . DIRECTORY_SEPARATOR . 'xdefend-' . $this->ns . '-' . $name;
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
            return $uid = -1;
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
            || $f['uid'] !== self::myUid($this->dir)) {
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

    /** the random HMAC key: made once (random_bytes), kept in a 0600 file beside the store (never in APCu), never logged */
    private function secret(): string
    {
        if ($this->key !== null) {
            return $this->key;
        }
        $h = $this->open($this->file('key'));
        try {
            flock($h, LOCK_EX);
            $k = trim(self::slurp($h));
            if (!preg_match('/^[0-9a-f]{64}$/D', $k)) {
                $k = bin2hex(random_bytes(32));
                ftruncate($h, 0);
                rewind($h);
                if (fwrite($h, $k) !== 64) {
                    throw new \RuntimeException('xdefend shared state: cannot write the key file');
                }
                fflush($h);
            }
        } finally {
            flock($h, LOCK_UN);
            fclose($h);
        }
        return $this->key = $k;
    }
}
