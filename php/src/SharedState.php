<?php

declare(strict_types=1);

namespace XDefend;

/**
 * Shared decoy-block / rate-limit state across requests, for the PHP setups where every request starts fresh (PHP-FPM,
 * mod_php, CGI, LiteSpeed, `php -S`). Without it a decoy toucher is never blocked on its next request and the 429 hold
 * never builds, because the guard's tables die with the request.
 *
 * Backends, picked once per guard: APCu when the extension is loaded and enabled for this SAPI, else one JSON file
 * under a per-user 0700 folder in sys_get_temp_dir() (or the folder you name), locked with flock (shared to read,
 * exclusive to write). What it holds: per source key, the time a decoy block ends, the time a 429 hold ends and the
 * repeat-match window. Never a body, a path, a header or a secret: source keys (the IP, its /24 and /16, or /64 /48
 * /32) are stored as HMAC-SHA-256 under a random key kept beside it (a 0600 file, or an APCu entry), so the file does
 * not list your visitors' addresses. Every write drops expired entries and keeps at most MAX_ENTRIES per table; a file
 * over MAX_BYTES, unreadable or corrupt is treated as empty. Any store error reaches onError and the guard carries on
 * with per-process state (fail open): the store never changes a decision by failing.
 */
final class SharedState
{
    public const MAX_ENTRIES = 5000;
    public const MAX_BYTES = 2 * 1024 * 1024;
    private const VERSION = 1;
    /** SAPIs where every request starts with fresh PHP state: the store is on there unless turned off */
    private const FRESH_SAPIS = ['cli-server', 'fpm-fcgi', 'apache2handler', 'cgi-fcgi', 'cgi', 'litespeed', 'apache2filter'];

    private string $backend;
    private string $ns;
    private ?string $dir = null;
    private ?string $key = null;

    private function __construct(string $backend, string $ns, ?string $dir)
    {
        $this->backend = $backend;
        $this->ns = $ns;
        $this->dir = $dir;
    }

    /**
     * sharedState option: null = auto (on in a fresh-per-request SAPI, off under plain CLI, where long-running servers
     * keep state in the guard object), false = off, true = on, or ['backend' => 'auto'|'apcu'|'file', 'dir' => path,
     * 'namespace' => string]. Throws InvalidArgumentException on a bad value (as every other option does).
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
            throw new \InvalidArgumentException('xdefend: sharedState backend must be auto, apcu or file');
        }
        $dir = $o['dir'] ?? null;
        if ($dir !== null && (!is_string($dir) || $dir === '')) {
            throw new \InvalidArgumentException('xdefend: sharedState dir must be a non-empty string');
        }
        $ns = $o['namespace'] ?? null;
        if ($ns !== null && (!is_string($ns) || $ns === '')) {
            throw new \InvalidArgumentException('xdefend: sharedState namespace must be a non-empty string');
        }
        $apcu = function_exists('apcu_fetch') && function_exists('apcu_enabled') && apcu_enabled();
        if ($backend === 'apcu' && !$apcu) {
            throw new \InvalidArgumentException('xdefend: sharedState backend apcu: the APCu extension is not loaded or not enabled');
        }
        if ($backend === 'auto') {
            $backend = $apcu ? 'apcu' : 'file';
        }
        // one store per installed copy of the library unless named: every worker of one app shares it
        $ns = substr(hash('sha256', $ns ?? ('lib:' . __DIR__)), 0, 24);
        return new self($backend, $ns, $backend === 'file' ? ($dir ?? self::defaultDir()) : null);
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

    /** the HMAC of a source key (128 bits, hex), under this store's random key */
    public function hashKey(string $k): string
    {
        return substr(hash_hmac('sha256', $k, $this->secret()), 0, 32);
    }

    /** the stored tables, or null when there is nothing (shared lock; throws on an unsafe or unreadable store) */
    public function read(): ?array
    {
        if ($this->backend === 'apcu') {
            $v = apcu_fetch('xdefend:' . $this->ns . ':state', $ok);
            return $ok && is_string($v) ? self::decode($v) : null;
        }
        $path = $this->file('state.json');
        if (!file_exists($path) && !is_link($path)) {
            return null;
        }
        $h = $this->open($path);
        try {
            flock($h, LOCK_SH);
            return self::decode(self::slurp($h));
        } finally {
            flock($h, LOCK_UN);
            fclose($h);
        }
    }

    /** read-modify-write under an exclusive lock: $fn(?array tables): array tables */
    public function update(callable $fn): void
    {
        if ($this->backend === 'apcu') {
            $lock = 'xdefend:' . $this->ns . ':lock';
            // APCu has no blocking lock: a short spin on an add-only key (released below, expires in 2 s anyway)
            for ($i = 0; $i < 50 && !apcu_add($lock, 1, 2); $i++) {
                usleep(1000);
            }
            try {
                $cur = $this->read();
                $out = $fn($cur);
                apcu_store('xdefend:' . $this->ns . ':state', self::encode($out), self::ttl($out));
            } finally {
                apcu_delete($lock);
            }
            return;
        }
        $h = $this->open($this->file('state.json'));
        try {
            flock($h, LOCK_EX);
            $out = $fn(self::decode(self::slurp($h)));
            $json = self::encode($out);
            ftruncate($h, 0);
            rewind($h);
            fwrite($h, $json);
            fflush($h);
        } finally {
            flock($h, LOCK_UN);
            fclose($h);
        }
    }

    private static function ttl(array $t): int
    {
        $max = 0.0;
        foreach (['b', 'h'] as $n) {
            foreach ($t[$n] ?? [] as $u) {
                $max = max($max, (float) $u);
            }
        }
        $left = ($max - microtime(true) * 1000) / 1000;
        return (int) max(60, min(86400 * 2, ceil($left) + 60));
    }

    private static function encode(array $t): string
    {
        $t['v'] = self::VERSION;
        return (string) json_encode($t, JSON_PRESERVE_ZERO_FRACTION);
    }

    private static function decode(string $s): ?array
    {
        if ($s === '') {
            return null;
        }
        if (strlen($s) > self::MAX_BYTES) {
            throw new \RuntimeException('xdefend shared state: store over ' . self::MAX_BYTES . ' bytes; ignored');
        }
        $t = json_decode($s, true);
        if (!is_array($t) || ($t['v'] ?? null) !== self::VERSION) {
            throw new \RuntimeException('xdefend shared state: store unreadable; ignored');
        }
        return $t;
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
        $d = (string) $this->dir;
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
        $f = fstat($h);
        $l = @lstat($path);
        if (!$f || !$l || $f['ino'] !== $l['ino'] || $f['dev'] !== $l['dev'] || ($l['mode'] & 0170000) !== 0100000
            || $f['uid'] !== self::myUid((string) $this->dir)) {
            fclose($h);
            throw new \RuntimeException('xdefend shared state: the store file is not a plain file of ours; not used');
        }
        return $h;
    }

    /** the random HMAC key: made once (random_bytes), kept beside the store, never logged */
    private function secret(): string
    {
        if ($this->key !== null) {
            return $this->key;
        }
        if ($this->backend === 'apcu') {
            $name = 'xdefend:' . $this->ns . ':key';
            apcu_add($name, bin2hex(random_bytes(32)));
            $k = apcu_fetch($name);
            if (!is_string($k) || strlen($k) !== 64) {
                throw new \RuntimeException('xdefend shared state: no key in APCu');
            }
            return $this->key = $k;
        }
        $h = $this->open($this->file('key'));
        try {
            flock($h, LOCK_EX);
            $k = trim(self::slurp($h));
            if (!preg_match('/^[0-9a-f]{64}$/D', $k)) {
                $k = bin2hex(random_bytes(32));
                ftruncate($h, 0);
                rewind($h);
                fwrite($h, $k);
                fflush($h);
            }
        } finally {
            flock($h, LOCK_UN);
            fclose($h);
        }
        return $this->key = $k;
    }
}
