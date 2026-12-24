<?php

declare(strict_types=1);

namespace XDefend;

/**
 * The response tripwire for plain PHP (Globals::guard, auto_prepend_file): an output-buffer handler started right after
 * the request check, with chunk size 1 so it sees every write as it happens. Block mode holds what the app writes (and
 * PHP holds the headers, since nothing has been sent) until maxScan bytes or the end, then scans: a hit replaces the
 * status and every header with the 403 refusal; a clean head is released and the rest streams live, still counted up to
 * maxScan (a later marker is recorded as "observed"). An ob_flush() scans what is held first (refused on a hit, live
 * only when clean); an ob_clean() discards what is held. Observe mode delivers every write as it comes and records once
 * maxScan bytes are seen, else at the end (PHP runs the handler at shutdown, after exit, a fatal error or an aborted
 * client too). A Content-Encoding other than identity (ob_gzhandler inside the guard) is delivered unscanned with a
 * not_scannable event; a body in a charset PHP cannot decode is still searched as UTF-8 (a hit is refused / recorded) and
 * gets a not_scannable event when clean. Fails open: an error in the handler releases what is held.
 *
 * The buffer stays removable (the download idiom `while (ob_get_level()) ob_end_clean(); readfile($f);` must end), so an
 * app that removes it (ob_end_clean, ob_get_clean, ob_end_flush, ob_get_flush) before the request ends gets a
 * not_scannable event ("the output buffer was removed by the app"): what was delivered until then is recorded first
 * (observe, or a block-mode body that went live), an ob_end_flush() first decides on what is held, and what the app
 * writes afterwards goes out unscanned. The end of the request is told apart by a flag a shutdown function sets (PHP
 * runs shutdown functions before it flushes the remaining buffers); an ob_end_flush() inside a shutdown function
 * (WordPress's wp_ob_end_flush_all) and fastcgi_finish_request() / litespeed_finish_request() ending the buffers early
 * are not removals.
 */
final class TripBuffer
{
    private const BUFFERING = 0;
    private const LIVE = 1;
    private const BLOCKED = 2;

    private Tripwire $trip;
    private array $info;
    private bool $block;
    private int $state = self::BUFFERING;
    private string $held = '';
    private string $buf = '';
    private bool $checked = false;
    private bool $reported = false;
    private bool $unscan = false;
    private ?string $charset = null;
    /** the declared charset when PHP cannot decode it (the body is then searched as UTF-8 only) */
    private ?string $bad = null;
    /** set by the last shutdown function: a FINAL call after it is the request's end, not a removal by the app */
    private bool $ending = false;
    /** set by the first shutdown function: an ob_end_flush() during shutdown (WordPress's wp_ob_end_flush_all) ends the
     *  response with what is held scanned, so it is not a removal; an ob_end_clean() there still is */
    private bool $shutdown = false;

    public function __construct(Tripwire $trip, array $info, bool $block)
    {
        $this->trip = $trip;
        $this->info = $info;
        $this->block = $block;
    }

    /** start it (ob_start); false when output buffering could not be started (the response is then unscanned) */
    public static function start(Tripwire $trip, array $info, bool $block): bool
    {
        $b = new self($trip, $info, $block);
        if (!ob_start([$b, 'handle'], 1)) {
            return false;
        }
        // the first marks the shutdown phase; the nested one runs after every shutdown function the app registers later
        register_shutdown_function(static function () use ($b): void {
            $b->shuttingDown();
            register_shutdown_function([$b, 'end']);
        });
        return true;
    }

    /** the request is ending (the last shutdown function): the next FINAL call is PHP flushing the buffers */
    public function end(): void
    {
        $this->ending = true;
    }

    /** the request reached its shutdown functions */
    public function shuttingDown(): void
    {
        $this->shutdown = true;
    }

    /** the ob_start callback */
    public function handle(string $out, int $phase): string
    {
        $appended = false;
        try {
            return $this->step($out, $phase, $appended);
        } catch (\Throwable $e) {
            $this->trip->guard()->onError($e);
            if ($this->state === self::BLOCKED) {
                return '';
            }
            $s = $this->state === self::BUFFERING ? $this->held . ($appended ? '' : $out) : $out;
            $this->held = '';
            $this->state = self::LIVE;
            $this->reported = true;
            return $s;
        }
    }

    private function step(string $out, int $phase, bool &$appended): string
    {
        $removed = ($phase & PHP_OUTPUT_HANDLER_FINAL) !== 0 && !$this->ending
            && !($this->shutdown && ($phase & PHP_OUTPUT_HANDLER_CLEAN) === 0) && !self::finishing();
        $r = $this->run($out, $phase, $appended);
        if ($removed) {
            // the app removed the buffer before the request ended: what it writes next goes out unscanned
            $this->trip->notScannable($this->info, 'the output buffer was removed by the app');
        }
        return $r;
    }

    /** fastcgi_finish_request() / litespeed_finish_request() end every buffer early: the response is complete */
    private static function finishing(): bool
    {
        foreach (debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 8) as $f) {
            if (in_array($f['function'] ?? '', ['fastcgi_finish_request', 'litespeed_finish_request'], true)) {
                return true;
            }
        }
        return false;
    }

    private function run(string $out, int $phase, bool &$appended): string
    {
        $final = ($phase & PHP_OUTPUT_HANDLER_FINAL) !== 0;
        $flush = ($phase & PHP_OUTPUT_HANDLER_FLUSH) !== 0;
        if ($this->state === self::BLOCKED) {
            return ''; // the refusal is complete: the app's later output is swallowed
        }
        if (($phase & PHP_OUTPUT_HANDLER_CLEAN) !== 0) {
            // ob_clean / ob_end_clean: what the app wrote so far is discarded, so what is held goes too
            if ($this->state === self::BUFFERING) {
                $this->held = '';
                $this->buf = '';
                if (!$this->unscan) {
                    $this->checked = false; // the app may set other headers before writing again
                }
            }
            if ($final) {
                $this->report();
            }
            return '';
        }
        if (!$this->block || $this->state === self::LIVE) {
            if (!$this->checked && ($out !== '' || $final)) {
                $this->first();
            }
            $this->count($out);
            if ($final) {
                $this->report();
            }
            return $out;
        }
        if (!$this->checked && ($out !== '' || $flush || $final) && $this->first()) {
            $this->state = self::LIVE; // encoded or an event stream: delivered as written (an SSE stream still counted)
            $this->count($out);
            if ($final) {
                $this->report();
            }
            return $out;
        }
        $this->held .= $out;
        $appended = true;
        $this->collect($out);
        if (strlen($this->buf) >= $this->trip->maxScan() || $flush || $final) {
            return $this->decide($final);
        }
        return '';
    }

    /** first look at the staged headers: true = deliver as written (encoded, or a block-mode event stream) */
    private function first(): bool
    {
        $this->checked = true;
        $h = self::stagedHeaders();
        $enc = Tripwire::encoding($h['content-encoding'] ?? null);
        if ($enc !== null) {
            $this->unscan = $this->reported = true;
            $this->trip->notScannable($this->info, $enc . '-encoded');
            return true;
        }
        $ct = $h['content-type'] ?? null;
        [$this->charset, $this->bad] = Tripwire::scanCharset(Tripwire::charset($ct));
        return $this->block && Tripwire::eventStream($ct);
    }

    private function collect(string $p): void
    {
        $room = $this->trip->maxScan() - strlen($this->buf);
        if ($room > 0 && $p !== '') {
            $this->buf .= strlen($p) > $room ? substr($p, 0, $room) : $p;
        }
    }

    /** a live byte stream's first maxScan bytes are counted; a delivered marker is recorded once as "observed" */
    private function count(string $p): void
    {
        if ($this->reported || $this->unscan) {
            return;
        }
        $this->collect($p);
        if (strlen($this->buf) >= $this->trip->maxScan()) {
            $this->report();
        }
    }

    private function report(): void
    {
        if ($this->reported || $this->unscan) {
            return;
        }
        $this->reported = true;
        $n = $this->trip->count($this->buf, $this->charset);
        if ($n > 0) {
            $this->trip->event($this->info, 'observed', $n);
        } else {
            $this->trip->cleanScan($this->info, $this->buf, $this->bad);
        }
    }

    /** a held head with a marker is refused; a clean one is released (still counted when the window is not full) */
    private function decide(bool $final): string
    {
        $n = $this->trip->count($this->buf, $this->charset);
        if ($n > 0) {
            $this->state = self::BLOCKED;
            $this->held = '';
            $this->reported = true;
            if (!headers_sent()) {
                header_remove();
                http_response_code(Tripwire::refusalStatus());
                header('Content-Type: ' . Tripwire::contentType());
            }
            $this->trip->event($this->info, 'blocked', $n);
            return Tripwire::refusalText();
        }
        if (strlen($this->buf) >= $this->trip->maxScan() || $final) {
            $this->reported = true;
            $this->trip->cleanScan($this->info, $this->buf, $this->bad);
        }
        $this->state = self::LIVE;
        $s = $this->held;
        $this->held = '';
        return $s;
    }

    /** the headers staged so far, lower-case name => last value */
    private static function stagedHeaders(): array
    {
        $h = [];
        foreach (headers_list() as $line) {
            $i = strpos($line, ':');
            if ($i !== false) {
                $h[strtolower(trim(substr($line, 0, $i)))] = trim(substr($line, $i + 1));
            }
        }
        return $h;
    }
}
