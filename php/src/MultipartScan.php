<?php

declare(strict_types=1);

namespace XDefend;

/**
 * One strict streaming multipart/form-data parser for RAW multipart bytes (python/xdefend/adapters.py MultipartScan).
 * feed(bytes, final) the whole body in order; result() -> [views or null (uninspectable), unread or null]. At most
 * 2 * cap bytes of the current part are kept, and at most cap bytes in all are inspected; past that "too-large".
 * Anything frameworks read differently makes the body uninspectable: a delimiter not on its own CRLF line, a preamble,
 * a backslash or quote in a quoted Content-Disposition value, a repeated parameter, an unclean filename*, bytes after
 * the close other than a CRLF epilogue, more than Body::MAX_PARTS fields, cut part headers.
 */
final class MultipartScan
{
    private string $d;
    private int $cap;
    private ?int $limit;
    private array $declared;
    private string $buf = '';
    private string $state = 'start';
    public bool $bad = false;
    private bool $tooLarge = false;
    // a part the guard could not fully inspect (opaque binary): the strict-uploads switch turns this into
    // body.unscanned; by default it is only recorded, never acted on (the upload keeps working)
    private bool $unscanned = false;
    private array $fields = [];
    private array $docs = [];
    private int $used = 0;
    private int $nfields = 0;
    private int $nfiles = 0;
    private ?array $part = null;
    public int $seen = 0;

    public function __construct(string $boundary, string $contentType, int $cap, ?int $limit = null)
    {
        $this->d = '--' . $boundary;
        $this->cap = $cap;
        $this->limit = $limit;
        $this->declared = Body::declaredCharsets($contentType);
    }

    public function overLimit(): bool
    {
        return $this->limit !== null && $this->seen > $this->limit;
    }

    /** a part the guard could not fully inspect (opaque binary); strict uploads turns this into body.unscanned */
    public function unscanned(): bool
    {
        return $this->unscanned;
    }

    public function feed(string $chunk, bool $final = false): void
    {
        $this->seen += strlen($chunk);
        if ($this->bad) {
            return;
        }
        $this->buf .= $chunk;
        $this->run($final);
        if ($final && !$this->bad && $this->state !== 'epilogue' && $this->state !== 'after') {
            $this->bad = true; // the body ended inside a part
        }
    }

    private function run(bool $final): void
    {
        $d = $this->d;
        $n = strlen($d);
        while (!$this->bad) {
            switch ($this->state) {
                case 'start':
                    if (strlen($this->buf) < $n + 2) {
                        if ($final || strncmp($d, $this->buf, min(strlen($this->buf), $n)) !== 0) {
                            $this->bad = true;
                        }
                        return;
                    }
                    if (strncmp($this->buf, $d, $n) !== 0) {
                        $this->bad = true; // a preamble: some frameworks skip it, others refuse
                        return;
                    }
                    $after = substr($this->buf, $n, 2);
                    $this->buf = (string) substr($this->buf, $n + 2);
                    $this->next($after);
                    break;
                case 'headers':
                    $i = strpos($this->buf, "\r\n\r\n");
                    if ($i === false) {
                        if (strlen($this->buf) > Body::HEADER_LIMIT || $final) {
                            $this->bad = true;
                        }
                        return;
                    }
                    if (!$this->headers(substr($this->buf, 0, $i))) {
                        $this->bad = true;
                        return;
                    }
                    $this->buf = (string) substr($this->buf, $i + 4);
                    $this->state = 'body';
                    break;
                case 'body':
                    $i = strpos($this->buf, $d);
                    if ($i === false) {
                        $keep = $n + 2;
                        if (strlen($this->buf) > $keep) {
                            $this->content(substr($this->buf, 0, -$keep));
                            $this->buf = substr($this->buf, -$keep);
                        }
                        return;
                    }
                    if ($i < 2 || substr($this->buf, $i - 2, 2) !== "\r\n") {
                        $this->bad = true; // a delimiter after a bare LF / CR or inside a line
                        return;
                    }
                    if (strlen($this->buf) < $i + $n + 2) {
                        if ($final) {
                            $this->bad = true;
                        }
                        return;
                    }
                    $this->content(substr($this->buf, 0, $i - 2));
                    $this->endPart();
                    $after = substr($this->buf, $i + $n, 2);
                    $this->buf = (string) substr($this->buf, $i + $n + 2);
                    $this->next($after);
                    break;
                case 'epilogue':
                    if (strlen($this->buf) < 2) {
                        if ($final && $this->buf !== '') {
                            $this->bad = true;
                        }
                        return;
                    }
                    if (substr($this->buf, 0, 2) !== "\r\n") {
                        $this->bad = true;
                        return;
                    }
                    $this->buf = (string) substr($this->buf, 2);
                    $this->state = 'after';
                    break;
                default: // after: a plain epilogue holds no delimiter
                    if (strpos($this->buf, $d) !== false) {
                        $this->bad = true;
                    }
                    $this->buf = (string) substr($this->buf, -$n);
                    return;
            }
        }
    }

    private function next(string $after): void
    {
        if ($after === "\r\n") {
            $this->state = 'headers';
        } elseif ($after === '--') {
            $this->state = 'epilogue';
        } else {
            $this->bad = true;
        }
    }

    private function headers(string $block): bool
    {
        $flat = str_replace("\r\n", '', $block);
        if (strpos($flat, "\r") !== false || strpos($flat, "\n") !== false) {
            return false;
        }
        $h = [];
        foreach (explode("\r\n", $block) as $line) {
            if ($line === '' || $line[0] === ' ' || $line[0] === "\t") {
                return false;
            }
            $c = strpos($line, ':');
            if ($c === false) {
                return false;
            }
            $k = Js::lower(Js::latin1(substr($line, 0, $c)));
            if ($k !== trim($k) || $k === '' || isset($h[$k])) {
                return false;
            }
            $h[$k] = Js::utf8(trim(substr($line, $c + 1), " \t"));
        }
        $cd = Body::disposition($h['content-disposition'] ?? '');
        $cte = Js::lower(trim($h['content-transfer-encoding'] ?? ''));
        if ($cd === null || !in_array($cte, ['', '7bit', '8bit', 'binary', 'base64', 'quoted-printable'], true)) {
            return false;
        }
        [$name, $isFile] = $cd;
        if ($isFile) {
            $this->nfiles++;
        } else {
            $this->nfields++;
        }
        if ($this->nfields > Body::MAX_PARTS || $this->nfiles > Body::MAX_PARTS) {
            return false;
        }
        $this->part = ['name' => $name, 'file' => $isFile, 'cte' => $cte, 'ct' => $h['content-type'] ?? '', 'raw' => '', 'over' => false];
        return true;
    }

    private function content(string $b): void
    {
        if ($this->part === null || $b === '') {
            return;
        }
        $room = 2 * $this->cap + 8 - strlen($this->part['raw']);
        if ($room > 0) {
            $this->part['raw'] .= substr($b, 0, $room);
        }
        if (strlen($b) > $room) {
            $this->part['over'] = true;
        }
    }

    private function endPart(): void
    {
        $p = $this->part;
        $this->part = null;
        $raw = $p['raw'];
        $variants = [$raw];
        if ($p['cte'] === 'base64') {
            $v = (string) preg_replace('/[ \t\r\n]/', '', $raw);
            if ($p['over']) {
                $v = substr($v, 0, intdiv(strlen($v), 4) * 4);
            }
            $dec = base64_decode($v, true);
            if ($dec === false || ($v !== '' && strlen($v) % 4 !== 0)) {
                $this->bad = true;
                return;
            }
            $variants = [$dec, $raw];
        } elseif ($p['cte'] === 'quoted-printable') {
            $variants = [quoted_printable_decode($raw), $raw];
        }
        if ($p['file'] && !Body::textType($p['ct']) && Body::sniff(substr($variants[0], 0, Body::SNIFF)) === null) {
            $this->unscanned = true; // opaque binary bytes: a scanning blind spot (strict uploads can refuse it)
            return; // a real binary upload: never inspected, never size-limited
        }
        if ($p['over']) {
            $this->tooLarge = true;
        }
        $texts = [];
        foreach ($variants as $v) {
            $room = $this->cap - $this->used;
            if (strlen($v) > $room) {
                $this->tooLarge = true;
            }
            if ($room <= 0) {
                break;
            }
            $whole = !$p['over'] && strlen($v) <= $room;
            $v = substr($v, 0, $room);
            $this->used += strlen($v);
            if ($p['file']) {
                $views = Body::views('any', $v, $whole, $p['ct']);
                if ($views === null) {
                    $this->bad = true;
                    return;
                }
                foreach ($views as $x) {
                    if (is_string($x)) {
                        if (!in_array($x, $texts, true)) {
                            $texts[] = $x;
                        }
                    } else {
                        Body::add($this->docs, $x);
                    }
                }
                continue;
            }
            $t = Body::oneTextOf($v, array_merge(['utf-8'], $this->declared, Body::declaredCharsets($p['ct'])), $whole);
            if ($t === null) {
                $this->bad = true;
                return;
            }
            $texts[] = $t;
        }
        if ($texts) {
            $this->fields[] = [$p['name'], $texts];
        }
    }

    /** [views or null (uninspectable), unread or null] */
    public function result(): array
    {
        if ($this->bad) {
            return [null, null];
        }
        $views = [];
        if ($this->fields) {
            $everything = new \stdClass();
            $max = 0;
            $fields = array_map(static fn ($f) => [Js::propKey((string) $f[0]), $f[1]], $this->fields);
            foreach ($fields as [$name, $ts]) {
                $max = max($max, count($ts));
                foreach ($ts as $t) {
                    if (property_exists($everything, $name)) {
                        $cur = $everything->{$name};
                        $everything->{$name} = is_array($cur) ? array_merge($cur, [$t]) : [$cur, $t];
                    } else {
                        $everything->{$name} = $t;
                    }
                }
            }
            Body::add($views, $everything);
            for ($vi = 0; $vi < $max; $vi++) {
                $first = new \stdClass();
                $last = new \stdClass();
                foreach ($fields as [$name, $ts]) {
                    $t = $ts[$vi] ?? $ts[0];
                    if (!property_exists($first, $name)) {
                        $first->{$name} = $t;
                    }
                    $last->{$name} = $t;
                }
                Body::add($views, $first);
                Body::add($views, $last);
            }
        }
        if ($this->docs) {
            Body::add($views, $this->docs);
        }
        return [$views, $this->tooLarge ? 'too-large' : null];
    }
}
