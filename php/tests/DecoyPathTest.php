<?php

declare(strict_types=1);

// XD042: the decoy-path canonical form, replayed from ../conformance/decoy-path-cases.json (one shared file, generated
// from client.js by scripts/gen-decoy-path-cases.mjs): every case must give the same decoyId (or null) as JavaScript.

use XDefend\DecoyGuard;

T::test('decoy path (XD042): every case in conformance/decoy-path-cases.json agrees with JavaScript', static function (): void {
    $d = json_decode((string) file_get_contents(XDEFEND_REPO . '/conformance/decoy-path-cases.json'), true, 512, JSON_THROW_ON_ERROR);
    $g = new DecoyGuard(['routes' => $d['routes']]);
    $bad = [];
    foreach ($d['cases'] as [$url, $want]) {
        $hit = $g->inspect(['method' => 'GET', 'url' => $url, 'headers' => []]);
        $got = $hit === null ? null : $hit['decoyId'];
        if ($got !== $want) {
            $bad[] = json_encode([$url, $want, $got]);
        }
    }
    T::eq(array_slice($bad, 0, 20), []);
    T::ok(count($d['cases']) > 5000, 'probe count');
});

T::test('decoy path (XD042): %2F, %5C, a backslash and %3B never become structure; escapes decode once', static function (): void {
    T::eq(DecoyGuard::canonicalPath('//wp-backup/;x'), '/wp-backup/');
    T::eq(DecoyGuard::canonicalPath('/x/%2e%2e/../a'), '/a');
    T::eq(DecoyGuard::canonicalPath('/a%2Fb%5Cc\\d%3Be'), '/a%2Fb%5Cc\\d%3Be');
    T::eq(DecoyGuard::canonicalPath('/%2561'), '/%2561');
});
