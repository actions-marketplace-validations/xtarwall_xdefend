<?php

declare(strict_types=1);

// A tiny dependency-free test runner: php tests/run.php [filter]. Each *Test.php file registers cases with T::test().
final class T
{
    private static array $tests = [];
    public static array $failures = [];

    public static function test(string $name, callable $fn): void
    {
        self::$tests[] = [$name, $fn];
    }

    public static function ok($cond, string $msg = 'expected true'): void
    {
        if (!$cond) {
            throw new \RuntimeException($msg);
        }
    }

    public static function eq($want, $got, string $msg = ''): void
    {
        if (self::norm($want) !== self::norm($got)) {
            throw new \RuntimeException(($msg !== '' ? $msg . ': ' : '') . 'want ' . self::norm($want) . ' got ' . self::norm($got));
        }
    }

    /** a canonical JSON form (objects key-sorted) to compare decisions and vectors */
    public static function norm($v): string
    {
        $f = static function ($x) use (&$f) {
            if ($x instanceof \stdClass) {
                $x = get_object_vars($x);
            }
            if (is_array($x)) {
                $isList = $x === [] || array_keys($x) === range(0, count($x) - 1);
                $out = [];
                foreach ($x as $k => $y) {
                    $out[$k] = $f($y);
                }
                if (!$isList) {
                    ksort($out, SORT_STRING);
                    return (object) $out;
                }
                return $out;
            }
            return $x;
        };
        return (string) json_encode($f($v), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PRESERVE_ZERO_FRACTION);
    }

    public static function run(?string $filter): int
    {
        $pass = 0;
        foreach (self::$tests as [$name, $fn]) {
            if ($filter !== null && stripos($name, $filter) === false) {
                continue;
            }
            $t0 = microtime(true);
            try {
                $fn();
                $pass++;
                printf("ok   %s (%.2fs)\n", $name, microtime(true) - $t0);
            } catch (\Throwable $e) {
                self::$failures[] = $name;
                printf("FAIL %s\n     %s\n", $name, str_replace("\n", "\n     ", substr($e->getMessage() . ' @' . basename($e->getFile()) . ':' . $e->getLine(), 0, 6000)));
            }
        }
        printf("\n%d passed, %d failed\n", $pass, count(self::$failures));
        return self::$failures ? 1 : 0;
    }
}
