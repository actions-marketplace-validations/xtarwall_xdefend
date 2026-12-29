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
    private const CONSOLE_OPTIONS = ['consoleUrl', 'orgId', 'tripKey', 'fetch'];
    private const KNOWN = ['mode', 'allowBlock', 'disable', 'decoys', 'blockSeconds', 'rateLimit', 'inspectBody', 'maxBody', 'maxRead',
        'maxUpload', 'ipOf', 'proxyHops', 'maxSources', 'strictUploads', 'failClosedUnknownLength', 'hints', 'now', 'onError',
        'onEvent', 'eventIdentity', 'denyList', 'identityOf', 'identityTimeoutMs', 'responseTripwire', 'sharedState', 'trap', 'contain', 'reporter',
        'identityList', 'quarantine', 'quarantineIdentity'];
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
    /**
     * request headers that carry a CLIENT ADDRESS chosen by a proxy (or a caller posing as one): X-Forwarded-For, the
     * ones below, and Forwarded when it has a for= parameter: clientAddressHeader(), used only to word a report
     * (MSG_FORWARDED). Whether a proxy is in front at all is proxied(): any of these, any X-Forwarded-* (Proto / Host /
     * Port too: the peer is then a load balancer) or any Forwarded (FIX-LIST item 19).
     */
    private const FORWARDING = ['x-forwarded-for', 'x-real-ip', 'x-original-forwarded-for', 'cf-connecting-ip', 'true-client-ip',
        'x-client-ip', 'x-cluster-client-ip', 'fastly-client-ip'];
    public const MSG_TRUSTED_NO_FWD = 'xdefend: shared block skipped: a trusted proxy sent no client address';
    public const MSG_XFF_SHARED = 'xdefend: shared block skipped: the X-Forwarded-For client is a shared address (private, CGNAT or a CDN edge): raise proxyHops or set ipOf';
    /**
     * Published CDN edge ranges. A static list on purpose (the guard makes no network calls). A peer in these ranges
     * is a CDN edge, shared by every visitor on it, so with proxyHops 0 and no ipOf a block is never shared for it.
     * Behind any other CDN or hosted load balancer, set proxyHops or ipOf (README). Update each with its source:
     * - Cloudflare: https://www.cloudflare.com/ips-v4 and https://www.cloudflare.com/ips-v6, fetched 2026-12-24.
     * - Amazon CloudFront: https://ip-ranges.amazonaws.com/ip-ranges.json, services CLOUDFRONT and
     *   CLOUDFRONT_ORIGIN_FACING (createDate 2026-12-24-09-57-05), ranges inside another one dropped.
     * - Fastly: https://api.fastly.com/public-ip-list (addresses, ipv6_addresses), fetched 2026-12-24.
     */
    private const CLOUDFLARE_V4 = ['173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18',
        '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15',
        '104.16.0.0/13', '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22'];
    private const CLOUDFLARE_V6 = ['2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32', '2405:8100::/32',
        '2a06:98c0::/29', '2c0f:f248::/32'];
    private const CLOUDFRONT_V4 = ['3.10.17.128/25', '3.11.53.0/24', '3.29.40.64/26', '3.29.40.128/26',
        '3.29.40.192/26', '3.29.57.0/26', '3.35.130.128/25', '3.101.158.0/23', '3.107.43.128/25', '3.107.44.0/25',
        '3.107.44.128/25', '3.128.93.0/24', '3.134.215.0/24', '3.146.232.0/22', '3.147.164.0/22', '3.147.244.0/22',
        '3.160.0.0/14', '3.164.0.0/18', '3.164.64.0/18', '3.164.128.0/17', '3.165.0.0/16', '3.166.0.0/15',
        '3.168.0.0/14', '3.172.0.0/18', '3.172.64.0/18', '3.173.0.0/17', '3.173.128.0/18', '3.173.192.0/18',
        '3.174.0.0/15', '3.231.2.0/25', '3.234.232.224/27', '3.236.48.0/23', '3.236.169.192/26', '13.32.0.0/15',
        '13.35.0.0/16', '13.54.63.128/26', '13.59.250.0/26', '13.113.196.64/26', '13.113.203.0/24',
        '13.124.199.0/24', '13.134.24.0/23', '13.134.94.0/23', '13.203.133.0/26', '13.210.67.128/26',
        '13.224.0.0/14', '13.228.69.0/24', '13.233.177.192/26', '13.249.0.0/16', '15.158.0.0/16', '15.188.184.0/24',
        '15.207.13.128/25', '15.207.213.128/25', '18.64.0.0/14', '18.68.0.0/16', '18.154.0.0/15', '18.160.0.0/15',
        '18.164.0.0/15', '18.172.0.0/15', '18.175.65.0/24', '18.175.66.0/24', '18.175.67.0/24', '18.192.142.0/23',
        '18.199.68.0/22', '18.199.72.0/22', '18.199.76.0/22', '18.200.212.0/23', '18.216.170.128/25',
        '18.229.220.192/26', '18.230.229.0/24', '18.230.230.0/25', '18.238.0.0/15', '18.244.0.0/15', '23.91.0.0/19',
        '23.228.212.0/24', '23.228.213.0/24', '23.228.214.0/24', '23.228.220.0/24', '23.228.221.0/24',
        '23.228.222.0/24', '23.228.223.0/24', '23.228.244.0/24', '23.228.246.0/24', '23.228.247.0/24',
        '23.228.248.0/24', '23.228.249.0/24', '23.228.250.0/24', '23.228.251.0/24', '23.234.192.0/18',
        '24.110.32.0/19', '24.110.128.0/17', '34.195.252.0/24', '34.216.51.0/25', '34.223.12.224/27',
        '34.223.80.192/26', '34.226.14.0/24', '35.93.168.0/23', '35.93.170.0/23', '35.93.172.0/23',
        '35.158.136.0/24', '35.162.63.192/26', '35.167.191.128/26', '36.103.232.0/25', '36.103.232.128/26',
        '43.218.56.64/26', '43.218.56.128/26', '43.218.56.192/26', '43.218.71.0/26', '44.220.194.0/23',
        '44.220.196.0/23', '44.220.198.0/23', '44.220.200.0/23', '44.220.202.0/23', '44.222.66.0/24',
        '44.227.178.0/24', '44.234.90.252/30', '44.234.108.128/25', '47.129.82.0/24', '47.129.83.0/24',
        '47.129.84.0/24', '51.44.234.0/23', '51.44.236.0/23', '51.44.238.0/23', '51.72.40.128/28', '51.72.40.144/28',
        '51.72.96.0/23', '51.74.20.0/24', '51.74.21.0/24', '51.74.22.0/24', '51.74.192.0/18', '52.15.127.128/26',
        '52.46.0.0/18', '52.47.139.0/24', '52.52.191.128/26', '52.56.127.0/25', '52.57.254.0/24', '52.66.194.128/26',
        '52.78.247.128/26', '52.82.128.0/19', '52.84.0.0/15', '52.124.128.0/17', '52.199.127.192/26',
        '52.212.248.0/26', '52.220.191.0/26', '52.222.128.0/17', '54.182.0.0/16', '54.192.0.0/16', '54.230.0.0/17',
        '54.230.128.0/18', '54.230.200.0/21', '54.230.208.0/20', '54.230.224.0/19', '54.233.255.128/26',
        '54.239.128.0/18', '54.239.192.0/19', '54.240.128.0/18', '56.125.46.0/24', '56.125.47.0/32',
        '56.125.48.0/24', '57.182.253.0/24', '57.183.42.0/25', '58.254.138.0/25', '58.254.138.128/26',
        '64.252.64.0/18', '64.252.128.0/18', '65.8.0.0/16', '65.9.0.0/17', '65.9.128.0/18', '70.132.0.0/18',
        '71.152.0.0/17', '99.79.169.0/24', '99.84.0.0/16', '99.86.0.0/16', '108.138.0.0/15', '108.156.0.0/14',
        '111.13.171.128/26', '111.13.171.192/26', '111.13.185.32/27', '111.13.185.64/27', '116.129.226.0/25',
        '116.129.226.128/26', '118.193.97.64/26', '118.193.97.128/25', '119.147.182.0/25', '119.147.182.128/26',
        '120.52.12.64/26', '120.52.22.96/27', '120.52.39.128/27', '120.52.153.192/26', '120.232.236.0/25',
        '120.232.236.128/26', '120.253.240.192/26', '120.253.241.160/27', '120.253.245.128/26', '120.253.245.192/27',
        '130.176.0.0/17', '130.176.128.0/18', '130.176.192.0/19', '130.176.224.0/20', '143.204.0.0/16',
        '144.220.0.0/16', '180.163.57.0/25', '180.163.57.128/26', '204.246.164.0/22', '204.246.168.0/22',
        '204.246.172.0/24', '204.246.173.0/24', '204.246.174.0/23', '204.246.176.0/20', '205.251.202.0/23',
        '205.251.204.0/23', '205.251.206.0/23', '205.251.208.0/20', '205.251.249.0/24', '205.251.250.0/23',
        '205.251.252.0/23', '205.251.254.0/24', '216.137.32.0/19'];
    private const CLOUDFRONT_V6 = ['2001:3fc6:4::/48', '2001:3fc6:5::/48', '2001:3fc6:20::/43', '2400:7fc0:500::/40',
        '2404:c2c0:500::/40', '2406:da10:847f:a100::/56', '2406:da11:438:2300::/56', '2406:da12:4b:c200::/56',
        '2406:da12:8b2e:9c00::/56', '2406:da14:17bd:2f00::/56', '2406:da14:80bb:ea00::/56',
        '2406:da16:c01:c200::/56', '2406:da18:9fa:1b00::/56', '2406:da19:e19:4a00::/56', '2406:da1a:6df:6c00::/56',
        '2406:da1b:e7c:ad00::/56', '2406:da1c:787:2b00::/56', '2406:da1c:8d8c:4600::/56', '2406:da1e:705:1600::/56',
        '2406:da1f:396:9100::/56', '2409:8c00:2421:300::/56', '2409:8c00:2421:400::/56', '2600:1f11:e79:a800::/56',
        '2600:1f13:417:4d00::/56', '2600:1f16:1923:3000::/56', '2600:1f17:4356:f100::/56',
        '2600:1f18:7530:7200::/56', '2600:1f1a:4568:b500::/56', '2600:1f1c:da:600::/56', '2600:1f1e:a7:2300::/56',
        '2600:9000:ddd::/48', '2600:9000:eee::/48', '2600:9000:fff::/48', '2600:9000:1000::/36',
        '2600:9000:2000::/36', '2600:9000:3000::/36', '2600:9000:4000::/36', '2600:9000:5200::/40',
        '2600:9000:5308::/45', '2600:9000:5310::/44', '2600:9000:5320::/43', '2600:9000:5340::/42',
        '2600:9000:5380::/41', '2600:9000:6000::/36', '2600:9000:f000::/38', '2600:9000:f400::/40',
        '2600:9000:f500::/43', '2600:9000:f520::/44', '2600:9000:f534::/46', '2600:9000:f538::/45',
        '2600:9000:f540::/42', '2600:9000:f580::/41', '2600:9000:f600::/39', '2600:9000:f800::/37',
        '2600:f0f0:9::/48', '2600:f0f0:601::/48', '2600:f0f0:602::/47', '2600:f0f0:5504::/46',
        '2a05:d011:531:1800::/56', '2a05:d012:581:b400::/56', '2a05:d014:1362:b000::/56', '2a05:d016:9ed:de00::/56',
        '2a05:d018:1a3a:2d00::/56', '2a05:d019:80b:e300::/56', '2a05:d01a:8a9:be00::/56', '2a05:d01c:343:c300::/56',
        '2a05:d025:e59:fb00::/56'];
    private const FASTLY_V4 = ['23.235.32.0/20', '43.249.72.0/22', '90.98.0.0/17', '90.98.128.0/18',
        '103.244.50.0/24', '103.245.222.0/23', '103.245.224.0/24', '104.156.80.0/20', '140.248.64.0/18',
        '140.248.128.0/17', '146.75.0.0/17', '151.101.0.0/16', '157.52.64.0/18', '167.82.0.0/17', '167.82.128.0/20',
        '167.82.160.0/20', '167.82.224.0/20', '172.111.64.0/18', '185.31.16.0/22', '199.27.72.0/21',
        '199.232.0.0/16'];
    private const FASTLY_V6 = ['2a04:4e40::/32', '2a04:4e42::/31', '2a04:4e44::/32'];
    public const EDGE_V4 = [...self::CLOUDFLARE_V4, ...self::CLOUDFRONT_V4, ...self::FASTLY_V4];
    public const EDGE_V6 = [...self::CLOUDFLARE_V6, ...self::CLOUDFRONT_V6, ...self::FASTLY_V6];
    /** EDGE_V4 / EDGE_V6 parsed once per process: [family][first byte(s)] => list of [packed prefix, bits] */
    private static ?array $edgeIndex = null;
    private static bool $hinted = false;

    private string $localMode;
    private bool $allowBlock;
    // ---- the console side (Reporter.php / Slam.php): still no network code here ----
    private ?Reporter $reporter = null;
    private ?string $consoleMode = null;
    /** @var array<string,true> console toggles switched off by the last verified answer */
    private array $consoleOff = [];
    /** @var list<array> the slam list of the last verified answer that carried one */
    private array $slams = [];
    /**
     * @var array<string,array{0:float,1:string,2:string}> console blocks [until, net1, net2] by source key: their own
     * table, bounded only by CONSOLE_BLOCKS (each ends within a day), checked by isBlocked() next to the decoy block
     * table and carried in the shared `console` record. Never in $blocked (XD039C, PR #98 review H1/H2/L1): a console
     * block never goes through blockCapped() and never uses the shared store's decoy-block capacity, an import() of a
     * source's record never touches it, and export() always writes every live local block.
     */
    private array $consoleBlocks = [];
    private bool $slamOn = false;
    private bool $slamCase = false;
    /** @var array<string,true> */
    private array $slamSeen = [];
    /** @var array<string,true> */
    private array $slamWarned = [];
    /** @var array<string,array{0:float,1:int}> */
    private array $trapSeen = [];
    private int $trapDrops = 0;
    private float $trapDropAt = 0;
    private bool $applying = false;
    private bool $slamCovered = false;
    public const TRAP_COALESCE_MS = 60000;
    public const TRAP_SOURCES = 5000;
    public const CONSOLE_BLOCKS = 1000;
    public const SLAM_SEEN_MAX = 1000;
    private const UNREAD_RESPONSES = ['body.too-large' => ['status' => 413, 'text' => 'Payload Too Large'],
        'body.encoding' => ['status' => 415, 'text' => 'Unsupported Media Type']];
    private bool $hints;
    /** @var list<string> */
    private array $rules;
    private bool $uninspectableOn;
    private bool $tooLargeOn;
    private bool $encodingOn;
    private bool $unscannedOn;
    private bool $strictUploads;
    private bool $failClosedUnknownLength;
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
    /** @var array<string,array{0:string,1:string}> a block key's two network keys; $bnets: network => its block keys */
    private array $bnet = [];
    private array $bnets = [];
    private \SplMinHeap $heap;
    private array $holds = [];
    /** @var array<string,array{0:string,1:string}> a hold key's two network keys (shared store: per-network hold caps) */
    private array $hnet = [];
    private array $counts = [];
    private array $nets = [];
    private array $bucket = ['tokens' => 0.0, 'at' => 0.0];
    /** @var callable|null the local, fast, PII-light event sink (opt-in, default off); never network, never async */
    private $onEvent = null;
    private ?Tripwire $trip = null;
    private ?SharedState $store = null;
    /** CONTAIN (opt-in, off by default): the app's own hooks and the tarpit (Contain) */
    private ?Contain $contain = null;
    private $tarpitSource = null;
    /** @var array<string,true>|null the opaque deny-list as a set (null = feature off) */
    private ?array $denySet = null;
    /** @var callable|null returns the request's opaque identity token(s) (null = feature off) */
    private $identityOf = null;
    /** @var callable|null eventIdentity: returns the request's identity as an already-keyed hash (null = feature off) */
    private $eventIdentity = null;
    private bool $identityDeny = false;
    /** the shared IdentityList (identityList option), or null */
    private ?object $identityList = null;
    /** quarantine seconds (0 = off) and whether it is on (the guard's own block mode, allowBlock not false) */
    private int $quarantineS = 0;
    private bool $quarantineOn = false;
    /** @var callable|null quarantineIdentity: the keyed hash of a server-verified credential */
    private $quarantineIdentity = null;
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
            throw new \InvalidArgumentException('xdefend: ' . implode(', ', $given) . ": belong to the console package (XDefend\\Console\\Reporter from xtarwall/xdefend-console): pass 'reporter' => that reporter");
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
        // opt-in, default off (0.1.10 item 21): under a slammed body-reading rule, a body of unknown length is unread
        $this->failClosedUnknownLength = ($o['failClosedUnknownLength'] ?? null) === true;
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
        // eventIdentity (opt-in, default OFF; open agent-defence spec AVAD 0.2 section 4.2, as guard.js): a SYNC callable
        // returning the request's identity as an already-KEYED hash ['kind', 'hash', 'hash_key_id'] (hash = 64 lower-case
        // hex HMAC-SHA-256 your code made, e.g. with Identity::avadIdentity). The guard does no crypto and never sees a
        // raw identity: it checks the shape and adds it to onEvent events (decoy, rule, slam, identity; not response
        // tripwires) as 'identity', for Avad::toAvad. Called only when onEvent is set, inside the event thunk. A throw, a
        // non-array (a Generator, Fiber or promise object is never run or awaited) or a wrong shape = no identity on that
        // event (onError told once). Unrelated to the identity deny-list, which stays OFF unless both of its options are given.
        $eventIdentity = $o['eventIdentity'] ?? null;
        if ($eventIdentity !== null && !is_callable($eventIdentity)) {
            throw new \InvalidArgumentException('xdefend: eventIdentity must be a function');
        }
        $this->eventIdentity = $eventIdentity;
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
        // ONE IDENTITY LIST ACROSS GUARDS (opt-in, default OFF; IdentityList.php, row 55): the list from
        // IdentityList::create() handed to every guard you run (with PHP's shared store it is the same list in every
        // worker); an identityOf token on it is refused (block mode) or recorded (observe mode), like denyList. A list
        // that throws fails OPEN (onError told).
        $il = $o['identityList'] ?? null;
        if ($il !== null && !(is_object($il) && method_exists($il, 'has'))) {
            throw new \InvalidArgumentException('xdefend: identityList must be a list from IdentityList::create()');
        }
        $this->identityList = $il;
        // QUARANTINE (opt-in, default OFF; AVAD 0.2 section 6 identity_quarantine, as guard.js): with 'quarantine' =>
        // true (or ['seconds' => n]), an identityList that can add(), quarantineIdentity and the app's OWN mode 'block'
        // (allowBlock not false), the keyed hash of the request that ITSELF touched a decoy route, presented a canary or
        // read a honey record goes on the list for `seconds` (default 3600, the list caps it), after the same browser
        // checks evict uses. A console that switches the mode to block never switches quarantine on. quarantineIdentity
        // is its OWN hook, never eventIdentity (which may hash a client-sent, unverified id for telemetry): it returns
        // the keyed hash of a credential your server VERIFIED and the client has to hold (the session token or API key
        // value), never an id the client can name. Without it quarantine is refused here.
        $qv = $o['quarantine'] ?? null;
        if ($qv === true) {
            $this->quarantineS = 3600;
        } elseif (is_array($qv)) {
            $sv = $qv['seconds'] ?? null;
            $this->quarantineS = is_int($sv) || (is_float($sv) && is_finite($sv)) ? (int) min(604800, max(1, floor((float) $sv))) : 3600;
        }
        if ($this->quarantineS > 0 && !(is_object($il) && method_exists($il, 'add') && method_exists($il, 'expiresAt'))) {
            throw new \InvalidArgumentException('xdefend: quarantine needs an identityList from IdentityList::create()');
        }
        $qi = $o['quarantineIdentity'] ?? null;
        if ($qi !== null && !is_callable($qi)) {
            throw new \InvalidArgumentException('xdefend: quarantineIdentity must be a function');
        }
        if ($this->quarantineS > 0 && $qi === null) {
            throw new \InvalidArgumentException('xdefend: quarantine needs quarantineIdentity (the keyed hash of a server-verified credential; eventIdentity is never used to quarantine)');
        }
        $this->quarantineIdentity = $qi;
        $this->quarantineOn = $this->quarantineS > 0 && $this->localMode === 'block' && $this->allowBlock;
        if ($this->quarantineS > 0 && !$this->quarantineOn) {
            $this->onError(new \RuntimeException('live guard: quarantine is configured but off (it needs mode: block and allowBlock not false); nothing will be quarantined'));
        }
        $this->identityDeny = $this->identityOf !== null && (($this->denySet !== null && $this->denySet !== []) || $il !== null);
        $this->identityTimeoutMs = self::clamp($o['identityTimeoutMs'] ?? null, self::IDENTITY_TIMEOUT_MS);

        $this->heap = new \SplMinHeap();
        // SHARED STATE (decoy blocks + rate limits across requests): see SharedState. A bad option throws here; a
        // store that fails at run time reaches onError and the guard carries on with per-process state.
        $this->store = SharedState::fromOption($o['sharedState'] ?? null);
        if ($this->store !== null) {
            $this->store->setReporter(fn (\Throwable $e) => $this->onError($e));
        }
        // CONTAIN (opt-in, OFF by default; Contain.php): the app's own hooks under 'trap', called only with
        // 'contain' => true (the literal true) AND its own block mode (allowBlock not false)
        $trap = $o['trap'] ?? null;
        Contain::check($trap);
        $containOn = ($o['contain'] ?? null) === true && $this->localMode === 'block' && $this->allowBlock;
        if ($containOn && is_array($trap) && Contain::wanted($trap)) {
            $this->contain = new Contain($trap, fn (\Throwable $e) => $this->onError($e), fn (): float => $this->now(), $this->store);
            $tc = Contain::get($trap, 'tarpit');
            // a multi-process SAPI without APCu: no tarpit (a cap per process caps nothing: every parallel decoy hit
            // would hold its own worker), no rotate / isolate unless allowUnshared (Contain::take)
            if (($tc === true || is_array($tc)) && !$this->contain->unshared()) {
                $this->contain->setTarpit($tc);
            }
            if ($this->contain->unshared()) {
                $this->reportOnce(self::MSG_CONTAIN_PER_REQUEST);
            }
        } elseif (Contain::wanted($trap)) {
            $this->onError(new \RuntimeException('live guard: contain hooks / tarpit are configured but off (they need contain: true, mode: block and allowBlock not false); nothing will be called'));
        }
        $this->setupConsole($o['reporter'] ?? null, $trap);
    }

    public const MSG_CONTAIN_PER_REQUEST = 'xdefend: contain without the APCu shared store under PHP-FPM / mod_php / CGI (the guard is built afresh per request): the tarpit is off (even with maxConcurrent), onRotate and onIsolate are not called (a leaked canary sent in a loop would call them on every request; trap allowUnshared => true calls them anyway) and evict dedupe and caps hold per request only: use sharedState backend apcu';

    /** CONTAIN: run the queued hook calls now (after the response; the adapters and a shutdown function call it). */
    public function runContain(): int
    {
        return $this->contain !== null ? $this->contain->run() : 0;
    }

    /**
     * TARPIT: after decide() returned 'tarpit' => true, wait (bounded) before sending that answer. $source = the client
     * address (null = the one decide() just used). false = no wait (see Contain). Never throws.
     */
    public function tarpit($source = null): bool
    {
        if ($this->contain === null || !$this->contain->tarpitOn()) {
            return false;
        }
        try {
            return $this->contain->hold($source ?? $this->tarpitSource);
        } catch (\Throwable $e) {
            $this->onError($e);
            return false;
        }
    }

    /** ['on', 'tarpit', 'hooks']: whether contain is on, the tarpit's counters and the hooks' counters */
    public function contain(): array
    {
        return ['on' => $this->contain !== null, 'tarpit' => $this->contain ? $this->contain->tarpitStats() : null,
            'hooks' => $this->contain ? $this->contain->stats() : null];
    }

    /**
     * HONEY READ: your code read a row; when $ref is one of the decoy guard's honey records the reader's source is
     * blocked (as a decoy hit, resolved as decide() resolves it: ipOf / proxyHops) and the contain hooks run (when on).
     * $info = the request info (Globals::info(), or what an adapter builds; 'request' => your framework request goes to
     * identify). Returns ['decoyId' => id] or null (not a honey record). Never throws.
     */
    public function honeyRead($ref, array $info = []): ?array
    {
        try {
            $id = $this->decoys !== null ? $this->decoys->recordOf($ref) : null;
            if ($id === null) {
                return null;
            }
            $ip = $this->blockSource($info);
            $blocking = $this->mode() === 'block';
            try {
                if ($blocking && $this->blockMs > 0 && !$this->blockCovered($ip, $this->now() + $this->blockMs)) {
                    $this->persist(fn () => $this->blockIp($ip, $this->blockMs), $info, $ip, SharedState::DECOY_LOCK_BUDGET_NS,
                        fn (): bool => $this->decoyCapped($ip));
                } elseif (!$blocking) {
                    $this->blockIp($ip, $this->blockMs);
                }
            } catch (\Throwable $e) {
                $this->onError($e);
            }
            $this->emit(fn () => $this->ev('decoy_hit', $blocking ? 'blocked' : 'observed', $info, null, $id, 'honey'));
            // with a console reporter the honey-record touch is reported too (python guard.py honey_read); local-only: nothing
            $this->reportDecoy(['decoyId' => $id, 'kind' => 'record'], $info, is_string($ip) ? $ip : null);
            if ($blocking) {
                $this->containFor('honey_record', $info, $ip, $id, 'record', false);
                if ($this->quarantineOn) {
                    $this->quarantineFor($info, 'record', false);
                }
            }
            return ['decoyId' => $id];
        } catch (\Throwable $e) {
            $this->onError($e);
            return null;
        }
    }

    private function containFor(string $reason, array $info, $ip, $decoyId, string $kind, bool $basic): void
    {
        if ($this->contain === null || $this->mode() !== 'block' || !is_string($decoyId)) {
            return;
        }
        try {
            $this->contain->containFor($reason, $info, $ip, $decoyId, $kind, $info['request'] ?? null, $basic,
                fn (string $taken): callable => fn () => $this->responseEvent($info, $taken));
        } catch (\Throwable $e) {
            $this->onError($e); // never changes the answer
        }
    }

    /**
     * every action the guard took is told to the owner as a 'response' event on onEvent (AVAD 0.2 section 6 "an owner
     * alert"), only once it SUCCEEDED (a hook that threw took no action). A quarantine event names its own token (the
     * one put on the list) and when the list really lets go.
     */
    private function responseEvent(array $info, string $taken, $expires = null, ?array $identity = null): void
    {
        $this->emit(function () use ($info, $taken, $expires, $identity): array {
            $e = $this->ev('response', $taken, $info);
            if ($expires !== null) {
                $e['expires'] = $expires;
            }
            if ($identity !== null) {
                $e['identity'] = $identity;
            }
            return $e;
        });
    }

    /** QUARANTINE: the keyed hash of THIS request (quarantineIdentity) on the shared list, after the same browser checks
     *  evict uses. Fails open: a throw or a bad shape = nothing added (onError told). */
    private function quarantineFor(array $info, string $kind, bool $basic): void
    {
        try {
            $h = $info['headers'] ?? null;
            $canary = $kind === 'canary';
            if (!Contain::sameOriginScript($h) && !($canary && !$basic && !Contain::present($h, 'cookie') && !Contain::browserMarked($h))) {
                return;
            }
            $r = ($this->quarantineIdentity)($info);
            if ($r === null) {
                return;
            }
            $hv = is_array($r) ? ($r['hash'] ?? null) : null;
            $ok = is_array($r) && is_string($r['kind'] ?? null) && $r['kind'] !== '' && is_string($r['hash_key_id'] ?? null)
                && $r['hash_key_id'] !== '' && IdentityList::isToken($hv);
            if (!$ok) {
                $this->onError(new \RuntimeException('live guard: quarantineIdentity must return [kind, hash, hash_key_id] with hash = 64 lower-case hex (a keyed HMAC-SHA-256 of a server-verified credential), synchronously; nothing quarantined'));
                return;
            }
            if ($this->identityList->add($hv, $this->quarantineS) !== true) {
                return;
            }
            $expires = null;
            try {
                $x = $this->identityList->expiresAt($hv);
                if (is_int($x) || (is_float($x) && is_finite($x))) {
                    $expires = $x;
                }
            } catch (\Throwable $e) {
                $this->onError($e);
            }
            if ($expires === null) {
                $expires = (int) floor($this->now()) + $this->quarantineS * 1000;
            }
            $this->responseEvent($info, 'identity_quarantine', $expires, ['kind' => $r['kind'], 'hash' => $hv, 'hash_key_id' => $r['hash_key_id']]);
        } catch (\Throwable $e) {
            $this->onError($e); // never changes the answer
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
            $h = array_map([$this->store, 'hashKey'], $k);
            // the family tag (outside the HMAC) splits each record by address family: '4.' or '6.' on the network keys;
            // the address key stays bare (recordOf() reads its first byte)
            $f = strpos($k[0], ':') === false ? '4.' : '6.';
            return [$h[0], $f . $h[1], $f . $h[2]];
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
        $this->storeError($e);
        $this->store = null; // per-process state from here on (fail open), never a shut door
    }

    /** the shared store's record for this source (its ADDRESS key decides, never a network), or null (no store / no address) */
    private function recordFor($ip): ?string
    {
        if ($this->store === null) {
            return null;
        }
        $k = $this->srcKeys($ip);
        return $k !== null && $this->store !== null ? $this->store->recordOf($k[0]) : null;
    }

    /** load this source's record before a block-mode decision (no lock; any failure = per-process state) */
    private function pullShared($ip): void
    {
        if ($this->store === null) {
            return;
        }
        try {
            $this->store->hashKey('');  // the key first: a store that cannot hash is turned off before any table is read
            $rid = $this->recordFor($ip);
            if ($rid !== null) {
                $this->import($this->store->read($rid));
            }
        } catch (\Throwable $e) {
            $this->storeFailed($e);
        }
    }

    /** a store error: a busy record, a full APCu, a record's unusable counter file or refused default folders are told once (not on every request), others each time */
    private function storeError(\Throwable $e): void
    {
        $m = $e->getMessage();
        if ($m === SharedState::BUSY || $m === SharedState::NO_FOLDER || $m === SharedState::APCU_FULL
            || $m === SharedState::COUNTER_BAD || $m === SharedState::COUNTER_FULL) {
            SharedState::tellOnce($this->userOnError ? fn (\Throwable $x) => $this->onError($x) : null, $m, $m === SharedState::NO_FOLDER ? null : $this->store);
            return;
        }
        $this->onError($e);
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
     *   (private, CGNAT, a CDN edge); (c) with proxyHops > 0 and no ipOf, a client taken from X-Forwarded-For that is
     *   itself a shared address. Under (a) "any forwarding header" is proxied(): X-Forwarded-Proto / -Host alone too.
     * - kept in this request only, never written to the shared store (ambiguousSource(), reported once): with
     *   proxyHops 0 and no ipOf, a peer (REMOTE_ADDR) that is private, loopback, link-local, unique-local, CGNAT or a
     *   CDN edge (a proxy we were not told about; every visitor behind it shares one IP, so one decoy touch would block
     *   them all); with proxyHops > 0, a fallback to such a peer.
     * - persisted otherwise. A peer that is not a trusted proxy is judged by itself, never by headers: a public peer is
     *   persisted whatever X-Forwarded-For / Forwarded say (a direct attacker adding them must not dodge the block).
     */
    private function persist(callable $change, array $info, $ip, int $budgetNs = SharedState::LOCK_BUDGET_NS, ?callable $refused = null): void
    {
        $st = $this->store;
        $tell = $this->userOnError ? fn (\Throwable $e) => $this->onError($e) : null;
        $no = $this->noCarryOver($info);
        if ($no !== null) {
            // no carry-over at all, not even in this process: neither the caller-chosen getClientIp() nor the
            // proxy's own address may hold a block (the answer to this request is unchanged)
            SharedState::tellOnce($tell, $no, $st);
            return;
        }
        if ($this->store === null) {
            $change();
            return;
        }
        $skip = $this->ambiguousSource($info);
        if ($skip !== null) {
            SharedState::tellOnce($tell, $skip, $st);
            $change();
            return;
        }
        if ($this->ipOf === null && $this->proxyHops <= 0 && $this->proxyTrust($info) !== 'explicit') {
            if (self::clientAddressHeader($info)) {
                SharedState::tellOnce($tell, self::MSG_FORWARDED, $st); // persisted all the same (see above)
            }
            if (array_key_exists('peer', $info) && $this->srcKey($info['ip'] ?? null) !== $this->srcKey($info['peer'])) {
                SharedState::tellOnce($tell, self::MSG_PEER_DIFFERS, $st);
            }
        }
        if ($refused !== null && $refused()) {
            // refused at a cap on the tables this request already read: no lock, no rewrite (told once by $refused)
            return;
        }
        $rid = $this->recordFor($ip);
        if ($rid === null || $this->store === null) {
            $change();
            return;
        }
        $ran = false;
        try {
            $this->store->update($rid, function (?array $cur) use ($change, &$ran): ?array {
                $this->import($cur);
                $ran = true;
                // a change that altered nothing (refused at a cap once the record was locked) rewrites nothing
                return $change() === false ? null : $this->export();
            }, $budgetNs);
        } catch (\Throwable $e) {
            if (in_array($e->getMessage(), [SharedState::BUSY, SharedState::APCU_FULL, SharedState::COUNTER_BAD, SharedState::COUNTER_FULL], true)) {
                $this->storeError($e); // the store stays on: only this change is kept in this request alone (told once)
            } else {
                $this->storeFailed($e);
            }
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

    /**
     * true when a proxy is in front (or a caller poses as one): any X-Forwarded-* header (X-Forwarded-Proto / -Host /
     * -Port alone too), any Forwarded, or a client-address header (clientAddressHeader()). Under catch-all trust this
     * turns carry-over off (noCarryOver()) and is reported once (MSG_CATCH_ALL).
     */
    public static function proxied(array $info): bool
    {
        foreach ((array) ($info['headers'] ?? []) as $h => $_) {
            $h = Js::lower((string) $h);
            if ($h === 'forwarded' || strncmp($h, 'x-forwarded-', 12) === 0 || in_array($h, self::FORWARDING, true)) {
                return true;
            }
        }
        return false;
    }

    /** true when the request carries a client-address header: X-Forwarded-For, X-Real-IP or another one in
     * self::FORWARDING, or Forwarded with a for= parameter (never X-Forwarded-Proto / -Host / -Port alone).
     * Only words a report (MSG_FORWARDED); proxied() decides carry-over. */
    public static function clientAddressHeader(array $info): bool
    {
        foreach ((array) ($info['headers'] ?? []) as $h => $v) {
            $h = Js::lower((string) $h);
            if (in_array($h, self::FORWARDING, true)) {
                return true;
            }
            if ($h === 'forwarded') {
                foreach ((array) $v as $one) {
                    // a for= parameter anywhere in the list (RFC 7239: case-insensitive names, ; and , separators)
                    if (is_string($one) && preg_match('/(?:^|[;,])\s*for\s*=/i', $one)) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    /** tell onError once per process, and once per 24 h across requests with a store (FPM / php -S); nothing without onError */
    public function reportOnce(string $msg): void
    {
        SharedState::tellOnce($this->userOnError ? fn (\Throwable $e) => $this->onError($e) : null, $msg, $this->store);
    }

    /** true when getClientIp() is not the peer itself (normalised) */
    private static function clientDiffers(array $info): bool
    {
        return self::sourceKeys($info['ip'] ?? null) !== self::sourceKeys($info['peer'] ?? null);
    }

    /**
     * the reason a table change is dropped entirely (store and memory), else null: catch-all trusted proxies with a
     * getClientIp() other than the peer or any forwarding header (any caller could have chosen it, and the peer may be
     * a proxy shared by all), an explicitly trusted proxy that forwarded no client (its own address stands for every
     * visitor) or whose resolved client is a shared address (a CDN edge or private hop it was not told to trust), or
     * with proxyHops > 0 a client taken from X-Forwarded-For that is itself a shared address (FIX-LIST item 20: dropped
     * from memory too, so a long-lived guard without a store does not block everyone on that hop either).
     */
    private function noCarryOver(array $info): ?string
    {
        if ($this->ipOf === null && $this->proxyHops > 0 && ($info['ipSource'] ?? null) === 'xff'
            && self::sharedAddress($info['ip'] ?? null)) {
            // the proxyHops-th X-Forwarded-For entry is itself a shared hop (a CDN edge, CGNAT or private proxy in
            // front of the one you counted): every visitor on it would share the block
            return self::MSG_XFF_SHARED;
        }
        $t = $this->proxyTrust($info);
        if ($t === 'catchAll' && (self::clientDiffers($info) || self::proxied($info))) {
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
            // a shared client from X-Forwarded-For is dropped entirely by noCarryOver()
            $src = $info['ipSource'] ?? null;
            return $src === 'peer' && self::sharedAddress($info['ip'] ?? null) ? self::MSG_FEW_HOPS : null;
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
     * An IPv6 address is judged in its full hex spelling: PHP's IPv6 parser (fixup_ip in ext/filter, every version)
     * rewrites the first 96 bits of ANY address written with a dotted IPv4 tail to ::ffff:, which 8.3+ call reserved
     * and 8.2 does not, so "2a01:600::90.90.90.90" and "2a01:600::5a5a:5a5a" answered differently by PHP build; in hex
     * the dotted tail never reaches filter_var. Ranges PHP 8.2's FILTER_FLAG_NO_RES_RANGE calls reserved and 8.3+ do
     * not are pinned as shared: the documentation prefix 2001:db8::/32, ORCHID 2001:10::/28, 5f::/16 and 3ff3::/16
     * (unallocated, never routed). So is ::/96 (deprecated IPv4-compatible, never routed). With these the answer is
     * the same on PHP 8.2 and 8.3+ (0.1.9 item 20 and REVIEW-XD-PR77; ext/filter source read for 8.2, 8.3 and 8.5).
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
            } else {
                $b6 = inet_pton($ip);
                if ($b6 === false || strlen($b6) !== 16) {
                    return true;
                }
                $ip = implode(':', str_split(bin2hex($b6), 4)); // full hex: no dotted tail for PHP's parser to rewrite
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
        if (strlen($bin) === 16 && strncmp($bin, "\x20\x01", 2) === 0
            && (($bin[2] === "\x0d" && $bin[3] === "\xb8") || ($bin[2] === "\x00" && (ord($bin[3]) & 0xF0) === 0x10))) {
            return true; // 2001:db8::/32 (documentation) and 2001:10::/28 (ORCHID): reserved on PHP 8.2 only, pinned
        }
        if (strlen($bin) === 16 && strncmp($bin, str_repeat("\0", 12), 12) === 0) {
            return true; // ::/96, deprecated IPv4-compatible, never routed
        }
        if (strlen($bin) === 16 && (strncmp($bin, "\x00\x5f", 2) === 0 || strncmp($bin, "\x3f\xf3", 2) === 0)) {
            return true; // 5f::/16 and 3ff3::/16: unallocated; reserved on PHP 8.2 only, pinned
        }
        $idx = self::$edgeIndex ??= self::buildEdgeIndex();
        $fam = strlen($bin) === 4 ? 4 : 6;
        foreach ($idx[$fam][$fam === 4 ? $bin[0] : substr($bin, 0, 2)] ?? [] as [$n, $bits]) {
            $full = intdiv($bits, 8);
            $rem = $bits % 8;
            if (substr($bin, 0, $full) === substr($n, 0, $full)
                && ($rem === 0 || ((ord($bin[$full]) ^ ord($n[$full])) & (0xFF << (8 - $rem)) & 0xFF) === 0)) {
                return true; // a CDN edge: every visitor on that edge arrives from it
            }
        }
        return false;
    }

    /** EDGE_V4 / EDGE_V6 indexed by the first byte (IPv4) or two bytes (IPv6) every address in the range shares */
    private static function buildEdgeIndex(): array
    {
        $idx = [4 => [], 6 => []];
        foreach ([4 => self::EDGE_V4, 6 => self::EDGE_V6] as $fam => $list) {
            $kb = $fam === 4 ? 1 : 2;
            foreach ($list as $cidr) {
                [$net, $bits] = explode('/', $cidr);
                $n = (string) inet_pton($net);
                $bits = (int) $bits;
                // every value of the index bytes the range covers (a /13 covers one first byte; a /29 IPv6 covers 8)
                $fixed = min($bits, $kb * 8);
                $first = substr($n, 0, $kb);
                $span = 1 << ($kb * 8 - $fixed);
                $base = $kb === 1 ? ord($first) : (ord($first[0]) << 8 | ord($first[1]));
                $base &= ~($span - 1);
                for ($i = 0; $i < $span; $i++) {
                    $v = $base + $i;
                    $idx[$fam][$kb === 1 ? chr($v) : chr($v >> 8) . chr($v & 255)][] = [$n, $bits];
                }
            }
        }
        return $idx;
    }

    private function import(?array $t): void
    {
        $num = static fn ($v) => (is_int($v) || is_float($v)) && is_finite((float) $v);
        $nets = static fn ($n) => is_array($n) && count($n) === 2 && is_string($n[0] ?? null) && is_string($n[1] ?? null);
        $this->blocked = [];
        $this->bnet = [];
        $this->bnets = [];
        $this->holds = [];
        $this->hnet = [];
        $this->counts = [];
        $this->nets = [];
        $this->heap = new \SplMinHeap();
        // an 'o' field (the removed record overflow bucket of FIX-LIST item 25, superseded by item 27) is ignored
        foreach ((array) ($t['b'] ?? []) as $k => $e) {
            if (is_array($e) && count($e) === 3 && $num($e[0] ?? null) && $nets([$e[1] ?? null, $e[2] ?? null])) {
                $this->setBlock((string) $k, (float) $e[0], $e[1], $e[2]);
            }
        }
        foreach ((array) ($t['h'] ?? []) as $k => $e) {
            // [end, net1, net2]; a bare end (an older record) is a hold with no networks
            if (is_array($e) && count($e) === 3 && $num($e[0] ?? null) && $nets([$e[1] ?? null, $e[2] ?? null])) {
                $this->holds[(string) $k] = (float) $e[0];
                $this->hnet[(string) $k] = [$e[1], $e[2]];
            } elseif ($num($e)) {
                $this->holds[(string) $k] = (float) $e;
            }
        }
        foreach ((array) ($t['c'] ?? []) as $k => $w) {
            if (is_array($w) && count($w) === 4 && $num($w[0] ?? null) && $num($w[1] ?? null) && $num($w[2] ?? null)
                && $nets($w[3] ?? null)) {
                $k = (string) $k;
                $this->counts[$k] = [(float) $w[0], (float) $w[1], (float) $w[2], [$w[3][0], $w[3][1]]];
                foreach ($this->counts[$k][3] as $p) {
                    $this->nets[$p][$k] = true;
                }
            }
        }
    }

    /**
     * the record's tables to store: expired entries dropped. Live blocks and holds are written as they are, never
     * trimmed: the caps are kept when an entry is added (blockIp(), noteMatch(): a new block or hold at a cap is not
     * added), so nothing live is ever evicted here. Repeat-match windows are counts (FIX-LIST item 24): noteMatch()
     * makes room by crowdedVictim() (the most crowded network, threshold windows counted; inside it the oldest window
     * below the threshold, else the threshold window closest to expiry), and this trim ranks by the same rule.
     * No record- or network-wide overflow bucket is written (FIX-LIST item 27): an old 'o' field goes on the next write.
     */
    private function export(): array
    {
        $t = $this->now();
        $max = SharedState::RECORD_CAP;
        $b = [];
        foreach ($this->blocked as $k => $u) {
            if ($u > $t) {
                $b[$k] = [$u, $this->bnet[$k][0] ?? '', $this->bnet[$k][1] ?? ''];
            }
        }
        $h = [];
        foreach ($this->holds as $k => $u) {
            if ($u > $t) {
                $h[$k] = [$u, $this->hnet[$k][0] ?? '', $this->hnet[$k][1] ?? ''];
            }
        }
        $c = $this->counts;
        if ($this->rl) {
            $span = 2 * $this->rl['perMs'];
            $c = array_filter($c, static fn ($w) => $t - $w[0] < $span);
        }
        $byFam = [];
        foreach ($c as $k => $w) {
            $byFam[self::fam($w[3][1])][$k] = $w;
        }
        $over = count($c) > $max;
        foreach ($byFam as $f => $ws) {
            $over = $over || ($f !== '' && count($ws) > SharedState::FAMILY_CAP);
        }
        if ($over) { // only past a cap: rank every window (noteMatch() normally keeps the caps, so this is rare)
            $keep = [];
            foreach ($byFam as $f => $ws) {
                $cm = [];
                foreach ($ws as $k => $w) {
                    $cm[$k] = $this->rl ? self::windowEntry($w, $t, $this->rl) : [(float) $w[0], $w[3][0], $w[3][1], 0.0];
                }
                $keep += $f === '' ? $cm : self::trimCrowded($cm, SharedState::FAMILY_CAP); // each family to its half
            }
            $c = array_intersect_key($c, self::trimCrowded($keep, $max));
        }
        // 'x': seconds the stored tables must live (APCu TTL): the latest block / hold end and repeat-match window end
        $end = $t;
        foreach ($b as $e) {
            $end = max($end, (float) $e[0]);
        }
        foreach ($h as $e) {
            $end = max($end, (float) $e[0]);
        }
        if ($this->rl) {
            foreach ($c as $w) {
                $end = max($end, (float) $w[0] + 2 * $this->rl['perMs']);
            }
        }
        return ['b' => $b, 'h' => $h, 'c' => $c, 'x' => (int) ceil(($end - $t) / 1000)];
    }

    /** $e: key => windowEntry(); drop by crowdedVictim() (the same rule as noteMatch()) down to $cap */
    private static function trimCrowded(array $e, int $cap): array
    {
        while (count($e) > $cap) {
            unset($e[self::crowdedVictim($e)]);
        }
        return $e;
    }

    /**
     * a repeat-match window as crowdedVictim() ranks it: [start, net1, net2, wait], wait > 0 while the window is at the
     * threshold (it answers 429: windowWait(), as limitedFor()) and the ms until it falls below it
     */
    private static function windowEntry(array $w, float $t, array $rl): array
    {
        return [(float) $w[0], $w[3][0], $w[3][1], self::windowWait($w, $t, $rl)];
    }

    /**
     * $e: key => windowEntry(); the window to drop (0.1.9 items 13 + 15, the REVIEW-XD-PR72 design note): with $crowd,
     * from the most crowded net1, then net2, over ALL the windows (threshold ones counted); inside that network (or, without
     * $crowd, inside $e: one network's own windows) its oldest window below the threshold, else its threshold window
     * closest to expiry
     */
    private static function crowdedVictim(array $e, bool $crowd = true): string
    {
        $n1 = [];
        $n2 = [];
        $old2 = [];
        foreach ($e as $x) {
            $n1[$x[1]] = ($n1[$x[1]] ?? 0) + 1;
            $n2[$x[2]] = ($n2[$x[2]] ?? 0) + 1;
            $old2[$x[2]] = min($old2[$x[2]] ?? INF, $x[0]);
        }
        $worst = null;
        $wk = null;
        foreach ($e as $k => $x) {
            $below = $x[3] > 0 ? 0 : 1;
            // the NETWORK is chosen first (most crowded, ties broken by that network's oldest window, as 0.1.7 drops the
            // oldest); below-threshold first and closest-to-expiry apply only inside it (XDREVIEW4 MEDIUM: with every
            // network at one window, the below flag must not pick across networks)
            $score = [$crowd ? $n1[$x[1]] : 0, $crowd ? $n2[$x[2]] : 0, $crowd ? -$old2[$x[2]] : 0, $below, $below ? -$x[0] : -$x[3]];
            if ($worst === null || $score > $worst) {
                $worst = $score;
                $wk = $k;
            }
        }
        return (string) $wk;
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
        return !$this->allowBlock ? 'observe' : ($this->consoleMode ?? $this->localMode);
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
                $this->unblock((string) $key);
                return true;
            }
            return false;
        }
        return false;
    }

    private function setBlock(string $k, float $until, string $n1, string $n2): void
    {
        if (!isset($this->bnet[$k])) {
            $this->bnet[$k] = [$n1, $n2];
            $this->bnets[$n1][$k] = true;
            $this->bnets[$n2][$k] = true;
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

    private function unblock(string $k): void
    {
        unset($this->blocked[$k]);
        foreach ($this->bnet[$k] ?? [] as $n) {
            unset($this->bnets[$n][$k]);
            if (empty($this->bnets[$n])) {
                unset($this->bnets[$n]);
            }
        }
        unset($this->bnet[$k]);
    }

    /** the live block keys of network $n (expired ones dropped) */
    private function liveIn(string $n, float $t): array
    {
        foreach ($this->bnets[$n] ?? [] as $k => $_) {
            if (($this->blocked[$k] ?? 0) <= $t) {
                $this->unblock((string) $k);
            }
        }
        return $this->bnets[$n] ?? [];
    }

    /** true when $ip is already blocked until $until or later: a block would change nothing */
    private function blockCovered($ip, float $until): bool
    {
        $k = $this->srcKeys($ip);
        return $k !== null && ($this->blocked[$k[0]] ?? 0) >= $until;
    }

    /**
     * the shared store's per-network share of a family's half of a record (XD-REVIEW2 finding 1): a /24 or /48 1/16 of
     * it, a /16 or /32 1/8, and never more than guard.js's own net cap
     */
    private static function netShare(int $i): int
    {
        return min($i === 1 ? SharedState::NET_SHARE : SharedState::WIDE_SHARE,
            (int) Rules::$SPEC['guard'][$i === 1 ? 'netCap' : 'wideCap']);
    }

    /** a stored network key's address family: '4.' / '6.' (srcKeys() tags it), '' for an untagged older key */
    private static function fam(?string $n): string
    {
        $f = substr((string) $n, 0, 2);
        return $f === '4.' || $f === '6.' ? $f : '';
    }

    /** a family's half and the whole record: true while both have room ($fam and $all counted by the caller) */
    private static function familyRoom(string $f, int $fam, int $all): bool
    {
        return $all < SharedState::RECORD_CAP && ($f === '' || $fam < SharedState::FAMILY_CAP);
    }

    /**
     * whether the small network shares apply to a new block or hold (0.1.8 item 6): only once its family's half holds
     * SHARE_FROM (3/4) live entries; below that a network may use free slots. A key with no family keeps them always.
     */
    private static function sharesApply(string $f, int $fam): bool
    {
        return $f === '' || $fam >= SharedState::SHARE_FROM;
    }

    /** a store cap was reached: the new entry is not carried over (told once; existing entries stay) */
    private function capReached(): void
    {
        $this->reportOnce(SharedState::CAP);
    }

    /**
     * the shared store's block caps (FIX-LIST item 22, split by family per XD-REVIEW2 finding 1): a NEW block is refused
     * when the record holds RECORD_CAP live blocks, its family's half FAMILY_CAP, or, once that half holds SHARE_FROM
     * (3/4; 0.1.8 item 6), its network (/24 or /48, /16 or /32) already holds its share; below 3/4, when its wide network
     * is at its share and the half's WIDE_EXCESS is used up (0.1.8 item 12); nothing live is evicted and no network is
     * blocked as a whole. Extending a live block is always allowed. Long-lived servers (no store) keep guard.js
     * behaviour (never capped here).
     */
    private function blockCapped(array $keys, float $t): bool
    {
        [$k, $n1, $n2] = $keys;
        if ($this->store === null || ($this->blocked[$k] ?? 0) > $t) {
            return false;
        }
        $f = self::fam($n2);
        $live = 0;
        $same = 0;
        $wide = [];
        foreach ($this->blocked as $x => $u) {
            if ($u > $t) {
                $live++;
                $w = $this->bnet[$x][1] ?? '';
                if ($f !== '' && self::fam($w) === $f) {
                    $same++;
                    $wide[$w] = ($wide[$w] ?? 0) + 1;
                }
            }
        }
        if (!self::familyRoom($f, $same, $live)) {
            return true;
        }
        if (self::sharesApply($f, $same)) {
            return count($this->liveIn($n1, $t)) >= self::netShare(1) || count($this->liveIn($n2, $t)) >= self::netShare(2);
        }
        return !self::excessRoom($wide, $n2);
    }

    /**
     * below 3/4 of a family's half (0.1.8 item 12): a wide network under its share has room; one at or past it only
     * while the half's wide networks together hold fewer than WIDE_EXCESS past their shares ($wide: wide net => live)
     */
    private static function excessRoom(array $wide, string $n2): bool
    {
        $share = self::netShare(2);
        if (($wide[$n2] ?? 0) < $share) {
            return true;
        }
        $over = 0;
        foreach ($wide as $c) {
            $over += max(0, $c - $share);
        }
        return $over < SharedState::WIDE_EXCESS;
    }

    /** a decoy block this request's tables already refuse at a cap: told once, and persist() takes no lock */
    private function decoyCapped($ip): bool
    {
        $keys = $this->store !== null ? $this->srcKeys($ip) : null;
        if (!$keys || !$this->blockCapped($keys, $this->now())) {
            return false;
        }
        $this->capReached();
        return true;
    }

    /** add or extend a block; false when nothing changed (already covered, refused at a cap, no room) */
    private function blockIp($ip, float $ms): bool
    {
        $keys = $this->srcKeys($ip);
        if (!$keys || $ms <= 0) {
            return false;
        }
        [$k, $n1, $n2] = $keys;
        $t = $this->now();
        $until = $t + $ms;
        if (($this->blocked[$k] ?? 0) >= $until) {
            return false;
        }
        if ($this->blockCapped($keys, $t)) {
            $this->capReached();
            return false;
        }
        if (!$this->blockRoom($k, $until)) {
            $this->onError(new \RuntimeException('live guard: block table full of longer blocks; block not added'));
            return false;
        }
        $this->setBlock($k, $until, $n1, $n2);
        return true;
    }

    /** blocked: the source itself (its address key: the IPv4 /32, the IPv6 /64), never a whole network */
    public function isBlocked($ip): bool
    {
        $k = $this->srcKey($ip);
        if ($k === null) {
            return false;
        }
        if (isset($this->consoleBlocks[$k])) {
            if ($this->consoleBlocks[$k][0] > $this->now()) {
                return true;
            }
            unset($this->consoleBlocks[$k]);
        }
        if (!isset($this->blocked[$k])) {
            return false;
        }
        if ($this->blocked[$k] <= $this->now()) {
            $this->unblock($k);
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

    /** count a rule match; false when nothing changed (no rate limit, no source, already held) */
    private function noteMatch($ip): bool
    {
        $keys = $this->srcKeys($ip);
        $rl = $this->rl;
        if (!$rl || !$keys) {
            return false;
        }
        $t = $this->now();
        $k = $keys[0];
        $this->purgeHolds($t);
        if (isset($this->holds[$k])) {
            if ($this->holds[$k] > $t) {
                return false;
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
        } elseif ($this->store !== null) {
            // the shared store (FIX-LIST item 24; 0.1.9 items 13 + 15, the REVIEW-XD-PR72 design note): repeat-match
            // windows are counts, not blocks, so a full table makes room and the NEW source is always counted, inside
            // its networks' shares (never one past). A network at its share churns its OWN window: its oldest below the
            // threshold, else its threshold window closest to expiry. A full family half then drops from that family's
            // MOST CROWDED network, threshold windows counted, the same way inside it: a less crowded network's window
            // never goes while a more crowded one exists (never a block or a hold)
            foreach ($this->counts as $x => $cw) {
                if ($t - $cw[0] >= 2 * $rl['perMs']) {
                    $this->uncount((string) $x);
                }
            }
            $e = [];
            foreach ($this->counts as $x => $cw) {
                $e[$x] = self::windowEntry($cw, $t, $rl);
            }
            foreach ([1, 2] as $i) {
                $own = array_intersect_key($e, $this->nets[$keys[$i]] ?? []);
                while (count($own) >= self::netShare($i)) {
                    $x = self::crowdedVictim($own, false);
                    unset($own[$x], $e[$x]);
                    $this->uncount($x);
                }
            }
            // a full family half drops from that family only (an IPv6 count flood never evicts an IPv4 window)
            $f = self::fam($keys[2]);
            $cm = [];
            foreach ($e as $x => $w) {
                if ($f === '' || self::fam($w[2]) === $f) {
                    $cm[$x] = $w;
                }
            }
            if ($f !== '' && count($cm) >= SharedState::FAMILY_CAP) {
                $this->uncount(self::crowdedVictim($cm));
            } elseif (count($this->counts) >= SharedState::RECORD_CAP) { // only with untagged older windows
                $this->uncount(self::crowdedVictim($e));
            }
            $w = [$t, 0, 0, [$keys[1], $keys[2]]];
            $this->counts[$k] = $w;
            foreach ($w[3] as $p) {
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
                    return true;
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
            if ($this->store !== null && !$this->holdRoom($keys, $t)) {
                // the new hold is not carried over (FIX-LIST item 22) and the source KEEPS its own repeat-match window
                // (FIX-LIST item 27: no uncount, no record- or network-wide bucket): limitedFor() answers 429 to this
                // source only, while its own window is at the threshold
                $this->capReached();
                return true;
            }
            $this->uncount($k);
            unset($this->holds[$k]);
            $this->holds[$k] = $t + $rl['holdMs'];
            if ($this->store !== null) {
                $this->hnet[$k] = [$keys[1], $keys[2]]; // store only: rebuilt from the record on every import
            }
        }
        return true;
    }

    /**
     * the shared store's hold caps: fewer than RECORD_CAP live holds in the record, fewer than FAMILY_CAP in its family's
     * half, and, once that half holds SHARE_FROM (3/4; 0.1.8 item 6), its networks below their share; below 3/4 its wide
     * network under its share or the half's excess allowance not used up (0.1.8 item 12)
     */
    private function holdRoom(array $keys, float $t): bool
    {
        $f = self::fam($keys[2]);
        $all = 0;
        $same = 0;
        $in = [1 => 0, 2 => 0];
        $wide = [];
        foreach ($this->holds as $x => $u) {
            if ($u <= $t) {
                continue;
            }
            $all++;
            $n = $this->hnet[$x] ?? null;
            if ($n !== null) {
                if ($f !== '' && self::fam($n[1]) === $f) {
                    $same++;
                    $wide[$n[1]] = ($wide[$n[1]] ?? 0) + 1;
                }
                $in[1] += $n[0] === $keys[1] ? 1 : 0;
                $in[2] += $n[1] === $keys[2] ? 1 : 0;
            }
        }
        if (!self::familyRoom($f, $same, $all)) {
            return false;
        }
        return self::sharesApply($f, $same)
            ? $in[1] < self::netShare(1) && $in[2] < self::netShare(2)
            : self::excessRoom($wide, $keys[2]);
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
        if ($this->store !== null) {
            // FIX-LIST item 27: only a source with its OWN evidence is limited: a hold refused at a cap kept its
            // repeat-match window, so it gets 429 while that window is at the threshold. No record- or network-wide
            // bucket: a full table never limits an unrelated source. Read only: no lock, no write.
            return isset($this->counts[$k]) ? self::windowWait($this->counts[$k], $t, $rl) : 0;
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

    /**
     * ms until a repeat-match window [start, previous, current] estimates below the threshold (0 if it already does), on
     * noteMatch()'s sliding-window estimate previous * (1 - elapsed / perMs) + current, with no further matches
     */
    private static function windowWait(array $w, float $t, array $rl): float
    {
        $per = $rl['perMs'];
        $m = $rl['matches'];
        [$s, $p, $c] = [(float) $w[0], (float) $w[1], (float) $w[2]];
        $d = $t - $s;
        if ($d >= 2 * $per) {
            return 0;
        }
        if ($d >= $per) { // rolled once: the current count becomes the previous one
            [$s, $p, $c] = [$s + $per, $c, 0.0];
            $d -= $per;
        }
        if ($p * min(1, max(0, 1 - $d / $per)) + $c < $m) {
            return 0;
        }
        if ($c < $m) { // the previous count decays below the threshold inside this window
            $end = $s + $per * (1 - ($m - $c) / $p);
        } else { // only after the roll, as the current count (now previous) decays
            $end = $s + $per + $per * (1 - $m / $c);
        }
        return max(1.0, ceil($end - $t) + 1);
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
        // as guard.js emitTripTasks: a hit reaches the reporter too (rule response.tripwire, never a marker or body)
        if ($reason === null && ($action === 'blocked' || $action === 'observed')) {
            $this->report('response.tripwire', $action, $info);
        }
    }

    /** the closed canary location list (DecoyGuard::CANARY_LOCATIONS; this file keeps its own copy) */
    public const CANARY_LOCATIONS_GUARD = ['env_file', 'client_bundle', 'html_comment', 'api_response', 'db_row', 'log_line', 'config_repo', 'ci_secret'];

    /** decoyLocation on a decoy_hit event: only for a canary, and only a value on this file's own list (no free text) */
    private static function withLocation(array $e, array $hit): array
    {
        $loc = $hit['location'] ?? null;
        if (($hit['kind'] ?? null) === 'canary' && is_string($loc) && in_array($loc, self::CANARY_LOCATIONS_GUARD, true)) {
            $e['decoyLocation'] = $loc;
        }
        return $e;
    }

    /** one event array with exactly the minimal, PII-light fields (the same keys as guard.js / the other ports). */
    private function ev(string $type, string $action, array $info, ?string $ruleId = null, ?string $ref = null, ?string $decoyKind = null): array
    {
        [$method, $path, $ua] = $this->evRequest($info);
        $t = static fn ($v) => is_string($v) ? self::evText($v) : $v;
        $e = ['type' => $type, 'action' => $action, 'ruleId' => $ruleId, 'ref' => $ref];
        if ($decoyKind !== null) {
            $e['decoyKind'] = $decoyKind; // "route" | "canary" | "honey", decoy hits only (guard.js key order)
        }
        $e += ['method' => $t($method), 'path' => $t($path), 'ip' => $t($info['ip'] ?? null), 'asn' => $t($info['asn'] ?? null),
            'country' => $t($info['country'] ?? null), 'userAgent' => $t($ua), 'timestamp' => $this->evNow()];
        // a path parameter in the RAW target (';jsessionid=', '%3Btoken='): add reportPath, cut from the raw target as the
        // reporter gets it, so Avad::toAvad never exports the decoded `path` (which keeps it); absent otherwise
        $url = $info['url'] ?? null;
        $decoded = ($info['urlDecoded'] ?? null) === true;
        if (Slam::hasPathParam($url, $decoded)) {
            $e['reportPath'] = Slam::reportPath($url, $decoded);
        }
        // AUTO-SEC-W13M 22: never on a response event (it carries only the verified identity its action used, set by
        // responseEvent: identity_quarantine's token; evict, rotate and isolate none), never on response_tripwire
        if ($this->eventIdentity !== null && $type !== 'response_tripwire' && $type !== 'response') {
            $id = $this->identityForEvent($info);
            if ($id !== null) {
                $e['identity'] = $id;
            }
        }
        return $e;
    }

    /** eventIdentity(info) when it returns a well-formed keyed identity, else null (onError told once). A non-array
     *  answer (a Generator, a Fiber, a promise object) is dropped as it is: never iterated, resumed or awaited. */
    private function identityForEvent(array $info): ?array
    {
        try {
            $r = ($this->eventIdentity)($info);
        } catch (\Throwable $e) {
            $this->onError($e);
            return null;
        }
        if ($r === null) {
            return null;
        }
        $h = is_array($r) ? ($r['hash'] ?? null) : null;
        $ok = is_array($r) && is_string($r['kind'] ?? null) && $r['kind'] !== '' && is_string($r['hash_key_id'] ?? null)
            && $r['hash_key_id'] !== '' && is_string($h) && preg_match('/\A[0-9a-f]{64}\z/', $h) === 1;
        if (!$ok) {
            $this->onError(new \RuntimeException(is_object($r)
                ? 'xdefend: eventIdentity returned an object (a Generator, Fiber or promise is never run or awaited); it must return [kind, hash, hash_key_id] synchronously; no identity on this event'
                : 'xdefend: eventIdentity must return [kind, hash, hash_key_id] with hash = 64 lower-case hex (a keyed HMAC-SHA-256); no identity on this event'));
            return null;
        }
        return ['kind' => $r['kind'], 'hash' => $h, 'hash_key_id' => $r['hash_key_id']];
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
            'eventIdentity' => $this->eventIdentity !== null ? '[callable]' : null,
            'denyList' => $this->denySet !== null ? count($this->denySet) . ' token(s)' : null];
    }

    // ---- the console side (guard.js applyConsole / slam / trapEvent; the Go, Rust and Ruby ports) -----------------
    // Still NO network code: a Reporter (XDefend\Console\Reporter from xtarwall/xdefend-console) gets each rule match
    // and hands a VERIFIED console answer back through the Sink; the guard bounds every field again here.

    private function setupConsole($reporter, $trap): void
    {
        $this->slamOn = is_array($trap) && ($trap['slam'] ?? null) === true;
        $cs = is_array($trap) ? ($trap['caseSensitivePaths'] ?? $trap['case_sensitive_paths'] ?? null) : null;
        $this->slamCase = $cs === true;
        if ($reporter === null) {
            return;
        }
        if (!$reporter instanceof Reporter) {
            throw new \InvalidArgumentException('xdefend: reporter must implement XDefend\Reporter (XDefend\Console\Reporter from xtarwall/xdefend-console)');
        }
        try {
            $reporter->attach(new Sink(function ($answer): void {
                try {
                    $this->applyConsole($answer);
                } catch (\Throwable $e) {
                    $this->onError(new \RuntimeException('live guard: applying a console answer: ' . $e->getMessage()));
                }
            }, function (\Throwable $e): void {
                $this->onError($e);
            }));
        } catch (\Throwable $e) {
            throw new \InvalidArgumentException('live guard: ' . $e->getMessage());
        }
        $this->reporter = $reporter;
        if ($this->store === null && in_array(PHP_SAPI, Contain::MULTI_PROCESS_SAPIS, true)) {
            $this->reportOnce(self::MSG_CONSOLE_PER_REQUEST);
        }
        $this->loadConsole();
    }

    public const MSG_CONSOLE_PER_REQUEST = 'xdefend: a console reporter without the shared store under PHP-FPM / mod_php / CGI (the guard is built afresh per request): console answers (mode, toggles, blocks, slams) hold for the request that pulled them only; set sharedState (APCu or a folder) so every request sees them';
    private const CONSOLE_RECORD = 'console';

    /** the console state the last verified answer left in the shared store (another request's pull), if any */
    private function loadConsole(): void
    {
        if ($this->store === null) {
            return;
        }
        try {
            $t = $this->store->read(self::CONSOLE_RECORD);
        } catch (\Throwable $e) {
            $this->storeError($e);
            return;
        }
        $c = is_array($t['c'] ?? null) ? $t['c'] : null;
        if ($c === null) {
            return;
        }
        $m = $c['mode'] ?? null;
        $this->consoleMode = ($m === 'observe' || $m === 'block') ? $m : null;
        $off = [];
        foreach ((array) ($c['off'] ?? []) as $x) {
            if (is_string($x) && in_array($x, Rules::$C['consoleToggles'], true)) {
                $off[$x] = true;
            }
        }
        $this->consoleOff = $off;
        $slams = [];
        foreach (array_slice((array) ($c['slams'] ?? []), 0, Slam::MAX) as $s) {
            // stored entries were bounded when applied; re-derived here so a stored file can never widen a slam
            if (!is_array($s) || !is_string($s['id'] ?? null) || !is_string($s['method'] ?? null) || !is_numeric($s['until'] ?? null)) {
                continue;
            }
            // path and folds re-derived from the RAW answer path (AUTO-SEC-XD039 item 5: the stored canonical path run
            // through slamPath() again would be decoded twice: %25xx, %3F, %23 change meaning); no raw = entry skipped
            $raw = $s['raw'] ?? null;
            $path = is_string($raw) ? Slam::slamPath($raw, $this->slamCase) : null;
            $rule = isset($s['ruleId']) && in_array($s['ruleId'], Rules::$IDS, true) ? $s['ruleId'] : null;
            if (($path === null && $rule === null) || ($raw !== null && $path === null) || preg_match('/^[A-Z]{3,7}$/D', $s['method']) !== 1) {
                continue;
            }
            $slams[] = ['id' => $s['id'], 'path' => $path, 'raw' => $path !== null ? $raw : null, 'method' => $s['method'], 'ruleId' => $rule,
                'until' => (float) $s['until'], 'folds' => $path !== null ? Slam::folds((string) Slam::slamPath($raw, true), $this->slamCase) : null];
            $this->slamSeen[$s['id']] = true; // never a second rule_slammed for a slam another request announced
        }
        $this->slams = $slams;
        $t = $this->now();
        $blocks = [];
        foreach ((array) ($c['blk'] ?? []) as $k => $e) {
            if (is_array($e) && count($e) === 3 && is_numeric($e[0] ?? null) && (float) $e[0] > $t
                && (float) $e[0] <= $t + 86400000 && is_string($e[1] ?? null) && is_string($e[2] ?? null) && count($blocks) < self::CONSOLE_BLOCKS) {
                $blocks[(string) $k] = [(float) $e[0], $e[1], $e[2]];
            }
        }
        $this->consoleBlocks = $blocks;
    }

    /** the console state after a verified answer, for every later request (one locked record in the shared store) */
    /**
     * $carried: the fields the applied answer carried (mode / off / slams / blk). Merged INSIDE the locked update with
     * what the record holds now (AUTO-SEC-XD039 item 6: two workers applying answers to different fields both stay). The
     * console reporter calls this apply while it holds its pull record's lock, after re-checking there that each field's
     * stored watermark is still this answer's signed time (W12B-2), so an older answer never overwrites a newer one. Stored with a lifetime ('x', AUTO-SEC-XD039 item 4: APCu would drop a
     * record without one after 60 s), refreshed by every applied answer.
     */
    private function saveConsole(array $carried): void
    {
        if ($this->store === null || !$carried) {
            return;
        }
        $mine = ['mode' => $this->consoleMode, 'off' => array_keys($this->consoleOff),
            'slams' => array_map(static fn ($s) => ['id' => $s['id'], 'raw' => $s['raw'] ?? null, 'method' => $s['method'],
                'ruleId' => $s['ruleId'], 'until' => $s['until']], $this->slams),
            'blk' => $this->consoleBlocks];
        $t = $this->now();
        try {
            $this->store->update(self::CONSOLE_RECORD, static function (?array $cur) use ($mine, $carried, $t): array {
                $c = is_array($cur['c'] ?? null) ? $cur['c'] : [];
                foreach (['mode', 'off', 'slams'] as $f) {
                    if (isset($carried[$f])) {
                        $c[$f] = $mine[$f];
                    }
                }
                if (isset($carried['blk'])) {
                    $b = [];
                    foreach ((array) ($c['blk'] ?? []) as $k => $e) {
                        if (is_array($e) && count($e) === 3 && is_numeric($e[0] ?? null) && (float) $e[0] > $t) {
                            $b[(string) $k] = $e;
                        }
                    }
                    foreach ($mine['blk'] as $k => $e) {
                        if ((float) ($b[$k][0] ?? 0) < $e[0]) {
                            $b[$k] = $e;
                        }
                    }
                    if (count($b) > self::CONSOLE_BLOCKS) {
                        uasort($b, static fn ($x, $y) => $y[0] <=> $x[0]); // keep the longest-running 1,000
                        $b = array_slice($b, 0, self::CONSOLE_BLOCKS, true);
                    }
                    $c['blk'] = $b;
                }
                return ['c' => $c, 'x' => self::CONSOLE_RECORD_LIFE];
            }, SharedState::DECOY_LOCK_BUDGET_NS);
        } catch (\Throwable $e) {
            $this->storeError($e);
        }
    }

    /** seconds the shared `console` record lives without a new answer (the store's longest, 7 days) */
    private const CONSOLE_RECORD_LIFE = 7 * 86400;

    /** local-only: no reporter */
    public function local(): bool
    {
        return $this->reporter === null;
    }

    /** ask the console for its answer (with a reporter; sent off the request path); nothing in local-only mode */
    public function pull(): void
    {
        if ($this->reporter !== null) {
            $this->fire(fn () => $this->reporter->pull());
        }
    }

    /** send what the reporter still holds, at most $seconds; true when nothing is left (local-only: always) */
    public function drain(float $seconds = 5.0): bool
    {
        if ($this->reporter === null) {
            return true;
        }
        $ok = false;
        $this->fire(function () use (&$ok, $seconds): void {
            $ok = $this->reporter->drain($seconds) === true;
        });
        return $ok;
    }

    /** ['on' => trap slam on?, 'slams' => the slams in force now] */
    public function slam(): array
    {
        return ['on' => $this->slamOn, 'slams' => array_map(static fn ($s) => ['id' => $s['id'], 'path' => $s['path'],
            'method' => $s['method'], 'ruleId' => $s['ruleId'], 'until' => $s['until']], $this->activeSlams())];
    }

    /** @return list<string> the rules the org switched off in its console (console toggles only) */
    public function consoleDisabled(): array
    {
        return array_values(array_filter(Rules::$IDS, fn ($id) => isset($this->consoleOff[$id])));
    }

    private static function jsonObject($v): ?array
    {
        if ($v instanceof \stdClass) {
            return get_object_vars($v);
        }
        return is_array($v) && ($v === [] || !array_is_list($v)) ? $v : null;
    }

    private static function jsonList($v): ?array
    {
        return is_array($v) && array_is_list($v) ? $v : null;
    }

    /** a verified answer; only {mode, disable, block, blockSeconds, slam} are read, each bounded again */
    private function applyConsole($answer): void
    {
        $j = self::jsonObject($answer);
        if ($j === null) {
            return;
        }
        $g = Rules::$SPEC['guard'];
        $carried = [];
        $m = $j['mode'] ?? null;
        if ($m === 'observe' || $m === 'block') {
            $this->consoleMode = $m;
            $carried['mode'] = true;
        }
        $dis = self::jsonList($j['disable'] ?? null);
        if ($dis !== null) {
            $carried['off'] = true;
            $off = [];
            foreach ($dis as $x) {
                if (is_string($x) && in_array($x, Rules::$C['consoleToggles'], true)) {
                    $off[$x] = true;
                }
            }
            $this->consoleOff = $off;
        }
        $bl = self::jsonList($j['block'] ?? null);
        if ($bl !== null) {
            $ms = Slam::jsClamp($j['blockSeconds'] ?? null, array_key_exists('blockSeconds', $j), $g['consoleBlockSeconds']) * 1000;
            $carried['blk'] = true;
            foreach (array_slice($bl, 0, self::CONSOLE_BLOCKS) as $ip) {
                if (!is_string($ip)) {
                    continue;
                }
                // only in the console's own table (bounded by CONSOLE_BLOCKS, never by the shared store's decoy-block
                // caps: XD039C H1), carried to later requests through the shared `console` record
                $keys = $this->srcKeys($ip);
                if ($keys && $ms > 0) {
                    $until = $this->now() + $ms;
                    if (!isset($this->consoleBlocks[$keys[0]]) && count($this->consoleBlocks) >= self::CONSOLE_BLOCKS) {
                        // a full table: drop expired entries first, then the soonest-ending one if this block runs longer
                        // (AUTO-SEC-XD039C item 2: expired blocks never crowd out live ones)
                        $t = $this->now();
                        $this->consoleBlocks = array_filter($this->consoleBlocks, static fn ($e) => $e[0] > $t);
                        if (count($this->consoleBlocks) >= self::CONSOLE_BLOCKS) {
                            $soon = null;
                            foreach ($this->consoleBlocks as $k => $e) {
                                if ($soon === null || $e[0] < $this->consoleBlocks[$soon][0]) {
                                    $soon = $k;
                                }
                            }
                            if ($soon !== null && $this->consoleBlocks[$soon][0] < $until) {
                                unset($this->consoleBlocks[$soon]);
                            }
                        }
                    }
                    if (($this->consoleBlocks[$keys[0]][0] ?? 0) < $until
                        && (isset($this->consoleBlocks[$keys[0]]) || count($this->consoleBlocks) < self::CONSOLE_BLOCKS)) {
                        $this->consoleBlocks[$keys[0]] = [(float) $until, $keys[1], $keys[2]];
                    }
                }
            }
        }
        $fresh = [];
        $sl = self::jsonList($j['slam'] ?? null);
        // SLAM: only when the app opted in (trap slam => true) and blocking is allowed; the list replaces the old one
        if ($sl !== null && $this->slamOn && $this->allowBlock) {
            $lst = Slam::parse($sl, $this->now(), $this->slamCase);
            foreach ($lst as $s) {
                if (isset($this->slamSeen[$s['id']])) {
                    continue;
                }
                if (count($this->slamSeen) >= self::SLAM_SEEN_MAX) {
                    $this->slamSeen = [];
                }
                $this->slamSeen[$s['id']] = true;
                $fresh[] = $s;
            }
            $this->slams = $lst;
            $carried['slams'] = true;
        }
        $this->saveConsole($carried);
        foreach ($fresh as $s) {
            $this->slamTrap('rule_slammed', [], $s['path'], $s['id']);
        }
    }

    private function activeSlams(): array
    {
        if (!$this->slamOn || !$this->allowBlock || !$this->slams) {
            return [];
        }
        $t = $this->now();
        return array_values(array_filter($this->slams, static fn ($s) => $s['until'] > $t));
    }

    /** one reporter call: a throw never reaches the request (onError is told) */
    /**
     * with a console reporter (W13C row 79, as guard.js / python guard.py): each decoy touch goes to the decoy guard's
     * report() (its 'reporter': XDefend\Console\DecoyReporter, which only queues; sent at shutdown), a canary hit with
     * the header + scheme that presented it (DecoyGuard::presented); a decoy route hit that also presented a canary is
     * reported as both (the route, then the canary). Local-only mode: nothing is reported. A reporter error reaches
     * onError, never the decoy's answer.
     */
    private function reportDecoy(array $hit, array $info, ?string $ip): void
    {
        if ($this->reporter === null || $this->decoys === null) {
            return;
        }
        try {
            if (is_string($ip) && $ip !== '') {
                $info['ip'] = $ip;
            }
            // the confirmed touch first: a canary check that throws (attacker-controlled credential headers) never
            // suppresses it (python guard.py: the route, then canary_of in its own try)
            $this->reportOne($hit, $info);
            if (($hit['kind'] ?? null) === 'route') {
                $also = null;
                try {
                    $also = $this->decoys->canaryOf($info);
                } catch (\Throwable $e) {
                    $this->onError($e);
                }
                $this->reportOne($also, $info);
            }
        } catch (\Throwable $e) {
            $this->onError($e);
        }
    }

    private function reportOne($h, array $info): void
    {
        if (!is_array($h) || !is_string($h['decoyId'] ?? null)) {
            return;
        }
        $r = DecoyGuard::presented($info, $h);
        $this->fire(fn () => $this->decoys->report($h['decoyId'], $r));
    }

    private function fire(callable $f): void
    {
        try {
            $f();
        } catch (\Throwable $e) {
            $this->onError(new \RuntimeException('live guard: reporter: ' . $e->getMessage()));
        }
    }

    private function reportInfo(array $info): array
    {
        $c = null;
        try {
            $one = $info;
            unset($one['body'], $one['views']);
            $c = Rules::requestContext($one, false);
        } catch (\Throwable $e) {
            $c = null;
        }
        $t = static fn ($v) => is_string($v) ? self::evText($v) : $v;
        return ['ip' => $t($info['ip'] ?? null), 'asn' => $info['asn'] ?? null, 'country' => $t($info['country'] ?? null),
            'userAgent' => self::evText(Js::slice($c !== null ? $c->header('user-agent') : '', 512), 512),
            'method' => self::evText($c !== null ? $c->method : 'GET'),
            'path' => Slam::reportPath($info['url'] ?? null, ($info['urlDecoded'] ?? null) === true)];
    }

    /** one rule match to the reporter (when one is plugged in); its path is reportPath of the raw target */
    private function report(string $ruleId, string $action, array $info): void
    {
        if ($this->reporter === null) {
            return;
        }
        try {
            $ri = $this->reportInfo($info);
        } catch (\Throwable $e) {
            $this->onError($e);
            return;
        }
        $this->fire(fn () => $this->reporter->event($ruleId, $action, $ri));
    }

    /** one slam action through the reporter's trap: one per (kind, source, slam) a minute, repeats ride along as a count */
    private function slamTrap(string $kind, array $info, ?string $path, ?string $ref): void
    {
        if ($this->reporter === null) {
            return;
        }
        $sk = self::sourceKey($info['ip'] ?? null) ?? '-';
        $k = $kind . '|' . $sk . '|' . ($ref ?? '-');
        $t = $this->now();
        $s = $this->trapSeen[$k] ?? null;
        if ($s !== null && $t - $s[0] < self::TRAP_COALESCE_MS) {
            $this->trapSeen[$k][1]++;
            return;
        }
        // rule_slammed is never crowded out by attacker sources (bounded by the slam list, once per id)
        if ($s === null && $kind !== 'rule_slammed' && count($this->trapSeen) >= self::TRAP_SOURCES) {
            $fk = array_key_first($this->trapSeen);
            if ($t - $this->trapSeen[$fk][0] < self::TRAP_COALESCE_MS) {
                // counted, and told at most once a second: never one onError per dropped event on the request path
                $this->trapDrops++;
                if ($t - $this->trapDropAt >= 1000 || $t < $this->trapDropAt) {
                    $drop = $this->trapDrops;
                    $this->trapDrops = 0;
                    $this->trapDropAt = $t;
                    $this->onError(new \RuntimeException("live guard: too many trap sources this minute; $drop trap events dropped"));
                }
                return;
            }
            unset($this->trapSeen[$fk]);
        }
        $count = $s !== null ? $s[1] + 1 : 1;
        unset($this->trapSeen[$k]);
        $this->trapSeen[$k] = [$t, 0];
        try {
            $ti = $info === [] ? ['ip' => null, 'asn' => null, 'country' => null, 'userAgent' => null, 'method' => null] : $this->reportInfo($info);
        } catch (\Throwable $e) {
            $this->onError($e);
            return;
        }
        $ti['path'] = $path;
        $ti['ref'] = $ref;
        $ti['count'] = $count;
        $this->fire(fn () => $this->reporter->trap($kind, $ti));
    }

    /**
     * the slam work for one request, after the decoys and the identity deny, before the rules
     * @return array{0:?array,1:list<string>,2:list<string>,3:bool} [answer or null, rules, forced rules, slam body]
     */
    private function slamStage(array $info, bool $blocking, bool $ib): array
    {
        $sl = $this->activeSlams();
        $off = $this->consoleOff;
        $rules = $this->rules;
        if (!$sl) {
            if ($off) {
                $rules = array_values(array_filter($rules, static fn ($id) => !isset($off[$id])));
            }
            return [null, $rules, [], false];
        }
        // slams are active: a throw from here until the slammed rules are known fails CLOSED (failClosed answers 403)
        $this->slamCovered = true;
        $u = $info['url'] ?? null;
        $url = is_string($u) && $u !== '' ? Js::scrub($u) : '/';
        $one = $info;
        unset($one['body'], $one['views']);
        $one['url'] = $url;
        $ctx = Rules::requestContext($one, false);
        $m = $ctx->method;
        $forms = null;
        $phpOver = false;
        $formOf = function () use (&$forms, &$phpOver, $ctx, $info, $url): array {
            if ($forms === null) {
                // the front-controller readings (/index.php/admin routes as /admin) are added by requestForms(), after
                // dot segments are resolved and ;params cut, for every *.php segment of every reading (XD039C M1)
                $paths = [$ctx->path];
                foreach ((array) ($info['altUrls'] ?? []) as $a) {
                    if (is_string($a)) {
                        try {
                            $paths[] = Rules::requestContext(['method' => 'GET', 'url' => Js::scrub($a)])->path;
                        } catch (\Throwable $e) {
                        }
                    }
                }
                $forms = Slam::requestForms($paths, $url, $this->slamCase, $phpOver);
            }
            return $forms;
        };
        $anyPath = false;
        foreach ($sl as $s) {
            $anyPath = $anyPath || $s['path'] !== null;
        }
        // a target a slam cannot read whole (a raw '#', a raw path past the cap) is refused while any slam is active;
        // an absolute-form target read two ways while a path slam is active
        $cut = Slam::unreadable($url) || ($anyPath && Slam::absoluteSplit($url));
        if (!$cut && $anyPath) {
            $formOf();
            $cut = $phpOver; // more *.php segments in a reading than the front-controller split reads (AUTO-SEC-XD039C 1)
        }
        $sp = null;
        if (!$cut) {
            foreach ($sl as $s) {
                if ($s['path'] !== null && $s['ruleId'] === null && Slam::methodHit($s, $m) && Slam::foldHit($formOf(), $s)) {
                    $sp = $s;
                    break;
                }
            }
        }
        if ($cut || $sp !== null) {
            return [$this->slamBlocked($info, $url, $sp['id'] ?? null), [], [], false];
        }
        $sr = [];
        foreach ($sl as $s) {
            if ($s['ruleId'] === null || !Slam::methodHit($s, $m)) {
                continue;
            }
            if ($s['path'] !== null && !Slam::foldHit($formOf(), $s)) {
                continue;
            }
            $sr[$s['ruleId']] = true;
        }
        if (!$sr) {
            $this->slamCovered = false;
            if ($off) {
                $rules = array_values(array_filter($rules, static fn ($id) => !isset($off[$id])));
            }
            return [null, $rules, [], false];
        }
        // a slammed rule never reads a cut query, nor an absolute-form target read two ways
        if (Slam::queryLong($url) || Slam::absoluteSplit($url)) {
            return [$this->slamBlocked($info, $url, null), [], [], false];
        }
        $slamBody = false;
        foreach (Slam::BODY_RULES as $id) {
            $slamBody = $slamBody || isset($sr[$id]);
        }
        // a request the adapter could not build at all (Globals::failInfo: no headers, no body) while a slammed rule
        // covers it: refused. A body it could not read is NOT refused here under a rule that reads no body (that would
        // refuse every such body for the slam's lifetime); a slammed body rule refuses it below.
        if (!empty($info['requestUnread'])) {
            return [$this->slamBlocked($info, $url, null), [], [], false];
        }
        if ($slamBody && !$ib) {
            $this->slamIneffective($info, $sl, $sr);
        }
        $forced = array_values(array_filter($this->rules, static fn ($id) => isset($sr[$id])));
        if ($off) {
            $rules = array_values(array_filter($rules, static fn ($id) => !isset($off[$id]) || isset($sr[$id])));
        }
        return [null, $rules, $blocking ? [] : $forced, $slamBody];
    }

    private function slamBlocked(array $info, string $url, ?string $ref): array
    {
        $this->emit(fn () => $this->ev('slam_blocked', 'blocked', $info, null, $ref));
        $this->slamTrap('slam_blocked', $info, Slam::reportPath($url, ($info['urlDecoded'] ?? null) === true), $ref);
        return ['respond' => self::resp(Rules::$SPEC['guard']['responses']['blocked']), 'rule' => null];
    }

    /** a slammed body-reading rule while body inspection is off: ONE onError warning per slam, never a refusal */
    private function slamIneffective(array $info, array $sl, array $sr): void
    {
        $h = is_array($info['headers'] ?? null) ? $info['headers'] : null;
        $cl = Body::contentLength(Rules::headerOf($h, 'content-length'));
        if (!(($cl !== null && $cl > 0) || Rules::headerOf($h, 'transfer-encoding') !== '')) {
            return;
        }
        $names = [];
        foreach ($sl as $s) {
            if ($s['ruleId'] === null || !isset($sr[$s['ruleId']]) || isset($this->slamWarned[$s['id']]) || !in_array($s['ruleId'], Slam::BODY_RULES, true)) {
                continue;
            }
            if (count($this->slamWarned) >= self::SLAM_SEEN_MAX) {
                $this->slamWarned = [];
            }
            $this->slamWarned[$s['id']] = true;
            $names[$s['ruleId']] = true;
        }
        if ($names) {
            $this->onError(new \RuntimeException('slam_ineffective: body inspection off: a slam on a body-reading rule (' . implode(', ', array_keys($names)) . ') cannot see request bodies; turn inspectBody on'));
        }
    }

    /** a body handed to decide that the slammed body rule cannot read whole: cut at maxBody (no adapter views) */
    /** failClosedUnknownLength (0.1.10 item 21; guard.js unknownLength; W11D-3 order): a Transfer-Encoding header = unknown, even with a Content-Length (RFC 9112); else a Content-Length counts only as ASCII digits 0-9 (space / tab around them allowed), anything else = unknown, with or without a body; else a non-empty body
     *  (text, an array with an entry, an object with a property, views). Never throws. */
    private static function unknownLength(array $info): bool
    {
        try {
            if (($info['lengthUnknown'] ?? null) === true) {
                return true; // an adapter saw a Content-Type, no length and no bytes (a body drained before the guard)
            }
            $h = is_array($info['headers'] ?? null) ? $info['headers'] : null;
            if (trim(Rules::headerOf($h, 'transfer-encoding'), " \t") !== '') {
                return true;
            }
            $cl = trim(Rules::headerOf($h, 'content-length'), " \t");
            if ($cl !== '') {
                return preg_match('/\A[0-9]+\z/', $cl) !== 1;
            }
            $v = $info['views'] ?? null;
            if (is_array($v) && $v) {
                return true;
            }
            $b = $info['body'] ?? null;
            if ($b === null) {
                return false;
            }
            if (is_string($b)) {
                return $b !== '';
            }
            if (is_array($b)) {
                return count($b) > 0;
            }
            if ($b instanceof \stdClass) {
                return count(get_object_vars($b)) > 0;
            }
            return true;
        } catch (\Throwable $e) {
            return true;
        }
    }

    private function bodyCut(array $info): bool
    {
        if (is_array($info['views'] ?? null) && $info['views']) {
            return false;
        }
        $b = $info['body'] ?? null;
        $mb = is_int($this->maxBody) || is_float($this->maxBody) ? (float) $this->maxBody : (is_numeric($this->maxBody) ? (float) $this->maxBody : NAN);
        $mb = (is_nan($mb) || $mb == 0.0) ? (float) Rules::$C['maxBodyDefault'] : $mb;
        $mb = (int) max(0, min($mb, (float) Rules::$C['maxBodyCap']));
        if (is_string($b)) {
            return Js::len($b) > $mb;
        }
        if (Js::isContainer($b)) {
            try {
                return Js::len(Js::stringify($b)) > $mb;
            } catch (\Throwable $e) {
                return true;
            }
        }
        return false;
    }

    /** the adapter's unread marks an operator toggle dropped, or a body it could not read at all (opaque binary, a read
     *  error, a body shorter than its Content-Length, no input): still unread for a slammed body rule */
    private function bodyUnread(array $info): bool
    {
        if (($info['bodyUnread'] ?? null) === true) {
            return true;
        }
        if (!empty($info['uninspectable']) && !$this->uninspectableOn) {
            return true;
        }
        switch ($info['unread'] ?? null) {
            case 'too-large':
                return !$this->tooLargeOn;
            case 'encoding':
                return !$this->encodingOn;
            case 'unscanned':
                return !($this->strictUploads && $this->unscannedOn);
        }
        return false;
    }

    /** the first rule of $ids the request matches: each adapter body view whole and on its own, then the rest */
    private function matchInfo(array $info, bool $ib, array $ids): ?string
    {
        if (!$ids) {
            return null;
        }
        $views = $ib ? ($info['views'] ?? null) : null;
        if (is_array($views) && $views) {
            foreach ($views as $v) {
                $one = $info;
                $one['body'] = $v;
                $r = Rules::match(Rules::requestContext($one, true, $this->maxBody, true), $ids);
                if ($r) {
                    return $r;
                }
            }
            $one = $info;
            unset($one['body']);
            return Rules::match(Rules::requestContext($one, false, $this->maxBody), $ids);
        }
        return Rules::match(Rules::requestContext($info, $ib, $this->maxBody), $ids);
    }

    // ---- the decision ------------------------------------------------------------------------------------------

    /**
     * decide one request. info = [method, url, headers, ip, body?, views?, unread?, uninspectable?, rawHeaders?].
     * Returns ['respond' => null | ['status', 'text', 'headers'?], 'rule' => null | id]. Never throws.
     */
    public function decide(array $info): array
    {
        $this->slamCovered = false;
        if ($this->reporter !== null) {
            $this->fire(fn () => $this->reporter->tick()); // notes a pull when one is due; never sends it here
        }
        $ip = null; // known to failClosed once read (it counts a refusal toward the rate limit in block mode)
        try {
            $resp = Rules::$SPEC['guard']['responses'];
            $ip = $this->blockSource($info);
            if ($this->proxyTrust($info) === 'catchAll' && self::proxied($info)) {
                $this->reportOnce(self::MSG_CATCH_ALL); // on the first such request, not only at a decoy or a match
            }
            $blocking = $this->mode() === 'block';
            $wait = 0;
            if ($blocking) {
                $this->pullShared($ip);
                if ($this->isBlocked($ip)) {
                    $out = ['respond' => self::resp($resp['blocked']), 'rule' => null];
                    if ($this->contain !== null && $this->contain->tarpitOn()) {
                        // TARPIT: an already-blocked source's 403 goes out after one bounded wait; no hook fires here
                        $this->tarpitSource = $ip;
                        $out['tarpit'] = true;
                    }
                    return $out;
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
                            // no store write when it cannot change anything (already blocked to a later time)
                            if ($this->blockMs > 0 && !$this->blockCovered($ip, $this->now() + $this->blockMs)) {
                                // a decoy block may wait ~25 ms for a busy record (rare, and worth carrying over)
                                $this->persist(fn () => $this->blockIp($ip, $this->blockMs), $info, $ip, SharedState::DECOY_LOCK_BUDGET_NS,
                                    fn (): bool => $this->decoyCapped($ip));
                            }
                        } else {
                            $this->blockIp($ip, $this->blockMs);
                        }
                    } catch (\Throwable $e) {  // the decoy answer is decided: a bookkeeping error never undoes it
                        $this->onError($e);
                    }
                    // onEvent sink (built lazily): a decoy touch, ref = the decoy id, ruleId null. This is the ONLY
                    // emit on the decoy path, so an early decoy answer never also emits a phantom body.unscanned below.
                    $decoyId = $hit['decoyId'] ?? null;
                    $this->emit(fn () => self::withLocation($this->ev('decoy_hit', 'blocked', $info, null, is_string($decoyId) ? $decoyId : null, is_string($hit['kind'] ?? null) ? $hit['kind'] : null), $hit));
                    $this->reportDecoy($hit, $info, $ip);
                    $out = ['respond' => self::resp($hit['kind'] === 'route' ? $resp['decoyRoute'] : $resp['decoyCanary']), 'rule' => null];
                    if ($blocking && $this->quarantineOn) {
                        $this->quarantineFor($info, (string) $hit['kind'], ($hit['basic'] ?? false) === true);
                    }
                    if ($blocking && $this->contain !== null) {
                        // CONTAIN: the request that ITSELF touched the decoy; hooks run after the response
                        $this->containFor($hit['kind'] === 'route' ? 'decoy_route' : 'canary_key', $info, $ip, $decoyId, (string) $hit['kind'], ($hit['basic'] ?? false) === true);
                        if ($hit['kind'] === 'route' && $this->contain->tarpitOn()) { // TARPIT: decoy routes only, never a canary's 401
                            $this->tarpitSource = $ip;
                            $out['tarpit'] = true;
                        }
                    }
                    return $out;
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
                    $raw = ($this->identityOf)($info);
                    $found = ($this->denySet !== null && $this->denySet !== [] && Identity::hit($raw, $this->denySet))
                        || ($this->identityList !== null && Identity::hitList($raw, $this->identityList));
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
            // SLAM (with a reporter and trap slam => true): a path Xtarwall proved for your org is denied (any mode); a
            // slammed rule blocks even in observe mode; a slammed body-reading rule applies the block-mode body refusals
            // in observe mode too. Checked after the decoys and the identity deny, before the rules.
            [$sa, $rules, $forcedRules, $slamBody] = $this->slamStage($info, $blocking, $ib);
            if ($sa !== null) {
                return $sa;
            }
            $forcedBody = !$blocking && $slamBody;
            $mi = $info;
            $bodyCut = false;
            if ($ib && ($info['body'] ?? null) instanceof \stdClass && Slam::tooDeep($info['body'], PHP_INT_MAX)) {
                unset($mi['body']); // an object cycle cannot be written out (JS JSON.stringify throws): never matched
            }
            if ($slamBody && $ib) {
                $deep = !(is_array($info['views'] ?? null) && $info['views']) && Slam::tooDeep($info['body'] ?? null);
                if ($deep) {
                    unset($mi['body']); // never stringified (JS throws): the rest of the request is still matched
                }
                $bodyCut = $deep || $this->bodyCut($info) || $this->bodyUnread($info)
                    || ($this->failClosedUnknownLength && self::unknownLength($info)); // guard.js bodyCut
            }
            $r = null;
            $forced = false;
            try {
                if ($forcedRules) {
                    $r = $this->matchInfo($mi, $ib, $forcedRules);
                    $forced = $r !== null;
                }
                if (!$r) {
                    $r = $this->matchInfo($mi, $ib, $rules);
                }
            } catch (\Throwable $e) {
                // any engine error on request input (PCRE limit, a key PHP cannot hold, a TypeError): never a pass
                $this->onError($e);
                if ($this->slamCovered) {
                    // a slammed rule covers this request: 403 whatever the toggles and the mode (a slam only denies more).
                    // In block mode it counts toward the rate limit like any refused match, so repeated engine errors
                    // reach 429; like every body.uninspectable answer it reaches onError only, never onEvent or the
                    // reporter (as Ruby; REVIEW-XD-PR113 MEDIUM 2 + LOW 1)
                    $this->countRefusal($ip, $info);
                    return ['respond' => self::resp($resp['blocked']), 'rule' => Rules::UNINSPECTABLE];
                }
                $r = $this->uninspectableOn ? Rules::UNINSPECTABLE : null;
                $forced = $forcedBody && $r !== null;
            }
            if (!$r && $decoyFailed && $this->uninspectableOn) {
                $r = Rules::UNINSPECTABLE;
            }
            $ur = null;
            if ($ib) {
                $unread = $info['unread'] ?? null;
                if ($this->uninspectableOn && !empty($info['uninspectable'])) {
                    $ur = Rules::UNINSPECTABLE;
                } elseif ($unread === 'too-large' && $this->tooLargeOn) {
                    $ur = Rules::TOO_LARGE;
                } elseif ($unread === 'encoding' && $this->encodingOn) {
                    $ur = Rules::ENCODING;
                } elseif ($unread === 'unscanned' && $this->strictUploads && $this->unscannedOn) {
                    $ur = Rules::UNSCANNED; // strict uploads: a part the guard could not fully inspect (403 in block mode)
                }
            }
            if (!$r && $ur !== null) {
                $r = $ur;
                $forced = $forcedBody; // a slammed body-reading rule refuses it in observe mode too
            }
            if (!$r && $bodyCut) {
                // the body a slammed body-reading rule cannot read whole: 403, rule body.unscanned (any mode)
                $this->emit(fn () => $this->ev('rule_match', 'blocked', $info, Rules::UNSCANNED, null));
                $this->report(Rules::UNSCANNED, 'blocked', $info);
                return ['respond' => self::resp($resp['blocked']), 'rule' => Rules::UNSCANNED];
            }
            if (!$r) {
                return ['respond' => null, 'rule' => null];
            }
            // an observe-only match of another rule never skips the body refusal a slammed body-reading rule forces
            $bodyRefused = $forcedBody && !$forced && $r !== $ur && ($ur !== null || $bodyCut);
            $action = ($blocking || $forced) ? 'blocked' : 'observed';
            if ($this->hints && $this->reporter === null && !self::$hinted) {
                self::hintOnce($r, $action);
            }
            // onEvent sink (built lazily): a rule match (synthetic body.* rules included), ref null, ruleId = the rule
            // id, fired in BOTH modes. Match the JS oracle + Go + Python: among the synthetic body.* rules ONLY
            // body.unscanned reaches onEvent (body.too-large / body.encoding / body.uninspectable do NOT); every real
            // rule still emits. This sits after all early returns (blocked IP, rate limit, decoy), so one request =
            // one event — an early answer never also emits a phantom body.unscanned here. The reporter gets the same.
            if ($r !== Rules::TOO_LARGE && $r !== Rules::ENCODING && $r !== Rules::UNINSPECTABLE) {
                $rid = $r;
                $this->emit(fn () => $this->ev('rule_match', $action, $info, $rid, null));
                $this->report($rid, $action, $info);
            }
            if ($forced || $bodyRefused) {
                $refusal = ($ur !== null && ($bodyRefused || $r === $ur)) ? (self::UNREAD_RESPONSES[$ur] ?? null) : null;
                return ['respond' => $refusal ?? self::resp($resp['blocked']), 'rule' => $r];
            }
            if (!$blocking) {
                return ['respond' => null, 'rule' => $r];
            }
            if (isset(self::UNREAD_RESPONSES[$r])) {
                return ['respond' => self::UNREAD_RESPONSES[$r], 'rule' => $r];
            }
            if ($r === Rules::UNSCANNED) {
                // 403 Forbidden, matching body.uninspectable (an un-inspectable part); never rate-limit-counted
                return ['respond' => self::resp($resp['blocked']), 'rule' => $r];
            }
            try {
                if ($this->rl !== null) { // rate limit off: a match changes no table, so no store write
                    $this->persist(fn () => $this->noteMatch($ip), $info, $ip);
                }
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
            return $this->failClosed($ip, $info);
        }
    }

    /**
     * an error inside decide() itself: body.uninspectable (403 in block mode, reported in observe), never a pass; a 403
     * in any mode while slams are active and the slammed rules are not known yet, or one covers the request. A 403 in
     * block mode counts toward the rate limit like any refused match (as Ruby uninspectable_answer; REVIEW-XD-PR113 LOW 1).
     */
    private function failClosed($ip, array $info): array
    {
        if ($this->slamCovered) {
            $this->countRefusal($ip, $info);
            return ['respond' => ['status' => 403, 'text' => 'Forbidden'], 'rule' => Rules::UNINSPECTABLE];
        }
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
        if ($blocking) {
            $this->countRefusal($ip, $info);
        }
        return ['respond' => $blocking ? $blocked : null, 'rule' => Rules::UNINSPECTABLE];
    }

    /** a refused request counted toward the rate limit, in block mode only (observe never escalates); never throws: the
     *  403 is decided, a bookkeeping error never lets the request through */
    private function countRefusal($ip, array $info): void
    {
        try {
            if ($ip !== null && $this->rl !== null && $this->mode() === 'block') {
                $this->persist(fn () => $this->noteMatch($ip), $info, $ip);
            }
        } catch (\Throwable $e) {
            try {
                $this->onError($e);
            } catch (\Throwable $e2) {
                // the 403 stands
            }
        }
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
            // a proxy that adds the client's port (Azure App Service: 1.2.3.4:56789; [2001:db8::1]:443): the address
            // only. A bare IPv6 address is never cut (its last group may be all digits)
            if ($ip !== null && (preg_match('/^([0-9]{1,3}(?:\.[0-9]{1,3}){3}):[0-9]{1,5}$/D', $ip, $m)
                || preg_match('/^\[([0-9a-fA-F:.]{2,45})\](?::[0-9]{1,5})?$/D', $ip, $m))) {
                $ip = $m[1];
            }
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
