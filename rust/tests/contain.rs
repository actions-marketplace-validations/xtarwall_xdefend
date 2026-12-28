//! CONTAIN hooks + tarpit (issue #24 part 3), mirroring python/tests/test_contain.py.
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use xdefend::{canary_sha256, identity_key, Canary, DecoyGuard, DecoyOptions, DecoyRoute, HoneyRecord, Identity, Info, Mode, Options, Trap, XDefend};

const CANARY: &str = "sk_live_canary_value_1";

struct T {
    calls: Arc<Mutex<Vec<String>>>,
    errors: Arc<Mutex<Vec<String>>>,
    clock: Arc<AtomicU64>,
}

impl T {
    fn new() -> T {
        T { calls: Arc::new(Mutex::new(Vec::new())), errors: Arc::new(Mutex::new(Vec::new())), clock: Arc::new(AtomicU64::new(1_000_000)) }
    }
    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
    fn err(&self, part: &str) -> bool {
        self.errors.lock().unwrap().iter().any(|e| e.contains(part))
    }
    fn advance(&self, ms: u64) {
        self.clock.fetch_add(ms, Ordering::SeqCst);
    }
    fn trap(&self) -> Trap {
        let (c1, c2, c3) = (self.calls.clone(), self.calls.clone(), self.calls.clone());
        Trap {
            identify: Some(Arc::new(|i: &Info| {
                let c = i.header_values("cookie").first().map(|s| s.to_string());
                Some(match c {
                    Some(c) if c.starts_with("sid=") => Identity { user_id: None, session_id: Some(c[4..].to_string()) },
                    _ => Identity { user_id: Some("u-api".into()), session_id: None },
                })
            })),
            on_evict: Some(Arc::new(move |id: &Identity, ctx: &xdefend::ContainContext| {
                c1.lock().unwrap().push(format!("evict:{}:{}:{}", id.session_id.clone().or(id.user_id.clone()).unwrap(), ctx.reason, ctx.path));
                Ok(())
            })),
            on_rotate: Some(Arc::new(move |r: &str, _: &xdefend::ContainContext| {
                c2.lock().unwrap().push(format!("rotate:{}", r));
                Ok(())
            })),
            on_isolate: Some(Arc::new(move |k: &str, _: &xdefend::ContainContext| {
                c3.lock().unwrap().push(format!("isolate:{}", k));
                Ok(())
            })),
            keys: HashMap::from([("c1".to_string(), "stripe-live".to_string())]),
            components: HashMap::from([("c1".to_string(), "billing".to_string()), ("r1".to_string(), "admin".to_string()), ("h1".to_string(), "rows".to_string())]),
            isolate_on_route: vec!["r1".into()],
            ..Default::default()
        }
    }
    fn guard(&self, trap: Trap) -> XDefend {
        let (e, clk) = (self.errors.clone(), self.clock.clone());
        XDefend::new(Options {
            mode: Mode::Block,
            decoys: Some(Arc::new(decoys())),
            contain: true,
            trap: Some(trap),
            now: Some(Arc::new(move || clk.load(Ordering::SeqCst) as f64)),
            on_error: Some(Arc::new(move |m: &str| e.lock().unwrap().push(m.to_string()))),
            ..Default::default()
        })
    }
}

fn decoys() -> DecoyGuard {
    DecoyGuard::new(DecoyOptions {
        routes: vec![DecoyRoute { decoy_id: "r1".into(), path: "/admin-old".into() }],
        canaries: vec![Canary { decoy_id: "c1".into(), sha256: canary_sha256(CANARY), ..Default::default() }],
        records: vec![HoneyRecord { decoy_id: "h1".into(), reference: "row-77".into() }],
        ..Default::default()
    })
}

fn req(target: &str, ip: &str, headers: &[(&str, &str)]) -> Info {
    Info { method: "GET".into(), url: target.into(), ip: ip.into(), headers: headers.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(), ..Default::default() }
}

fn same_origin(target: &str, ip: &str, cookie: &str) -> Info {
    req(target, ip, &[("host", "app.example"), ("sec-fetch-site", "same-origin"), ("sec-fetch-mode", "cors"), ("sec-fetch-dest", "empty"), ("cookie", cookie)])
}

fn canary(ip: &str) -> Info {
    req("/v1/charges", ip, &[("authorization", &format!("Bearer {}", CANARY))])
}

#[test]
fn off_by_default_and_needs_all_three_switches() {
    let t = T::new();
    let obs = XDefend::new(Options { decoys: Some(Arc::new(decoys())), contain: true, trap: Some(t.trap()), on_error: Some({ let e = t.errors.clone(); Arc::new(move |m: &str| e.lock().unwrap().push(m.into())) }), ..Default::default() });
    assert!(!obs.contain().on);
    assert!(t.err("configured but off"));
    let no = XDefend::new(Options { mode: Mode::Block, decoys: Some(Arc::new(decoys())), trap: Some(t.trap()), ..Default::default() });
    no.decide(&canary("198.51.100.9"));
    assert!(!no.decide(&same_origin("/admin-old", "203.0.113.9", "sid=S1")).tarpit);
    std::thread::sleep(std::time::Duration::from_millis(50));
    assert!(t.calls().is_empty());
}

#[test]
fn decoy_route_same_origin_script_isolates_and_evicts_without_query() {
    let t = T::new();
    let g = t.guard(t.trap());
    assert_eq!(g.decide(&same_origin("/admin-old?token=secret", "203.0.113.5", "sid=S1")).respond.unwrap().status, 404);
    assert!(g.drain_contain(5000));
    assert!(t.calls().contains(&"isolate:admin".to_string()));
    assert!(t.calls().contains(&"evict:S1:decoy_route:/admin-old".to_string()));
}

#[test]
fn cross_site_route_and_anonymous_curl_never_evict() {
    let t = T::new();
    let g = t.guard(t.trap());
    g.decide(&req("/admin-old", "203.0.113.6", &[("host", "app.example"), ("sec-fetch-site", "cross-site"), ("sec-fetch-mode", "navigate"), ("sec-fetch-dest", "document"), ("cookie", "sid=VICTIM")]));
    g.decide(&req("/admin-old", "203.0.113.7", &[]));
    assert!(g.drain_contain(5000));
    assert!(t.calls().is_empty());
}

#[test]
fn canary_rotates_once_then_a_server_client_is_evicted() {
    let t = T::new();
    let g = t.guard(t.trap());
    assert_eq!(g.decide(&canary("198.51.100.9")).respond.unwrap().status, 401);
    assert!(g.drain_contain(5000));
    let c = t.calls();
    assert!(c.contains(&"rotate:stripe-live".to_string()) && c.contains(&"isolate:billing".to_string()));
    assert!(c.contains(&"evict:u-api:canary_key:/v1/charges".to_string()));
    t.advance(400_000);
    t.calls.lock().unwrap().clear();
    g.decide(&canary("198.51.100.10"));
    assert!(g.drain_contain(5000));
    assert!(!t.calls().contains(&"rotate:stripe-live".to_string()));
}

#[test]
fn cross_site_canary_or_ambient_credentials_rotate_only() {
    let t = T::new();
    let g = t.guard(t.trap());
    let auth = format!("Bearer {}", CANARY);
    g.decide(&req("/v1", "198.51.100.9", &[("authorization", &auth), ("sec-fetch-site", "cross-site"), ("sec-fetch-mode", "no-cors"), ("cookie", "sid=VICTIM")]));
    assert!(g.drain_contain(5000));
    assert_eq!(t.calls(), vec!["rotate:stripe-live".to_string()]);
    t.calls.lock().unwrap().clear();
    let g2 = t.guard(t.trap());
    // base64("sk_live_canary_value_1:x")
    g2.decide(&req("/v1", "198.51.100.20", &[("authorization", "Basic c2tfbGl2ZV9jYW5hcnlfdmFsdWVfMTp4")]));
    g2.decide(&req("/v1", "198.51.100.21", &[("authorization", &auth), ("cookie", "sid=VICTIM2")]));
    g2.decide(&req("/v1", "198.51.100.22", &[("authorization", &auth), ("host", "app.example"), ("referer", "https://evil.example/x")]));
    assert!(g2.drain_contain(5000));
    assert_eq!(t.calls(), vec!["rotate:stripe-live".to_string()]);
}

#[test]
fn identify_panicking_still_starts_the_reserved_rotate() {
    let t = T::new();
    let mut tr = t.trap();
    tr.identify = Some(Arc::new(|_: &Info| panic!("boom")));
    let g = t.guard(tr);
    g.decide(&canary("198.51.100.9"));
    assert!(g.drain_contain(5000));
    assert!(t.calls().contains(&"rotate:stripe-live".to_string()));
    assert!(!t.calls().iter().any(|c| c.starts_with("evict:")));
    assert!(t.err("trap.identify panicked"));
    assert_eq!(g.contain().hooks.unwrap().failed, 0);
}

#[test]
fn a_failed_rotate_is_retried_and_concurrent_hits_run_one() {
    let t = T::new();
    let n = Arc::new(AtomicUsize::new(0));
    let gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let mut tr = t.trap();
    let (n2, g2) = (n.clone(), gate.clone());
    tr.on_rotate = Some(Arc::new(move |_: &str, _: &xdefend::ContainContext| {
        if n2.fetch_add(1, Ordering::SeqCst) == 0 {
            return Err("rotate down".into());
        }
        let (m, cv) = &*g2;
        let mut open = m.lock().unwrap();
        while !*open {
            open = cv.wait_timeout(open, std::time::Duration::from_secs(2)).unwrap().0;
        }
        Ok(())
    }));
    let g = t.guard(tr);
    g.decide(&canary("198.51.100.9"));
    assert!(g.drain_contain(5000));
    t.advance(400_000);
    g.decide(&canary("198.51.100.30"));
    t.advance(400_000);
    g.decide(&canary("198.51.100.31"));
    *gate.0.lock().unwrap() = true;
    gate.1.notify_all();
    assert!(g.drain_contain(5000));
    assert_eq!(n.load(Ordering::SeqCst), 2);
    assert!(t.err("rotate down"));
}

#[test]
fn a_hung_rotate_frees_its_key_after_the_ttl_and_its_late_end_keeps_the_new_mark() {
    let t = T::new();
    let n = Arc::new(AtomicUsize::new(0));
    let open = Arc::new([AtomicUsize::new(0), AtomicUsize::new(0)]);
    let mut tr = t.trap();
    let (n2, o2) = (n.clone(), open.clone());
    tr.on_rotate = Some(Arc::new(move |_: &str, _: &xdefend::ContainContext| {
        let i = n2.fetch_add(1, Ordering::SeqCst).min(1);
        let end = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while o2[i].load(Ordering::SeqCst) == 0 && std::time::Instant::now() < end {
            std::thread::sleep(std::time::Duration::from_millis(10)); // hung
        }
        Err("rotate down".into())
    }));
    let g = t.guard(tr);
    g.decide(&canary("198.51.100.9"));
    t.advance(400_000);
    g.decide(&canary("198.51.100.40")); // in flight, under the 600 s TTL: no second rotate
    std::thread::sleep(std::time::Duration::from_millis(50));
    assert_eq!(n.load(Ordering::SeqCst), 1);
    t.advance(201_000);
    g.decide(&canary("198.51.100.41")); // past the TTL: a new canary rotates again
    let end = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while n.load(Ordering::SeqCst) < 2 && std::time::Instant::now() < end {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert_eq!(n.load(Ordering::SeqCst), 2);
    assert!(t.err("still in flight after 600s"));
    open[0].store(1, Ordering::SeqCst); // the hung one ends late: it must not clear the second's mark
    std::thread::sleep(std::time::Duration::from_millis(100));
    t.advance(1_000);
    g.decide(&canary("198.51.100.42"));
    std::thread::sleep(std::time::Duration::from_millis(50));
    assert_eq!(n.load(Ordering::SeqCst), 2);
    open[1].store(1, Ordering::SeqCst);
    assert!(g.drain_contain(5000));
}

#[test]
fn dedupe_per_identity_and_per_minute_cap() {
    let t = T::new();
    let mut tr = t.trap();
    tr.max_per_minute = Some(1.0);
    let g = t.guard(tr);
    g.decide(&same_origin("/admin-old", "203.0.113.40", "sid=S1"));
    g.decide(&same_origin("/admin-old", "203.0.113.41", "sid=S1"));
    g.decide(&same_origin("/admin-old", "203.0.113.42", "sid=S2"));
    assert!(g.drain_contain(5000));
    assert_eq!(t.calls().iter().filter(|c| c.starts_with("evict:")).count(), 1);
    assert!(g.contain().hooks.unwrap().dropped >= 1);
    assert!(t.err("cap (1 a minute)"));
}

#[test]
fn identities_whole_overlong_refused_and_key_matches_python() {
    let id = |s: Option<&str>, u: Option<&str>| Identity { session_id: s.map(Into::into), user_id: u.map(Into::into) };
    assert_eq!(identity_key(&id(None, Some("u1"))), "7e3c41a3242b3af983b0c50c2e7ee07babc4cd5dc38622e2a158895907391417");
    assert_eq!(identity_key(&id(Some("s1"), Some("u1"))), "47081fb2cc33ee39d2e078a239ad730c78a0c4af2135ac3d2a27a0a35b05a406");
    assert_eq!(identity_key(&id(Some("s\u{e9}"), Some("\u{fc}"))), "ed72660a7af0a348eec46822faf690352de08a81b80de271b0588f68749de220");
    let t = T::new();
    let got = Arc::new(Mutex::new(None::<String>));
    let mut tr = t.trap();
    let g2 = got.clone();
    tr.on_evict = Some(Arc::new(move |i: &Identity, _: &xdefend::ContainContext| {
        *g2.lock().unwrap() = i.session_id.clone();
        Ok(())
    }));
    let g = t.guard(tr);
    let long = "a".repeat(4000);
    g.decide(&same_origin("/admin-old", "203.0.113.5", &format!("sid={}", long)));
    assert!(g.drain_contain(5000));
    assert_eq!(got.lock().unwrap().clone(), Some(long));
    *got.lock().unwrap() = None;
    g.decide(&same_origin("/admin-old", "203.0.113.50", &format!("sid={}", "\u{e9}".repeat(2049))));
    assert!(g.drain_contain(5000));
    assert_eq!(*got.lock().unwrap(), None);
    assert!(t.err("over 4096 bytes"));
}

#[test]
fn a_stalled_hook_never_holds_back_another_kind_and_the_cap_is_per_kind() {
    let t = T::new();
    let stall = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let mut tr = t.trap();
    let s2 = stall.clone();
    tr.on_evict = Some(Arc::new(move |_: &Identity, _: &xdefend::ContainContext| {
        let (m, cv) = &*s2;
        let mut open = m.lock().unwrap();
        while !*open {
            open = cv.wait_timeout(open, std::time::Duration::from_secs(3)).unwrap().0;
        }
        Ok(())
    }));
    let mut g = t.guard(tr);
    g.set_contain_live_max(1);
    g.decide(&same_origin("/admin-old", "203.0.113.5", "sid=S1"));
    g.decide(&same_origin("/admin-old", "203.0.113.60", "sid=S9"));
    g.decide(&canary("198.51.100.9"));
    let end = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while !t.calls().contains(&"rotate:stripe-live".to_string()) && std::time::Instant::now() < end {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(t.calls().contains(&"rotate:stripe-live".to_string()));
    assert!(t.err("contain evict hooks still running"));
    *stall.0.lock().unwrap() = true;
    stall.1.notify_all();
    assert!(g.drain_contain(5000));
}

#[test]
fn honey_read_isolates_and_evicts_and_a_non_record_is_none() {
    let t = T::new();
    let g = t.guard(t.trap());
    assert_eq!(g.honey_read("row-1", &same_origin("/", "203.0.113.5", "sid=S1")), None);
    assert_eq!(g.honey_read("row-77", &same_origin("/rows/77?x=1", "203.0.113.5", "sid=S1")).as_deref(), Some("h1"));
    assert!(g.drain_contain(5000));
    assert!(t.calls().contains(&"isolate:rows".to_string()));
    assert!(t.calls().contains(&"evict:S1:honey_record:/rows/77".to_string()));
}

#[test]
fn tarpit_flags_only_the_route_and_the_blocked_source_and_one_permit_per_slash64() {
    let t = T::new();
    let mut tr = t.trap();
    tr.tarpit = Some(xdefend::Tarpit { delay_ms: Some(10.0), max_concurrent: Some(4.0) });
    let g = t.guard(tr);
    assert!(g.decide(&req("/admin-old", "203.0.113.90", &[])).tarpit);
    assert!(g.decide(&req("/", "203.0.113.90", &[])).tarpit);
    assert!(!g.decide(&canary("203.0.113.91")).tarpit);
    assert!(!g.decide(&req("/", "203.0.113.92", &[])).tarpit);
    let p1 = g.tarpit_permit("2001:db8:1:2::1").expect("a slot");
    assert!(g.tarpit_permit("2001:db8:1:2::99").is_none(), "same /64: one wait");
    drop(p1); // the request future was dropped: the slot is free
    assert!(g.tarpit_permit("2001:db8:1:2::5").is_some());
    assert_eq!(g.contain().tarpit.unwrap().active, 0);
    let one = T::new();
    let mut tr1 = one.trap();
    tr1.tarpit = Some(xdefend::Tarpit { delay_ms: Some(1000.0), max_concurrent: Some(1.0) });
    let g1 = one.guard(tr1);
    let _held = g1.tarpit_permit("192.0.2.10").expect("a slot");
    assert!(g1.tarpit_permit("192.0.2.11").is_none(), "no free slot = no wait");
    assert!(XDefend::new(Options::default()).tarpit_permit("192.0.2.12").is_none());
}

#[cfg(feature = "tower")]
#[tokio::test]
async fn tarpit_waits_and_a_dropped_future_frees_the_slot() {
    let t = T::new();
    let mut tr = t.trap();
    tr.tarpit = Some(xdefend::Tarpit { delay_ms: Some(150.0), max_concurrent: Some(4.0) });
    let g = Arc::new(t.guard(tr));
    let t0 = std::time::Instant::now();
    assert!(g.tarpit("192.0.2.20").await);
    assert!(t0.elapsed() >= std::time::Duration::from_millis(140));
    let g2 = g.clone();
    let h = tokio::spawn(async move { g2.tarpit("192.0.2.21").await });
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    assert_eq!(g.contain().tarpit.unwrap().active, 1);
    h.abort(); // the client hung up
    let _ = h.await;
    assert_eq!(g.contain().tarpit.unwrap().active, 0);
}

/// W11A items 2 + 5: an evict still running past dedupe_seconds is not started again for that identity; a hold older
/// than 600 s re-arms (on_error told, HookStats::rearmed counted), the same as every other port.
#[test]
fn w11a_an_evict_still_running_is_not_started_again_and_a_stale_hold_rearms() {
    let t = T::new();
    let n = Arc::new(AtomicUsize::new(0));
    let open = Arc::new(AtomicUsize::new(0));
    let mut tr = t.trap();
    tr.isolate_on_route = vec![];
    let (n2, o2) = (n.clone(), open.clone());
    tr.on_evict = Some(Arc::new(move |_: &Identity, _: &xdefend::ContainContext| {
        n2.fetch_add(1, Ordering::SeqCst);
        let end = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while o2.load(Ordering::SeqCst) == 0 && std::time::Instant::now() < end {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        Ok(())
    }));
    let g = t.guard(tr);
    let wait_for = |want: usize| {
        let end = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while n.load(Ordering::SeqCst) < want && std::time::Instant::now() < end {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    };
    g.decide(&same_origin("/admin-old", "203.0.113.5", "sid=S1"));
    wait_for(1);
    t.advance(400_000); // past dedupe_seconds (300), under the 600 s hold
    g.decide(&same_origin("/admin-old", "203.0.113.6", "sid=S1"));
    std::thread::sleep(std::time::Duration::from_millis(50));
    assert_eq!(n.load(Ordering::SeqCst), 1, "no second evict of the same identity while the first is still running");
    assert_eq!(g.contain().hooks.map(|h| h.rearmed), Some(0));
    t.advance(201_000);
    g.decide(&same_origin("/admin-old", "203.0.113.7", "sid=S1"));
    wait_for(2);
    assert_eq!(n.load(Ordering::SeqCst), 2);
    assert_eq!(g.contain().hooks.map(|h| h.rearmed), Some(1));
    assert!(t.err("contain evict for"));
    open.store(1, Ordering::SeqCst);
    assert!(g.drain_contain(5000));
}

/// W11A-2 (AUTO-SEC-W11A item 1 + item 6): a hook still running past hook_timeout_ms is reported once and counted
/// failed (lazy sweep on a later containment); 600 s after it started its running slot is freed, so stalled hooks never
/// stop containment for good; its late return counts nothing and frees nothing twice.
#[test]
fn w11a2_stalled_hooks_time_out_once_and_free_their_slots_after_600s() {
    let t = T::new();
    let open = Arc::new(AtomicUsize::new(0));
    let mut tr = t.trap();
    tr.isolate_on_route = vec![];
    tr.hook_timeout_ms = Some(10.0);
    let (c, o2) = (t.calls.clone(), open.clone());
    tr.on_evict = Some(Arc::new(move |id: &Identity, _: &xdefend::ContainContext| {
        c.lock().unwrap().push(format!("evict:{}", id.session_id.clone().unwrap_or_default()));
        let end = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while o2.load(Ordering::SeqCst) == 0 && std::time::Instant::now() < end {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        Ok(())
    }));
    let mut g = t.guard(tr);
    g.set_contain_live_max(1);
    let ran = |s: &str| {
        let end = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while !t.calls().contains(&format!("evict:{}", s)) && std::time::Instant::now() < end {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        t.calls().contains(&format!("evict:{}", s))
    };
    g.decide(&same_origin("/admin-old", "203.0.113.70", "sid=A1"));
    assert!(ran("A1"));
    t.advance(50);
    g.decide(&same_origin("/admin-old", "203.0.113.71", "sid=A2")); // the sweep reports A1; the one slot is held
    assert!(t.err("contain evict hook still running after 10ms; counted failed"), "the stalled hook is reported");
    assert!(t.err("contain evict hooks still running"), "A2 refused");
    assert_eq!(g.contain().hooks.map(|h| h.failed), Some(2), "A1 timed out + A2 not started");
    t.advance(600_001);
    g.decide(&same_origin("/admin-old", "203.0.113.72", "sid=A3"));
    assert!(ran("A3"), "600 s later the stalled call's slot is freed: a new containment runs");
    // W11A-3 (c): told once per start, with the count
    assert!(t.err("1 contain evict hook call(s) have not returned after 600 s; their running slots are freed"));
    let timeouts = |t: &T| t.errors.lock().unwrap().iter().filter(|e| e.contains("still running after 10ms; counted failed")).count();
    assert_eq!(timeouts(&t), 1, "reported once");
    open.store(1, Ordering::SeqCst);
    assert!(g.drain_contain(5000));
    assert_eq!(g.contain().hooks.map(|h| h.failed), Some(2), "A1's late return counts nothing");
    open.store(0, Ordering::SeqCst);
    g.decide(&same_origin("/admin-old", "203.0.113.73", "sid=A4"));
    assert!(ran("A4"));
    g.decide(&same_origin("/admin-old", "203.0.113.74", "sid=A5"));
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert!(!t.calls().contains(&"evict:A5".to_string()), "the late return freed nothing twice: one slot, one call");
    open.store(1, Ordering::SeqCst);
    assert!(g.drain_contain(5000));
}

/// W11A-3 (b): a reclaimed slot's thread is still alive; at 4 x live_max a hook is not started (reported) while the
/// block for a NEW source still applies; late returns never decrement twice
#[test]
fn w11a3_alive_ceiling_refuses_the_hook_not_the_block() {
    let t = T::new();
    let open = Arc::new(AtomicUsize::new(0));
    let mut tr = t.trap();
    tr.isolate_on_route = vec![];
    let (c, o2) = (t.calls.clone(), open.clone());
    tr.on_evict = Some(Arc::new(move |id: &Identity, _: &xdefend::ContainContext| {
        c.lock().unwrap().push(format!("evict:{}", id.session_id.clone().unwrap_or_default()));
        let end = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while o2.load(Ordering::SeqCst) == 0 && std::time::Instant::now() < end {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        Ok(())
    }));
    let mut g = t.guard(tr);
    g.set_contain_live_max(1);
    for r in 0..4 {
        g.decide(&same_origin("/admin-old", &format!("203.0.113.{}", 100 + r), &format!("sid=C{}", r)));
        t.advance(600_001);
    }
    let end = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while t.calls().iter().filter(|x| x.starts_with("evict:C")).count() < 4 && std::time::Instant::now() < end {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert_eq!(t.calls().iter().filter(|x| x.starts_with("evict:C")).count(), 4, "4 stalled hooks, each slot reclaimed");
    // W11A-5 (c) (decision 11+12 (a)): the saturated state is visible in stats, per kind
    let hs = g.contain().hooks.unwrap();
    assert_eq!(hs.alive, xdefend::AliveStats { evict: 4, rotate: 0, isolate: 0 });
    assert!(hs.saturated);
    g.decide(&same_origin("/admin-old", "203.0.113.120", "sid=OVER"));
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert!(!t.calls().contains(&"evict:OVER".to_string()), "4 threads still alive: the hook is not started");
    let n = t.errors.lock().unwrap().iter().filter(|e| e.contains("4 contain evict hook calls still alive (stalled ones included); evict hook not started")).count();
    assert_eq!(n, 1, "refusal reported");
    assert_eq!(g.decide(&req("/", "203.0.113.120", &[])).respond.unwrap().status, 403, "the block for that NEW source still applies");
    open.store(1, Ordering::SeqCst);
    assert!(g.drain_contain(5000));
    let hs = g.contain().hooks.unwrap();
    assert_eq!(hs.alive, xdefend::AliveStats::default(), "the returns cleared alive");
    assert!(!hs.saturated);
    open.store(0, Ordering::SeqCst);
    t.advance(600_001);
    for r in 0..4 {
        g.decide(&same_origin("/admin-old", &format!("203.0.113.{}", 130 + r), &format!("sid=D{}", r)));
        t.advance(600_001);
    }
    let end = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while t.calls().iter().filter(|x| x.starts_with("evict:D")).count() < 4 && std::time::Instant::now() < end {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert_eq!(t.calls().iter().filter(|x| x.starts_with("evict:D")).count(), 4, "after the late returns 4 fit again");
    g.decide(&same_origin("/admin-old", "203.0.113.150", "sid=OVER2"));
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert!(!t.calls().contains(&"evict:OVER2".to_string()), "late returns never decremented twice: the ceiling holds at 4");
    open.store(1, Ordering::SeqCst);
    assert!(g.drain_contain(5000));
}

/// W11A-5 (d) (AUTO-SEC-W11A item 13 regression): with NO injected clock (`Options::now = None`) the dedupe stamp at hook
/// start stays on the guard clock: the same identity from a second IP, after the first hook returned, is deduped once
#[test]
fn w11a5_no_injected_clock_dedupes_the_same_identity_from_two_ips() {
    let t = T::new();
    let mut tr = t.trap();
    tr.isolate_on_route = vec![];
    let e = t.errors.clone();
    let g = XDefend::new(Options {
        mode: Mode::Block,
        decoys: Some(Arc::new(decoys())),
        contain: true,
        trap: Some(tr),
        on_error: Some(Arc::new(move |m: &str| e.lock().unwrap().push(m.to_string()))),
        ..Default::default()
    });
    g.decide(&same_origin("/admin-old", "203.0.113.200", "sid=X"));
    assert!(g.drain_contain(5000));
    g.decide(&same_origin("/admin-old", "203.0.113.201", "sid=X"));
    assert!(g.drain_contain(5000));
    let evicts = t.calls().iter().filter(|c| c.starts_with("evict:X")).count();
    assert_eq!(evicts, 1, "one evict: {:?} {:?}", t.calls(), t.errors.lock().unwrap());
    assert_eq!(g.contain().hooks.unwrap().deduped, 1);
}
