//! Latency micro-bench for the Rust guard: the per-request cost of `guard.decide(&info)`, the call the tower Layer and
//! the actix-web middleware make per request.
//!
//! Method: the same as bench/latency/js.mjs (read its header) and docs/LATENCY.md: the conformance corpus, one
//! long-lived guard (Block, contain on, hints off, no reporter, other options default), the conformance decoys, an
//! injected clock (+60,000 ms per call), validation before and after timing, warm-up, then N passes timing each request
//! with the guard and then with a no-op of the same shape (the "guard off" baseline). Microseconds, rounded UP.
use std::hint::black_box;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use xdefend::__internals::{json_parse, json_stringify};
use xdefend::*;

fn s<'a>(v: &'a JsValue, k: &str) -> &'a str {
    v.get(k).and_then(|x| x.as_str()).unwrap_or("")
}
fn arr<'a>(v: &'a JsValue, k: &str) -> &'a [JsValue] {
    v.get(k).and_then(|x| x.as_array()).map(|a| a.as_slice()).unwrap_or(&[])
}

/// As the conformance test: a JS header object is read by its lower-case names (Node never hands the guard another).
fn info(r: &JsValue) -> Info {
    let mut headers = Vec::new();
    if let Some(JsValue::Obj(h)) = r.get("headers") {
        for (k, v) in h {
            if *k == k.to_lowercase() {
                headers.push((k.clone(), v.as_str().unwrap_or("").to_string()));
            }
        }
    }
    let body = match r.get("body") {
        None | Some(JsValue::Null) => Body::None,
        Some(JsValue::Str(t)) => Body::Text(t.clone()),
        Some(v) => Body::Json(json_stringify(v)), // a body the app already parsed into an object or array
    };
    Info { method: s(r, "method").into(), url: s(r, "url").into(), headers, ip: s(r, "ip").into(), body, ..Default::default() }
}

#[inline(never)]
fn off(i: &Info) -> Decision {
    black_box(i);
    Decision::default()
}

struct Stat {
    n: usize,
    p50: f64,
    p95: f64,
    p99: f64,
    max: f64,
    mean: f64,
}
fn stats(a: &[f64]) -> Stat {
    let mut v = a.to_vec();
    v.sort_by(|x, y| x.partial_cmp(y).unwrap());
    let pct = |q: f64| v[((q * v.len() as f64).ceil() as usize).max(1) - 1];
    Stat { n: v.len(), p50: pct(0.5), p95: pct(0.95), p99: pct(0.99), max: v[v.len() - 1], mean: v.iter().sum::<f64>() / v.len() as f64 }
}
fn up(x: f64) -> f64 {
    (x * 10.0).ceil() / 10.0
}
fn num(x: f64) -> String {
    format!("{}", up(x))
}
fn stat_json(s: &Stat) -> String {
    format!("{{\"n\": {}, \"p50\": {}, \"p95\": {}, \"p99\": {}, \"max\": {}, \"mean\": {}}}", s.n, num(s.p50), num(s.p95), num(s.p99), num(s.max), num(s.mean))
}
fn esc(t: &str) -> String {
    t.replace('\\', "\\\\").replace('"', "\\\"")
}
fn cmd(c: &str, a: &[&str]) -> Option<String> {
    let o = std::process::Command::new(c).args(a).output().ok()?;
    let t = String::from_utf8_lossy(&o.stdout).trim().to_string();
    if o.status.success() && !t.is_empty() { Some(t) } else { None }
}
fn loadavg() -> String {
    let t = std::fs::read_to_string("/proc/loadavg").ok().or_else(|| cmd("sysctl", &["-n", "vm.loadavg"])).unwrap_or_default();
    let v: Vec<String> = t.trim_matches(|c: char| c == '{' || c == '}' || c.is_whitespace()).split_whitespace().take(3).map(String::from).collect();
    format!("[{}]", v.join(", "))
}
fn cpu_model() -> String {
    if let Some(m) = cmd("sysctl", &["-n", "machdep.cpu.brand_string"]) {
        return m;
    }
    std::fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|t| t.lines().find(|l| l.starts_with("model name")).map(|l| l.splitn(2, ':').nth(1).unwrap_or("").trim().to_string()))
        .unwrap_or_else(|| "unknown".into())
}
fn sha256_hex(b: &[u8]) -> String {
    cmd("shasum", &["-a", "256", "../../../conformance/cases.json"])
        .or_else(|| cmd("sha256sum", &["../../../conformance/cases.json"]))
        .and_then(|t| t.split_whitespace().next().map(String::from))
        .unwrap_or_else(|| format!("unavailable ({} bytes)", b.len()))
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let arg = |k: &str, d: &str| -> String { args.iter().position(|a| a == k).and_then(|i| args.get(i + 1)).cloned().unwrap_or_else(|| d.to_string()) };
    let passes: usize = arg("--passes", "50").parse().unwrap();
    let warmup: usize = arg("--warmup", "10").parse().unwrap();
    let out_path = arg("--out", "../results-rust.json");

    let raw = std::fs::read("../../../conformance/cases.json").expect("run from bench/latency/rust");
    let c = json_parse(std::str::from_utf8(&raw).unwrap()).expect("cases.json parses");
    let d = c.get("decoys").expect("decoys");
    let decoys = Arc::new(DecoyGuard::new(DecoyOptions {
        routes: arr(d, "routes").iter().map(|r| DecoyRoute { decoy_id: s(r, "decoyId").into(), path: s(r, "path").into() }).collect(),
        canaries: arr(d, "canaries").iter().map(|r| Canary { decoy_id: s(r, "decoyId").into(), sha256: s(r, "sha256").into(), location: None }).collect(),
        records: arr(d, "records").iter().map(|r| HoneyRecord { decoy_id: s(r, "decoyId").into(), reference: s(r, "ref").into() }).collect(),
        ..Default::default()
    }));
    let clock = Arc::new(AtomicU64::new(1_700_000_000_000));
    let ck = clock.clone();
    let g = XDefend::new(Options {
        mode: Mode::Block,
        contain: true,
        hints: false,
        decoys: Some(decoys),
        now: Some(Arc::new(move || (ck.fetch_add(60_000, Ordering::Relaxed) + 60_000) as f64)),
        ..Default::default()
    });

    let reqs = arr(&c, "requests");
    let n = reqs.len();
    let infos: Vec<Info> = reqs.iter().map(|r| info(r.get("request").unwrap())).collect();
    let wants: Vec<(Option<String>, Option<(u16, String)>)> = reqs
        .iter()
        .map(|r| {
            let b = r.get("block").unwrap();
            let rule = b.get("rule").and_then(|x| x.as_str()).map(String::from);
            let resp = match b.get("respond") {
                Some(JsValue::Null) | None => None,
                Some(x) => Some((x.get("status").and_then(|v| v.as_f64()).unwrap_or(0.0) as u16, s(x, "text").to_string())),
            };
            (rule, resp)
        })
        .collect();
    let cls: Vec<&str> = wants.iter().map(|(r, p)| if r.is_some() { "attack" } else if p.is_some() { "decoy" } else { "benign" }).collect();
    let validate = |when: &str| {
        let mut bad = Vec::new();
        for i in 0..n {
            let got = g.decide(&infos[i]);
            let gr = got.respond.as_ref().map(|r| (r.status, r.text.clone()));
            if got.rule != wants[i].0 || gr != wants[i].1 {
                bad.push(format!("{}: got {:?} {:?} want {:?}", s(&reqs[i], "id"), got.rule, gr, wants[i]));
            }
        }
        if !bad.is_empty() {
            eprintln!("validation failed {} timing:\n{}", when, bad[..bad.len().min(20)].join("\n"));
            std::process::exit(1);
        }
    };
    let load0 = loadavg();
    validate("before");
    let mut gt = vec![0f64; n * passes];
    let mut bt = vec![0f64; n * passes];
    for p in 0..warmup + passes {
        let timed = p >= warmup;
        let k0 = if timed { (p - warmup) * n } else { 0 };
        for i in 0..n {
            let t0 = Instant::now();
            black_box(g.decide(black_box(&infos[i])));
            let el = t0.elapsed();
            if timed {
                gt[k0 + i] = el.as_nanos() as f64 / 1000.0;
            }
        }
        for i in 0..n {
            let t0 = Instant::now();
            black_box(off(black_box(&infos[i])));
            let el = t0.elapsed();
            if timed {
                bt[k0 + i] = el.as_nanos() as f64 / 1000.0;
            }
        }
    }
    validate("after");
    let load1 = loadavg();

    let mut parts = Vec::new();
    let mut all_mean = 0.0;
    let mut head = String::new();
    for k in ["all", "benign", "attack", "decoy"] {
        let (mut gs, mut bs) = (Vec::new(), Vec::new());
        for p in 0..passes {
            for i in 0..n {
                if k == "all" || cls[i] == k {
                    gs.push(gt[p * n + i]);
                    bs.push(bt[p * n + i]);
                }
            }
        }
        let (a, b) = (stats(&gs), stats(&bs));
        if k == "all" {
            all_mean = a.mean;
        }
        if k == "all" || k == "benign" {
            head.push_str(&format!("{} p50 +{} us, p99 +{} us | ", k, num(a.p50 - b.p50), num(a.p99 - b.p99)));
        }
        parts.push(format!(
            "  \"{}\": {{\"guard\": {}, \"baseline\": {}, \"added\": {{\"p50\": {}, \"p95\": {}, \"p99\": {}, \"max\": {}, \"mean\": {}}}}}",
            k, stat_json(&a), stat_json(&b), num(a.p50 - b.p50), num(a.p95 - b.p95), num(a.p99 - b.p99), num(a.max - b.max), num(a.mean - b.mean)
        ));
    }
    let count = |k: &str| cls.iter().filter(|c| **c == k).count();
    let ver = std::fs::read_to_string("../../../rust/Cargo.toml").ok().and_then(|t| t.lines().find(|l| l.starts_with("version")).map(|l| l.split('"').nth(1).unwrap_or("").to_string())).unwrap_or_default();
    let rustc = cmd("rustc", &["--version"]).unwrap_or_else(|| "rustc (unknown)".into());
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let rps = (1e6 / all_mean).floor() as u64;
    let json = format!(
        "{{\n \"format\": \"xdefend-latency\",\n \"formatVersion\": 1,\n \"runtime\": \"rust\",\n \"runtimeVersion\": \"{}\",\n \"guardVersion\": \"{}\",\n \"call\": \"guard.decide(&info)\",\n \"generatedAtUnix\": {},\n \"machine\": {{\"os\": \"{}\", \"arch\": \"{}\", \"cpu\": \"{}\", \"cores\": {}}},\n \"loadAverage\": {{\"before\": {}, \"after\": {}}},\n \"corpus\": {{\"file\": \"conformance/cases.json\", \"sha256\": \"{}\", \"requests\": {}, \"classes\": {{\"benign\": {}, \"attack\": {}, \"decoy\": {}}}}},\n \"options\": {{\"mode\": \"block\", \"contain\": true, \"hints\": false, \"reporter\": \"none (console off)\", \"decoys\": \"conformance decoys, default options\", \"clock\": \"injected, +60000 ms per decide call\", \"other\": \"defaults\", \"build\": \"cargo --release\"}},\n \"method\": {{\"warmupPasses\": {}, \"timedPasses\": {}, \"timedCallsPerSide\": {}, \"timer\": \"std::time::Instant\", \"percentile\": \"nearest rank\", \"rounding\": \"up to 0.1 us\", \"added\": \"guard minus baseline at each percentile\"}},\n \"validation\": {{\"checked\": {}, \"mismatches\": 0}},\n \"unit\": \"microseconds\",\n \"results\": {{\n{}\n }},\n \"requestsPerSecondOneCore\": {}\n}}\n",
        esc(&rustc), ver, secs, esc(&cmd("uname", &["-sr"]).unwrap_or_else(|| std::env::consts::OS.into())), std::env::consts::ARCH, esc(&cpu_model()),
        std::thread::available_parallelism().map(|x| x.get()).unwrap_or(1), load0, load1, sha256_hex(&raw), n, count("benign"), count("attack"), count("decoy"),
        warmup, passes, n * passes, n * 2, parts.join(",\n"), rps
    );
    std::fs::write(&out_path, json).expect("write results");
    println!("rust: {}{} req/s one core | load {} -> {} | {}", head, rps, load0, load1, out_path);
}
