//! XD042: the decoy-path canonical form, replayed from ../conformance/decoy-path-cases.json (one shared file, generated
//! from client.js by scripts/gen-decoy-path-cases.mjs): every case must give the same decoyId (or none) as JavaScript.
use xdefend::__internals::json_parse;
use xdefend::*;

#[test]
fn decoy_path_cases_all_agree() {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/../conformance/decoy-path-cases.json");
    let d = json_parse(&std::fs::read_to_string(p).expect("conformance/decoy-path-cases.json is in the repo")).unwrap();
    let st = |v: Option<&JsValue>| v.and_then(|x| x.as_str()).map(|x| x.to_string());
    let routes = d.get("routes").and_then(|r| r.as_array()).unwrap().iter().map(|x| DecoyRoute { decoy_id: st(x.get("decoyId")).unwrap(), path: st(x.get("path")).unwrap() }).collect();
    let g = DecoyGuard::try_new(DecoyOptions { routes, ..Default::default() }).unwrap();
    let cases = d.get("cases").and_then(|c| c.as_array()).unwrap();
    let mut bad = Vec::new();
    for c in cases {
        let c = c.as_array().unwrap();
        let url = c[0].as_str().unwrap().to_string();
        let want = c[1].as_str().map(|x| x.to_string());
        let got = g.inspect(&Info { method: "GET".into(), url: url.clone(), ..Default::default() }).map(|h| h.decoy_id);
        if got != want {
            bad.push((url, want, got));
        }
    }
    assert!(bad.is_empty(), "{} of {} disagree: {:?}", bad.len(), cases.len(), &bad[..bad.len().min(20)]);
    assert!(cases.len() > 5000);
}
