//! The framework-neutral Inspection on a SMALL thread stack: a 10,000-deep JSON document (raw, as an object, inside a
//! multipart JSON file) is parsed, checked, cloned and dropped without recursion, so it can never overflow a worker's
//! stack and abort the process (REVIEW-RUST #1). Also: a multipart body already malformed in the bytes read stays
//! uninspectable when it runs past max_upload (REVIEW-RUST #7).
use std::sync::Arc;
use xdefend::{Inspection, Mode, Options, RateLimit, RequestHead, XDefend};

fn guard(o: Options) -> Arc<XDefend> {
    Arc::new(XDefend::new(Options { mode: Mode::Block, hints: false, rate_limit: RateLimit::Off, ..o }))
}

/// The status the guard answers (None = on to the app) and the rule; `length` = send a Content-Length.
fn run(g: &Arc<XDefend>, ct: &str, body: &[u8], length: bool) -> (Option<u16>, Option<String>) {
    let mut headers = vec![("content-type".to_string(), ct.as_bytes().to_vec())];
    if length {
        headers.push(("content-length".to_string(), body.len().to_string().into_bytes()));
    } else {
        headers.push(("transfer-encoding".to_string(), b"chunked".to_vec()));
    }
    let head = RequestHead { method: "POST".into(), target: "/x".into(), headers, peer: "127.0.0.1".into(), ip: None, has_body: true };
    let mut ins = Inspection::new(g.clone(), head, None);
    for c in body.chunks(4096) {
        if !ins.feed(c) {
            break;
        }
    }
    let (d, rep) = ins.finish(true, false);
    (d.respond.map(|r| r.status), rep.rule)
}

fn deep_array(n: usize) -> Vec<u8> {
    [vec![b'['; n], vec![b']'; n]].concat()
}

fn deep_object(n: usize) -> Vec<u8> {
    [b"{\"a\":".repeat(n), b"1".to_vec(), vec![b'}'; n]].concat()
}

fn json_file(doc: &[u8]) -> Vec<u8> {
    [b"--XB\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.json\"\r\nContent-Type: application/json\r\n\r\n".to_vec(), doc.to_vec(), b"\r\n--XB--\r\n".to_vec()].concat()
}

const MP: &str = "multipart/form-data; boundary=XB";

#[test]
fn deep_json_on_a_256_kib_stack() {
    let g = guard(Options::default());
    // the lazy rule tables and regexes are built here, on the main thread, first
    assert_eq!(run(&g, "application/json", &deep_array(3), true), (None, None));
    assert_eq!(run(&g, MP, &json_file(&deep_array(3)), true), (None, None));
    let t = std::thread::Builder::new()
        .stack_size(256 << 10)
        .spawn(move || {
            for n in [10_000, 10_001] {
                assert_eq!(run(&g, "application/json", &deep_array(n), true).0, None, "array {}", n);
                assert_eq!(run(&g, "application/json", &deep_object(n), true).0, None, "object {}", n);
                assert_eq!(run(&g, MP, &json_file(&deep_array(n)), true).0, None, "multipart json file {}", n);
                assert_eq!(run(&g, MP, &json_file(&deep_object(n)), true).0, None, "multipart json object {}", n);
            }
            // and the guard still finds an attack beside a deep document
            let attack = [b"[".repeat(9_000), br#"{"u":"http://169.254.169.254/latest/meta-data/"}"#.to_vec(), b"]".repeat(9_000)].concat();
            assert_eq!(run(&g, "application/json", &attack, true).0, Some(403));
            // a deep document cloned and dropped as a value an app passes in
            let v = xdefend::__internals::json_parse(&String::from_utf8(deep_array(10_000)).unwrap()).unwrap();
            let c = v.clone();
            drop(v);
            drop(c);
        })
        .unwrap();
    t.join().expect("no stack overflow, no panic");
}

#[test]
fn malformed_multipart_past_max_upload_stays_uninspectable() {
    // too-large off (the operator's choice): the size mark alone would let it through
    let g = guard(Options { max_upload: 1024, disable: vec!["body.too-large".to_string()], ..Default::default() });
    let mut body = b"--XB\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\nx\r\n".to_vec();
    body.extend_from_slice(b"--XB\r\nContent-Disposition: form-data; name=\"pad\"\r\n\r\n");
    body.extend_from_slice(&vec![b'p'; 8192]);
    body.extend_from_slice(b"\r\n--XB--\r\n");
    let (status, rule) = run(&g, MP, &body, false);
    assert_eq!((status, rule.as_deref()), (Some(403), Some("body.uninspectable")));
    // the same size without the malformed header passes (too-large is off)
    let ok = [b"--XB\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--XB\r\nContent-Disposition: form-data; name=\"pad\"\r\n\r\n".to_vec(), vec![b'p'; 8192], b"\r\n--XB--\r\n".to_vec()].concat();
    assert_eq!(run(&g, MP, &ok, false).0, None);
}

#[test]
fn a_binary_body_is_inspected_as_text_but_never_size_limited() {
    let g = guard(Options::default());
    let attack = b"\x01http://169.254.169.254/latest/meta-data/";
    assert_eq!(run(&g, "application/octet-stream", attack, true).0, Some(403), "octet-stream is a hint only");
    assert_eq!(run(&g, "image/png", attack, true).0, Some(403));
    // padding a URL parser drops never pushes it out of view
    let padded = [vec![0x01u8; 300_000], attack.to_vec()].concat();
    assert_ne!(run(&g, "application/octet-stream", &padded, true).0, None, "padding past what the guard reads: too-large, never a pass");
    // a real binary body past max_read still goes through
    let png: Vec<u8> = (0..300_000u32).map(|i| (i % 256) as u8).collect();
    assert_eq!(run(&g, "application/octet-stream", &png, true), (None, None));
}
