//! The one place that touches the network: a signed POST to the configured URL and its answer.

use crate::wire::MAX_ANSWER;
use std::io::Read;
use std::time::Duration;

/// What a POST got back. `body` is read only for a 200 whose declared length is at most 1 MB (at most 1 MB + 1 byte is
/// ever read), and is None when it was not read or did not arrive whole before the deadline.
#[derive(Clone, Debug, Default)]
pub struct Reply {
    pub status: u16,
    /// every response header (a repeated header once per value), names as the server sent them
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
}

/// Sends one POST. `timeout` is ONE deadline over the whole exchange: connecting, TLS, sending, the response head and
/// the body. An error (unreachable, timed out, TLS) is reported as `Err` and counts as status 0 (retried).
pub trait Transport: Send + Sync {
    fn post(&self, url: &str, headers: &[(&str, &str)], body: &[u8], timeout: Duration) -> Result<Reply, String>;
}

/// The default transport: a blocking HTTPS client (ureq with rustls and the webpki roots) with NO environment proxy (the
/// signed telemetry goes only to the URL you configured), NO redirect followed (a 3xx is the answer), and the call's
/// timeout as one deadline over the whole exchange including the body. Host name resolution uses the system resolver,
/// which the deadline cannot interrupt.
pub struct HttpTransport {
    agent: ureq::Agent,
}

impl HttpTransport {
    /// `conns`: idle connections kept per host.
    pub fn new(conns: usize) -> HttpTransport {
        let agent = ureq::AgentBuilder::new()
            .try_proxy_from_env(false)
            .redirects(0)
            .max_idle_connections(conns.max(1))
            .max_idle_connections_per_host(conns.max(1))
            .user_agent(concat!("xdefend-console/", env!("CARGO_PKG_VERSION")))
            .build();
        HttpTransport { agent }
    }
}

impl Default for HttpTransport {
    fn default() -> Self {
        HttpTransport::new(16)
    }
}

fn reply_of(res: ureq::Response) -> Reply {
    let status = res.status();
    let mut headers = Vec::new();
    for n in res.headers_names() {
        for v in res.all(&n) {
            headers.push((n.clone(), v.to_string()));
        }
    }
    let declared: Option<u64> = res.header("content-length").and_then(|v| v.trim().parse().ok());
    let mut body = None;
    // a 429 body too: a trip-release 429 carries retryAfterSeconds (W13U-x6)
    if (status == 200 || status == 429) && declared.map_or(true, |n| n <= MAX_ANSWER as u64) {
        let mut b = Vec::new();
        // the reader keeps the request's deadline: a console that trickles its body is cut off at the deadline
        if res.into_reader().take(MAX_ANSWER as u64 + 1).read_to_end(&mut b).is_ok() {
            body = Some(b);
        }
    }
    Reply { status, headers, body }
}

impl Transport for HttpTransport {
    fn post(&self, url: &str, headers: &[(&str, &str)], body: &[u8], timeout: Duration) -> Result<Reply, String> {
        let mut req = self.agent.post(url).timeout(timeout);
        for (k, v) in headers {
            req = req.set(k, v);
        }
        match req.send_bytes(body) {
            Ok(res) => Ok(reply_of(res)),
            Err(ureq::Error::Status(_, res)) => Ok(reply_of(res)),
            Err(e) => Err(e.to_string()),
        }
    }
}
