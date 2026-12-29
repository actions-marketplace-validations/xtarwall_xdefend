//! The Xtarwall console plug-in for the XDefend Rust guard, ported from console/console.js through the Go and Python
//! ports: the ONLY part of XDefend for Rust that talks to the network, kept in its own crate so the guard (`xdefend`)
//! has no network code at all.
//!
//! ```no_run
//! use std::sync::Arc;
//! let rep = xdefend_console::ConsoleReporter::new(xdefend_console::ConsoleOptions {
//!     console_url: "https://console.example".into(),
//!     org_id: "00000000-0000-4000-8000-000000000000".into(),
//!     trip_key: std::env::var("XTARWALL_TRIP_KEY").unwrap(),
//!     ..Default::default()
//! })
//! .unwrap();
//! let g = xdefend::XDefend::new(xdefend::Options { reporter: Some(Arc::new(rep)), ..Default::default() });
//! # let _ = g;
//! ```
//!
//! What `ConsoleReporter` does:
//!
//! - each rule match the guard hands over becomes a minimal signed event (rule id, action, count, method, path without
//!   query or `;params`, IP / ASN / country, user agent, time) POSTed to `<console>/api/defend/event`;
//! - every `pull_seconds` (default 30; 0 = never) it POSTs a signed pull to `<console>/api/defend/pull`;
//! - the console's answers are HMAC-signed. An answer is handed to the guard ONLY when its signature verifies (over the
//!   exact body, inside +-5 minutes, with the key derived from your trip key), it names your org and it is at most
//!   1 MB; each field it carries (mode, toggles, block list, slam list) applies only when not older than the newest
//!   answer that carried that field (a pull answer with an older field asks for one early re-pull in 1 s). The guard
//!   then bounds what it applies again (only a guard with `Trap::slam` applies the slam list);
//! - each slam action the guard hands over (`rule_slammed` / `slam_blocked`) becomes a signed event POSTed to
//!   `<console>/api/defend/trap`, retried at most 3 times with the same event id;
//! - it never sits in the request path: every call queues work for the reporter's own threads, every POST has one
//!   deadline over the whole exchange including the answer body (`timeout_ms`), at most `max_in_flight` POSTs run at
//!   once (one slot is kept for the pull; the rest wait in one FIFO and a finishing POST hands its slot to the oldest),
//!   repeats of one (rule, action, source key) within `coalesce_ms` ride along as one event with a count (at most 5,000
//!   sources waiting, 312 from one IPv4 /24 or IPv6 /48 and 500 from one /16 or /32), a 429 / 5xx / unreachable console
//!   is retried at most 3 times with the same event id, then dropped (`on_error`); drops at a cap reach `on_error` once
//!   a second with a count, never on the request thread.
//!
//! `DecoyReporter` sends one signed report per decoy touch to the report URL from your decoy mint response (see its
//! docs for its caps). It never contacts the source of a request or anyone else: the only traffic is to the URLs you
//! configure, with no environment proxy and no redirect followed. The trip key stays on your server.
#![forbid(unsafe_code)]
#![allow(clippy::type_complexity)]

mod console;
mod decoy;
mod sender;
mod transport;
mod trip_release;
mod wire;

/// OTLP/HTTP logs and syslog RFC 5424 over TLS exporters (cargo feature `exporters`, default off).
#[cfg(feature = "exporters")]
pub mod exporters;

pub use console::{ConsoleOptions, ConsoleReporter};
pub use decoy::{DecoyOptions, DecoyReporter, DecoyTouch};
pub use transport::{HttpTransport, Reply, Transport};
pub use trip_release::{
    TripRelease, TripReleaseSent, TripReleaseSource, TripReleaseTrip, DEFEND_ORG_HEADER,
};
pub use wire::{DECOY_SIGNATURE_HEADER, DEFEND_KEY_CONTEXT, MAX_ANSWER, SIGNATURE_HEADER, TOLERANCE_SECONDS};
