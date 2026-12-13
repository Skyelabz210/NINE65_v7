//! WR-8 (PR #115, issue #94) before/after HTTP framing evidence harness.
//!
//! Two measurements, both on loopback TCP, both integer nanoseconds only:
//!
//! 1. Parser level. `src/http.rs` is compiled into this test crate with
//!    `#[path]` (fhe-service is a binary crate with no library target), and
//!    `read_http_request` / `write_http_response_with_request` are timed on
//!    representative authenticated requests with a 0-byte body, a small JSON
//!    body and a maximum normal ciphertext body (one base64 ciphertext field
//!    at the wire layer's 4 MiB `MAX_CIPHERTEXT_FIELD_LEN`). A thread-local
//!    counting global allocator records allocation calls and requested
//!    bytes on the parsing thread. Every parse asserts the exact method,
//!    path, header map and body; every response write is checked byte for
//!    byte by the reading client.
//!
//! 2. End to end. The real `fhe-service` binary (`CARGO_BIN_EXE_fhe-service`)
//!    is started with tenant credentials and timed per request from first
//!    request byte written to last response byte read, on a fresh connection
//!    each time. Status line and response bytes are asserted identical across
//!    rounds and recorded (status, length, SHA-256) for comparison across
//!    commits. A real `secure_256` session is also created; its encrypt and
//!    maximum-payload decrypt record whatever status the build returns (on
//!    the PR #115 commits the WIRE-Q fail-closed gate refuses dual-RNS
//!    ciphertext export and import, so both are typed refusals there).
//!
//! Keep-alive sequential throughput is not measured: PR #115 removed
//! keep-alive (every response is `Connection: close`). A one-shot request
//! carrying `Connection: keep-alive` records the response header each build
//! sends, so that deliberate behavior change is visible in the evidence.
//!
//! Run:
//!   WR8_OUT_DIR=... cargo test -p fhe-service --release --test wr8_http_perf \
//!     -- --ignored --nocapture --test-threads=1

#[path = "../src/http.rs"]
#[allow(dead_code)]
mod http;

use sha2::{Digest, Sha256};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const ROUNDS: usize = 21;
const SESSION_ID_BOGUS: &str = "00000000000000000000000000000000";
const TENANT: &str = "wr8-bench";
const TENANT_TOKEN: &str = "wr8-bench-token";
const DECRYPT_TOKEN: &str = "wr8-decrypt-token";
/// `crates/fhe-service/src/wire.rs` `MAX_CIPHERTEXT_FIELD_LEN` (identical on
/// both measured commits).
const MAX_CIPHERTEXT_FIELD_LEN: usize = 4 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Thread-local counting allocator
// ---------------------------------------------------------------------------

struct CountingAlloc;

thread_local! {
    static ALLOC_CALLS: Cell<u64> = const { Cell::new(0) };
    static ALLOC_BYTES: Cell<u64> = const { Cell::new(0) };
}

fn note_alloc(size: usize) {
    let _ = ALLOC_CALLS.try_with(|c| c.set(c.get() + 1));
    let _ = ALLOC_BYTES.try_with(|c| c.set(c.get() + size as u64));
}

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        note_alloc(layout.size());
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        note_alloc(layout.size());
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        note_alloc(new_size);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

fn alloc_snapshot() -> (u64, u64) {
    (ALLOC_CALLS.with(|c| c.get()), ALLOC_BYTES.with(|c| c.get()))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn median(values: &[u128]) -> u128 {
    let mut v = values.to_vec();
    v.sort_unstable();
    v[v.len() / 2]
}

fn median_u64(values: &[u64]) -> u64 {
    let mut v = values.to_vec();
    v.sort_unstable();
    v[v.len() / 2]
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut s = String::with_capacity(64);
    for b in digest.iter() {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn json_u128s(values: &[u128]) -> String {
    let parts: Vec<String> = values.iter().map(|v| v.to_string()).collect();
    format!("[{}]", parts.join(","))
}

fn json_u64s(values: &[u64]) -> String {
    let parts: Vec<String> = values.iter().map(|v| v.to_string()).collect();
    format!("[{}]", parts.join(","))
}

fn loadavg() -> String {
    std::fs::read_to_string("/proc/loadavg")
        .unwrap_or_default()
        .trim()
        .to_string()
}

fn out_dir() -> PathBuf {
    PathBuf::from(std::env::var("WR8_OUT_DIR").expect("WR8_OUT_DIR must be set"))
}

/// Deterministic base64-alphabet field of exactly `len` characters.
fn synthetic_b64(len: usize) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::with_capacity(len);
    let mut x: u64 = 0x5752_3894;
    for _ in 0..len {
        x = x
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        s.push(ALPHABET[(x >> 58) as usize] as char);
    }
    s
}

struct Req {
    name: &'static str,
    method: &'static str,
    path: String,
    extra_headers: Vec<(&'static str, String)>,
    body: Vec<u8>,
}

impl Req {
    fn header_list(&self) -> Vec<(String, String)> {
        let mut h = vec![
            ("Host".to_string(), "127.0.0.1".to_string()),
            ("User-Agent".to_string(), "wr8-perf/1".to_string()),
            ("Accept".to_string(), "application/json".to_string()),
            ("x-fhe-tenant-id".to_string(), TENANT.to_string()),
            ("x-fhe-api-token".to_string(), TENANT_TOKEN.to_string()),
        ];
        for (k, v) in &self.extra_headers {
            h.push((k.to_string(), v.clone()));
        }
        if !self.body.is_empty() {
            h.push(("Content-Type".to_string(), "application/json".to_string()));
            h.push(("Content-Length".to_string(), self.body.len().to_string()));
        }
        h
    }

    fn bytes(&self) -> Vec<u8> {
        let mut out = format!("{} {} HTTP/1.1\r\n", self.method, self.path).into_bytes();
        for (k, v) in self.header_list() {
            out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(&self.body);
        out
    }

    fn expected_headers(&self) -> HashMap<String, String> {
        self.header_list()
            .into_iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v))
            .collect()
    }
}

fn representative_requests() -> Vec<Req> {
    let small = br#"{"values":[42]}"#.to_vec();
    let big = format!(
        "{{\"ciphertexts\":[\"{}\"]}}",
        synthetic_b64(MAX_CIPHERTEXT_FIELD_LEN)
    )
    .into_bytes();
    vec![
        Req {
            name: "zero_byte_get_session",
            method: "GET",
            path: format!("/v1/sessions/{SESSION_ID_BOGUS}"),
            extra_headers: vec![],
            body: vec![],
        },
        Req {
            name: "small_json_encrypt",
            method: "POST",
            path: format!("/v1/sessions/{SESSION_ID_BOGUS}/encrypt"),
            extra_headers: vec![],
            body: small,
        },
        Req {
            name: "max_ciphertext_decrypt",
            method: "POST",
            path: format!("/v1/sessions/{SESSION_ID_BOGUS}/decrypt"),
            extra_headers: vec![("x-fhe-decrypt-token", DECRYPT_TOKEN.to_string())],
            body: big,
        },
    ]
}

/// Read one HTTP response framed by its Content-Length. Returns
/// (status, full response bytes).
fn read_response(stream: &mut TcpStream) -> (u16, Vec<u8>) {
    let mut data = Vec::new();
    let mut buf = [0u8; 65536];
    let header_end = loop {
        let n = stream.read(&mut buf).expect("read response");
        assert!(n > 0, "server closed before the response head");
        data.extend_from_slice(&buf[..n]);
        if let Some(p) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            break p;
        }
    };
    let head = std::str::from_utf8(&data[..header_end]).expect("utf8 head");
    let status: u16 = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .expect("status code");
    let content_length: usize = head
        .split("\r\n")
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("content-length") {
                v.trim().parse().ok()
            } else {
                None
            }
        })
        .expect("content-length");
    let total = header_end + 4 + content_length;
    while data.len() < total {
        let n = stream.read(&mut buf).expect("read body");
        assert!(n > 0, "server closed before the declared body length");
        data.extend_from_slice(&buf[..n]);
    }
    assert_eq!(data.len(), total, "unexpected bytes after the response");
    (status, data)
}

fn connection_header(response: &[u8]) -> String {
    let end = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(response.len());
    std::str::from_utf8(&response[..end])
        .unwrap_or("")
        .split("\r\n")
        .find(|l| l.to_ascii_lowercase().starts_with("connection:"))
        .unwrap_or("")
        .to_string()
}

// ---------------------------------------------------------------------------
// Parser-level measurement
// ---------------------------------------------------------------------------

struct ParseRound {
    parse_ns: u128,
    write_ns: u128,
    allocs: u64,
    alloc_bytes: u64,
    response: Vec<u8>,
}

fn parse_round(listener: &TcpListener, req: &Req, wire: &[u8]) -> ParseRound {
    let addr = listener.local_addr().expect("addr");
    let payload = wire.to_vec();
    let client = std::thread::spawn(move || {
        let mut s = TcpStream::connect(addr).expect("connect");
        s.write_all(&payload).expect("client write");
        s.flush().expect("client flush");
        let mut response = Vec::new();
        s.read_to_end(&mut response).expect("client read");
        response
    });
    let (mut stream, _) = listener.accept().expect("accept");
    let mut first = [0u8; 1];
    // Block until the first request byte is readable so the timer measures
    // parsing, not client thread scheduling.
    let _ = stream.peek(&mut first).expect("peek");

    let (c0, b0) = alloc_snapshot();
    let t0 = Instant::now();
    let parsed = http::read_http_request(&mut stream);
    let parse_ns = t0.elapsed().as_nanos();
    let (c1, b1) = alloc_snapshot();
    let parsed = parsed.expect("representative request must parse");
    assert_eq!(parsed.method, req.method);
    assert_eq!(parsed.path, req.path);
    assert_eq!(parsed.headers, req.expected_headers());
    assert_eq!(parsed.body, req.body);

    let response = http::json_response(
        200,
        serde_json::json!({"wr8": "response", "bytes": parsed.body.len()}),
    );
    let t1 = Instant::now();
    http::write_http_response_with_request(&mut stream, &response, &parsed)
        .expect("write response");
    let write_ns = t1.elapsed().as_nanos();
    drop(stream);
    let response = client.join().expect("client thread");
    ParseRound {
        parse_ns,
        write_ns,
        allocs: c1 - c0,
        alloc_bytes: b1 - b0,
        response,
    }
}

fn measure_parser(recs: &mut Vec<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let mut reqs = representative_requests();
    reqs.push(Req {
        name: "zero_byte_get_session_keepalive_requested",
        method: "GET",
        path: format!("/v1/sessions/{SESSION_ID_BOGUS}"),
        extra_headers: vec![("Connection", "keep-alive".to_string())],
        body: vec![],
    });
    for req in &reqs {
        let wire = req.bytes();
        let rounds = if req.name.ends_with("keepalive_requested") {
            1
        } else {
            ROUNDS
        };
        let (mut parse, mut write, mut allocs, mut abytes) = (vec![], vec![], vec![], vec![]);
        let mut response_ref: Option<Vec<u8>> = None;
        for _ in 0..rounds {
            let r = parse_round(&listener, req, &wire);
            parse.push(r.parse_ns);
            write.push(r.write_ns);
            allocs.push(r.allocs);
            abytes.push(r.alloc_bytes);
            match &response_ref {
                Some(prev) => assert_eq!(prev, &r.response, "response bytes changed"),
                None => response_ref = Some(r.response),
            }
        }
        let response = response_ref.expect("response");
        let status: u16 = std::str::from_utf8(&response[9..12])
            .expect("status")
            .parse()
            .expect("status code");
        recs.push(format!(
            "{{\"layer\":\"parser\",\"request\":\"{}\",\"request_bytes\":{},\"body_bytes\":{},\"rounds\":{rounds},\"parse_median_ns\":{},\"parse_samples_ns\":{},\"write_median_ns\":{},\"write_samples_ns\":{},\"parse_alloc_calls_median\":{},\"parse_alloc_calls\":{},\"parse_alloc_bytes_median\":{},\"parse_alloc_bytes\":{},\"parse_result\":\"ok\",\"response_status\":{status},\"response_bytes\":{},\"response_sha256\":\"{}\",\"response_connection_header\":\"{}\"}}",
            req.name,
            wire.len(),
            req.body.len(),
            median(&parse),
            json_u128s(&parse),
            median(&write),
            json_u128s(&write),
            median_u64(&allocs),
            json_u64s(&allocs),
            median_u64(&abytes),
            json_u64s(&abytes),
            response.len(),
            sha256_hex(&response),
            connection_header(&response)
        ));
        println!(
            "| parser | {} | {} B | parse {} ns | write {} ns | allocs {} / {} B | {} |",
            req.name,
            wire.len(),
            median(&parse),
            median(&write),
            median_u64(&allocs),
            median_u64(&abytes),
            connection_header(&response)
        );
    }
}

// ---------------------------------------------------------------------------
// End-to-end measurement through the real binary
// ---------------------------------------------------------------------------

struct Service {
    child: Child,
    port: u16,
}

impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start_service() -> Service {
    let port = {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind probe");
        l.local_addr().expect("addr").port()
    };
    let log = std::fs::File::create(out_dir().join(format!("fhe_service_{port}.log")))
        .expect("service log");
    let child = Command::new(env!("CARGO_BIN_EXE_fhe-service"))
        .env("FHE_SERVICE_HOST", "127.0.0.1")
        .env("FHE_SERVICE_PORT", port.to_string())
        .env("FHE_TENANT_TOKENS", format!("{TENANT}={TENANT_TOKEN}"))
        .env("FHE_API_TOKEN", "wr8-internal-router-token")
        .env("FHE_ENABLE_DECRYPT", "1")
        .env("FHE_DECRYPT_TOKEN", DECRYPT_TOKEN)
        .env("FHE_RATE_LIMIT_PER_MINUTE", "100000000")
        .stdout(Stdio::null())
        .stderr(Stdio::from(log))
        .spawn()
        .expect("spawn fhe-service");
    let started = Instant::now();
    loop {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "fhe-service did not start listening"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    Service { child, port }
}

fn roundtrip(port: u16, wire: &[u8]) -> (u128, u16, Vec<u8>) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).expect("connect service");
    s.set_read_timeout(Some(Duration::from_secs(120)))
        .expect("timeout");
    let t0 = Instant::now();
    s.write_all(wire).expect("write request");
    let (status, response) = read_response(&mut s);
    let ns = t0.elapsed().as_nanos();
    (ns, status, response)
}

fn body_of(response: &[u8]) -> &[u8] {
    let p = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("head end");
    &response[p + 4..]
}

fn e2e_record(
    recs: &mut Vec<String>,
    name: &str,
    wire_len: usize,
    samples: &[u128],
    status: u16,
    response: &[u8],
    exact: bool,
) {
    let digest = if exact {
        format!("\"{}\"", sha256_hex(response))
    } else {
        "null".to_string()
    };
    recs.push(format!(
        "{{\"layer\":\"end_to_end\",\"request\":\"{name}\",\"request_bytes\":{wire_len},\"rounds\":{},\"roundtrip_median_ns\":{},\"roundtrip_samples_ns\":{},\"response_status\":{status},\"response_bytes\":{},\"response_exact_across_rounds\":{exact},\"response_sha256\":{digest},\"response_connection_header\":\"{}\"}}",
        samples.len(),
        median(samples),
        json_u128s(samples),
        response.len(),
        connection_header(response)
    ));
    println!(
        "| e2e | {name} | {wire_len} B | {} ns | status {status} | {} B |",
        median(samples),
        response.len()
    );
}

/// Time `ROUNDS` round trips of one request. Status must be identical in
/// every round; whether the full response bytes were identical is recorded
/// (an encrypt that succeeds returns fresh randomness each time).
fn timed_rounds(port: u16, wire: &[u8]) -> (Vec<u128>, u16, Vec<u8>, bool) {
    let mut samples = vec![];
    let mut reference: Option<(u16, Vec<u8>)> = None;
    let mut exact = true;
    for _ in 0..ROUNDS {
        let (ns, status, response) = roundtrip(port, wire);
        samples.push(ns);
        match &reference {
            Some((s, r)) => {
                assert_eq!(*s, status, "status changed between rounds");
                if r != &response {
                    exact = false;
                }
            }
            None => reference = Some((status, response)),
        }
    }
    let (status, response) = reference.expect("response");
    (samples, status, response, exact)
}

fn measure_end_to_end(recs: &mut Vec<String>) {
    let svc = start_service();

    // Authenticated requests against an absent session: framing + auth +
    // routing + (for decrypt) JSON body parse and wire validation.
    for req in representative_requests() {
        let wire = req.bytes();
        let (samples, status, response, exact) = timed_rounds(svc.port, &wire);
        assert!(exact, "{}: deterministic response changed", req.name);
        e2e_record(
            recs,
            req.name,
            wire.len(),
            &samples,
            status,
            &response,
            exact,
        );
    }

    // One-shot keep-alive request: records which Connection header the build
    // answers with.
    let ka = Req {
        name: "zero_byte_get_session_keepalive_requested",
        method: "GET",
        path: format!("/v1/sessions/{SESSION_ID_BOGUS}"),
        extra_headers: vec![("Connection", "keep-alive".to_string())],
        body: vec![],
    };
    let wire = ka.bytes();
    let (ns, status, response) = roundtrip(svc.port, &wire);
    e2e_record(recs, ka.name, wire.len(), &[ns], status, &response, true);

    // A real secure_256 session. On commits where the WIRE-Q fail-closed
    // gate disables dual-RNS ciphertext export/import, encrypt and decrypt
    // return their typed refusal; the evidence records whatever status the
    // build returns rather than assuming success.
    let create = Req {
        name: "create_session_secure_256",
        method: "POST",
        path: "/v1/sessions".to_string(),
        extra_headers: vec![],
        body: br#"{"config":"secure_256"}"#.to_vec(),
    };
    let wire = create.bytes();
    let (ns, status, response) = roundtrip(svc.port, &wire);
    assert_eq!(status, 201, "session creation");
    let created: serde_json::Value = serde_json::from_slice(body_of(&response)).expect("json");
    let session_id = created["session_id"]
        .as_str()
        .expect("session_id")
        .to_string();
    e2e_record(
        recs,
        create.name,
        wire.len(),
        &[ns],
        status,
        &response,
        false,
    );

    let get = Req {
        name: "real_session_zero_byte_get",
        method: "GET",
        path: format!("/v1/sessions/{session_id}"),
        extra_headers: vec![],
        body: vec![],
    };
    let wire = get.bytes();
    let (samples, status, response, exact) = timed_rounds(svc.port, &wire);
    e2e_record(
        recs,
        get.name,
        wire.len(),
        &samples,
        status,
        &response,
        exact,
    );

    let encrypt = Req {
        name: "real_session_small_json_encrypt",
        method: "POST",
        path: format!("/v1/sessions/{session_id}/encrypt"),
        extra_headers: vec![],
        body: br#"{"values":[42]}"#.to_vec(),
    };
    let wire = encrypt.bytes();
    let (samples, enc_status, enc_response, exact) = timed_rounds(svc.port, &wire);
    e2e_record(
        recs,
        encrypt.name,
        wire.len(),
        &samples,
        enc_status,
        &enc_response,
        exact,
    );

    let synthetic = Req {
        name: "real_session_max_ciphertext_decrypt_synthetic_field",
        method: "POST",
        path: format!("/v1/sessions/{session_id}/decrypt"),
        extra_headers: vec![("x-fhe-decrypt-token", DECRYPT_TOKEN.to_string())],
        body: format!(
            "{{\"ciphertexts\":[\"{}\"]}}",
            synthetic_b64(MAX_CIPHERTEXT_FIELD_LEN)
        )
        .into_bytes(),
    };
    let wire = synthetic.bytes();
    let (samples, status, response, exact) = timed_rounds(svc.port, &wire);
    e2e_record(
        recs,
        synthetic.name,
        wire.len(),
        &samples,
        status,
        &response,
        exact,
    );

    if enc_status == 200 {
        let v: serde_json::Value = serde_json::from_slice(body_of(&enc_response)).expect("json");
        let ct = v["ciphertexts"][0]
            .as_str()
            .expect("ciphertext")
            .to_string();
        let decrypt = Req {
            name: "real_session_real_ciphertext_decrypt",
            method: "POST",
            path: format!("/v1/sessions/{session_id}/decrypt"),
            extra_headers: vec![("x-fhe-decrypt-token", DECRYPT_TOKEN.to_string())],
            body: format!("{{\"ciphertexts\":[\"{ct}\"]}}").into_bytes(),
        };
        let wire = decrypt.bytes();
        let (samples, status, response, exact) = timed_rounds(svc.port, &wire);
        assert_eq!(status, 200, "decrypt of an issued ciphertext");
        let v: serde_json::Value = serde_json::from_slice(body_of(&response)).expect("json");
        assert_eq!(v["values"][0].as_u64(), Some(42), "decrypt value");
        e2e_record(
            recs,
            decrypt.name,
            wire.len(),
            &samples,
            status,
            &response,
            exact,
        );
        recs.push(format!(
            "{{\"layer\":\"end_to_end\",\"request\":\"real_session_ciphertext_field\",\"ciphertext_b64_chars\":{}}}",
            ct.len()
        ));
    } else {
        recs.push(format!(
            "{{\"layer\":\"end_to_end\",\"request\":\"real_session_real_ciphertext_decrypt\",\"not_applicable\":\"encrypt returned status {enc_status}; no issued ciphertext exists to decrypt on this build\"}}"
        ));
    }
    drop(svc);
}

#[test]
#[ignore = "WR-8 evidence: timing measurement; run explicitly with --ignored --nocapture"]
fn wr8_http_measure() {
    let load_start = loadavg();
    println!("WR-8 http measure: loadavg at start: {load_start}");
    let mut recs = Vec::new();
    measure_parser(&mut recs);
    measure_end_to_end(&mut recs);
    let load_end = loadavg();
    println!("WR-8 http measure: loadavg at end: {load_end}");
    let label = std::env::var("WR8_RUN_LABEL").unwrap_or_else(|_| "run".to_string());
    let build = if cfg!(debug_assertions) {
        "debug-assertions"
    } else {
        "plain-release"
    };
    let out = format!(
        "{{\"schema\":\"wr8-http-perf-v1\",\"run_label\":\"{label}\",\"build_mode\":\"{build}\",\"rounds\":{ROUNDS},\"unit\":\"nanoseconds\",\"loadavg_start\":\"{load_start}\",\"loadavg_end\":\"{load_end}\",\"records\":[\n{}\n]}}\n",
        recs.join(",\n")
    );
    let dir = out_dir();
    std::fs::create_dir_all(&dir).expect("out dir");
    let path = dir.join(format!("http_{label}.json"));
    std::fs::write(&path, out).expect("write results");
    println!("WR-8 http results written to {}", path.display());
}
