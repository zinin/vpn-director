use std::fmt;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use rustls::{ClientConfig, ClientConnection, StreamOwned};
use rustls_pki_types::ServerName;
use serde::{Deserialize, Serialize};

use crate::config::{RouterTarget, Scheme};
use crate::tofu::{CertMismatch, TofuVerifier};

pub const MAX_RESPONSE_BYTES: usize = 256 * 1024;
const MAX_HEADER_BYTES: usize = 16 * 1024;
pub const EXPECTED_SERVICE: &str = "vpn-director";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
// The router answers /api/self within about 2 s even when its platform call is
// slow (it waits at most 2 s for it and otherwise answers from its last tunnel
// list or degraded).
const POLL_TIMEOUT: Duration = Duration::from_secs(5);
// Covers the router's applyDeadline (ApplyTimeout 5 min + 60 s slack) and the
// platform refresh after a route change; a shorter wait reports an error for a
// change the router still applies.
const MUTATION_TIMEOUT: Duration = Duration::from_secs(420);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteInfo {
    pub id: String,
    #[serde(rename = "type")]
    pub route_type: String,
    pub connected: bool,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfStatus {
    pub service: String,
    pub ip: String,
    pub active: bool,
    pub paused: bool,
    pub stopped: bool,
    pub route: String,
    pub effective_route: String,
    pub failover: bool,
    #[serde(default)]
    pub routes: Vec<RouteInfo>,
    #[serde(default)]
    pub tunnels_degraded: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusOutcome {
    pub status: SelfStatus,
    pub observed_cert_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiError {
    NotAllowed {
        ip: String,
        observed_cert_sha256: Option<String>,
    },
    Ipv4Required,
    RouterStopped,
    RateLimited,
    CertMismatch(CertMismatch),
    UnexpectedServer(String),
    HttpError {
        status: u16,
        message: String,
    },
    Transport(String),
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ApiError::NotAllowed { ip, .. } => write!(f, "not allowed for {ip}"),
            ApiError::Ipv4Required => f.write_str("IPv4 connection required"),
            ApiError::RouterStopped => f.write_str("VPN Director is stopped on router"),
            ApiError::RateLimited => f.write_str("too many requests"),
            ApiError::CertMismatch(m) => write!(f, "{m}"),
            ApiError::UnexpectedServer(msg) => write!(f, "unexpected server: {msg}"),
            ApiError::HttpError { status, message } => write!(f, "HTTP {status}: {message}"),
            ApiError::Transport(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for ApiError {}

#[derive(Debug, Deserialize)]
struct ErrorEnvelope {
    #[serde(default)]
    service: String,
    #[serde(default)]
    error: String,
    #[serde(default)]
    ip: String,
    #[serde(default)]
    message: String,
}

#[derive(Debug, Serialize)]
struct RouteRequest<'a> {
    route: &'a str,
}

#[derive(Debug, Clone)]
pub struct RouterClient {
    target: RouterTarget,
    pinned_sha256: Option<String>,
}

impl RouterClient {
    pub fn new(target: RouterTarget, pinned_sha256: Option<String>) -> Self {
        Self {
            target,
            pinned_sha256,
        }
    }

    pub fn get_status(&self, refresh: bool) -> Result<StatusOutcome, ApiError> {
        let path = if refresh {
            "/api/self?refresh=1"
        } else {
            "/api/self"
        };
        let (status_code, body, observed) = self.request("GET", path, None, POLL_TIMEOUT)?;

        if status_code == 200 {
            let status: SelfStatus = serde_json::from_slice(&body)
                .map_err(|_| ApiError::UnexpectedServer("non-JSON response from router".into()))?;
            if status.service != EXPECTED_SERVICE {
                return Err(ApiError::UnexpectedServer(
                    "endpoint is not VPN Director".into(),
                ));
            }
            return Ok(StatusOutcome {
                status,
                observed_cert_sha256: observed,
            });
        }

        Err(map_error_response(
            status_code,
            &body,
            observed,
            self.pinned_sha256.is_none(),
        ))
    }

    pub fn pause(&self) -> Result<(), ApiError> {
        self.post_mutation("/api/self/pause", None)
    }

    pub fn resume(&self) -> Result<(), ApiError> {
        self.post_mutation("/api/self/resume", None)
    }

    pub fn set_route(&self, route: &str) -> Result<(), ApiError> {
        let payload = serde_json::to_vec(&RouteRequest { route })
            .map_err(|e| ApiError::Transport(e.to_string()))?;
        self.post_mutation("/api/self/route", Some(&payload))
    }

    fn post_mutation(&self, path: &str, body: Option<&[u8]>) -> Result<(), ApiError> {
        let (status_code, resp_body, _) = self.request("POST", path, body, MUTATION_TIMEOUT)?;
        if status_code == 200 {
            return Ok(());
        }
        Err(map_error_response(status_code, &resp_body, None, false))
    }

    fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        io_timeout: Duration,
    ) -> Result<(u16, Vec<u8>, Option<String>), ApiError> {
        let tcp = connect_ipv4(&self.target, CONNECT_TIMEOUT, io_timeout)?;
        let raw_req = build_http11_request(&self.target, method, path, body);

        match self.target.scheme {
            Scheme::Http => {
                let mut stream = tcp;
                stream
                    .write_all(&raw_req)
                    .and_then(|_| stream.flush())
                    .map_err(|e| ApiError::Transport(e.to_string()))?;
                let (code, resp_body) = read_http11_response(&mut stream)?;
                Ok((code, resp_body, None))
            }
            Scheme::Https => {
                let verifier = Arc::new(TofuVerifier::new(self.pinned_sha256.clone()));
                let provider = Arc::new(rustls::crypto::ring::default_provider());
                let verifier_dyn: Arc<dyn rustls::client::danger::ServerCertVerifier> =
                    verifier.clone();
                let mut tls_cfg = ClientConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .map_err(|e| ApiError::Transport(e.to_string()))?
                    .dangerous()
                    .with_custom_certificate_verifier(verifier_dyn)
                    .with_no_client_auth();
                tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

                let server_name = ServerName::try_from(self.target.host.clone())
                    .map_err(|e| ApiError::Transport(format!("invalid server name: {e}")))?;
                let conn = ClientConnection::new(Arc::new(tls_cfg), server_name)
                    .map_err(|e| ApiError::Transport(e.to_string()))?;
                let mut stream = StreamOwned::new(conn, tcp);

                if let Err(err) = stream.write_all(&raw_req).and_then(|_| stream.flush()) {
                    if let Some(m) = verifier.mismatch() {
                        return Err(ApiError::CertMismatch(m));
                    }
                    return Err(ApiError::Transport(err.to_string()));
                }

                let res = read_http11_response(&mut stream);
                if let Some(m) = verifier.mismatch() {
                    return Err(ApiError::CertMismatch(m));
                }
                let (code, resp_body) = res?;
                Ok((code, resp_body, verifier.observed_sha256()))
            }
        }
    }
}

fn map_error_response(
    status: u16,
    body: &[u8],
    observed_cert: Option<String>,
    allow_tofu_pin: bool,
) -> ApiError {
    if let Ok(env) = serde_json::from_slice::<ErrorEnvelope>(body) {
        if env.service == EXPECTED_SERVICE {
            match env.error.as_str() {
                "not_allowed" => {
                    return ApiError::NotAllowed {
                        ip: env.ip,
                        observed_cert_sha256: if allow_tofu_pin { observed_cert } else { None },
                    };
                }
                "ipv4_required" => return ApiError::Ipv4Required,
                "vpn_stopped" => return ApiError::RouterStopped,
                "rate_limited" => return ApiError::RateLimited,
                _ => {}
            }
        }
        if status == 409 && env.error == "vpn_stopped" {
            return ApiError::RouterStopped;
        }
        if status == 429 && env.error == "rate_limited" {
            return ApiError::RateLimited;
        }
        let msg = if !env.message.is_empty() {
            env.message
        } else if !env.error.is_empty() {
            env.error
        } else {
            format!("HTTP {status}")
        };
        if allow_tofu_pin && env.service != EXPECTED_SERVICE {
            return ApiError::UnexpectedServer(msg);
        }
        return ApiError::HttpError {
            status,
            message: msg,
        };
    }
    if allow_tofu_pin {
        return ApiError::UnexpectedServer(format!("unexpected HTTP {status} response"));
    }
    ApiError::HttpError {
        status,
        message: format!("HTTP {status}"),
    }
}

fn build_http11_request(
    target: &RouterTarget,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
) -> Vec<u8> {
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: vpn-director-tray\r\nAccept: application/json\r\nConnection: close\r\n",
        target.authority()
    );
    if method == "POST" {
        req.push_str("X-VPN-Director-Self: 1\r\n");
    }
    if let Some(bytes) = body {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", bytes.len()));
    } else if method == "POST" {
        req.push_str("Content-Length: 0\r\n");
    }
    req.push_str("\r\n");

    let mut out = req.into_bytes();
    if let Some(bytes) = body {
        out.extend_from_slice(bytes);
    }
    out
}

pub fn filter_ipv4_addrs(addrs: Vec<SocketAddr>) -> Result<Vec<SocketAddr>, ApiError> {
    let v4: Vec<SocketAddr> = addrs.into_iter().filter(|a| a.is_ipv4()).collect();
    if v4.is_empty() {
        return Err(ApiError::Transport(
            "no IPv4 address resolved for router".into(),
        ));
    }
    Ok(v4)
}

fn connect_ipv4(
    target: &RouterTarget,
    connect_timeout: Duration,
    io_timeout: Duration,
) -> Result<TcpStream, ApiError> {
    let resolved: Vec<SocketAddr> = (target.host.as_str(), target.port)
        .to_socket_addrs()
        .map_err(|e| ApiError::Transport(format!("resolve {}: {e}", target.host)))?
        .collect();
    let v4_addrs = filter_ipv4_addrs(resolved)?;

    let mut last_err = None;
    for addr in v4_addrs {
        match TcpStream::connect_timeout(&addr, connect_timeout) {
            Ok(stream) => {
                stream
                    .set_read_timeout(Some(io_timeout))
                    .map_err(|e| ApiError::Transport(e.to_string()))?;
                stream
                    .set_write_timeout(Some(io_timeout))
                    .map_err(|e| ApiError::Transport(e.to_string()))?;
                return Ok(stream);
            }
            Err(err) => last_err = Some(err),
        }
    }
    Err(ApiError::Transport(
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "connection failed".into()),
    ))
}

pub fn read_http11_response<R: Read>(reader: &mut R) -> Result<(u16, Vec<u8>), ApiError> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];

    let (status, header_len, content_length, is_chunked) = loop {
        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut resp = httparse::Response::new(&mut headers);
        match resp.parse(&buf) {
            Ok(httparse::Status::Complete(hlen)) => {
                let code = resp
                    .code
                    .ok_or_else(|| ApiError::UnexpectedServer("missing HTTP status code".into()))?;
                let mut content_len: Option<usize> = None;
                let mut chunked = false;
                for h in resp.headers {
                    if h.name.eq_ignore_ascii_case("content-length") {
                        if let Ok(s) = std::str::from_utf8(h.value) {
                            content_len = s.trim().parse::<usize>().ok();
                        }
                    } else if h.name.eq_ignore_ascii_case("transfer-encoding") {
                        if let Ok(s) = std::str::from_utf8(h.value) {
                            if s.to_ascii_lowercase().contains("chunked") {
                                chunked = true;
                            }
                        }
                    }
                }
                break (code, hlen, content_len, chunked);
            }
            Ok(httparse::Status::Partial) => {}
            Err(e) => {
                return Err(ApiError::UnexpectedServer(format!(
                    "malformed HTTP response: {e}"
                )));
            }
        }

        if buf.len() >= MAX_HEADER_BYTES {
            return Err(ApiError::UnexpectedServer("HTTP headers too large".into()));
        }
        let n = read_ignoring_unexpected_eof(reader, &mut chunk)?;
        if n == 0 {
            return Err(ApiError::Transport("unexpected EOF reading headers".into()));
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let leftover = buf.split_off(header_len);

    if is_chunked {
        let mut chained = io::Cursor::new(leftover).chain(reader);
        let decoded = decode_chunked(&mut chained)?;
        return Ok((status, decoded));
    }

    if let Some(cl) = content_length {
        if cl > MAX_RESPONSE_BYTES {
            return Err(ApiError::UnexpectedServer("response body too large".into()));
        }
        let mut body = leftover;
        if body.len() > cl {
            body.truncate(cl);
        }
        while body.len() < cl {
            let need = (cl - body.len()).min(chunk.len());
            let n = read_ignoring_unexpected_eof(reader, &mut chunk[..need])?;
            if n == 0 {
                return Err(ApiError::Transport("truncated HTTP response body".into()));
            }
            body.extend_from_slice(&chunk[..n]);
        }
        return Ok((status, body));
    }

    // Fallback: read until connection closes, capped at MAX_RESPONSE_BYTES.
    let mut body = leftover;
    if body.len() > MAX_RESPONSE_BYTES {
        return Err(ApiError::UnexpectedServer("response body too large".into()));
    }
    loop {
        let n = read_ignoring_unexpected_eof(reader, &mut chunk)?;
        if n == 0 {
            break;
        }
        if body.len() + n > MAX_RESPONSE_BYTES {
            return Err(ApiError::UnexpectedServer("response body too large".into()));
        }
        body.extend_from_slice(&chunk[..n]);
    }
    Ok((status, body))
}

fn read_ignoring_unexpected_eof<R: Read>(
    reader: &mut R,
    buf: &mut [u8],
) -> Result<usize, ApiError> {
    match reader.read(buf) {
        Ok(n) => Ok(n),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(0),
        Err(e) => Err(ApiError::Transport(e.to_string())),
    }
}

fn read_line_crlf<R: Read>(reader: &mut R) -> Result<String, ApiError> {
    let mut line = Vec::with_capacity(64);
    let mut byte = [0u8; 1];
    loop {
        let n = read_ignoring_unexpected_eof(reader, &mut byte)?;
        if n == 0 {
            return Err(ApiError::Transport("unexpected EOF in chunked body".into()));
        }
        line.push(byte[0]);
        if line.len() > 256 {
            return Err(ApiError::UnexpectedServer("chunk header too long".into()));
        }
        if line.ends_with(b"\r\n") {
            line.truncate(line.len() - 2);
            return String::from_utf8(line)
                .map_err(|_| ApiError::UnexpectedServer("invalid UTF-8 in chunk size".into()));
        }
    }
}

fn decode_chunked<R: Read>(reader: &mut R) -> Result<Vec<u8>, ApiError> {
    let mut out = Vec::new();
    loop {
        let size_line = read_line_crlf(reader)?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(hex_part, 16)
            .map_err(|_| ApiError::UnexpectedServer("invalid chunk size".into()))?;
        if size == 0 {
            break;
        }
        if out.len().saturating_add(size) > MAX_RESPONSE_BYTES {
            return Err(ApiError::UnexpectedServer("response body too large".into()));
        }
        let start = out.len();
        out.resize(start + size, 0);
        reader
            .read_exact(&mut out[start..])
            .map_err(|e| ApiError::Transport(e.to_string()))?;
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .map_err(|e| ApiError::Transport(e.to_string()))?;
        if crlf != *b"\r\n" {
            return Err(ApiError::UnexpectedServer(
                "invalid chunk terminator".into(),
            ));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Scheme;
    use crate::tofu::sha256_hex;
    use rustls::pki_types::PrivatePkcs8KeyDer;
    use rustls::{ServerConfig, ServerConnection, StreamOwned};
    use std::io::{BufReader, Cursor, Write};
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6, TcpListener};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread;

    struct TestTlsServer {
        port: u16,
        fp: String,
        stop: Arc<AtomicBool>,
        handle: Option<thread::JoinHandle<()>>,
    }

    impl TestTlsServer {
        fn spawn<F>(cert: rcgen::CertifiedKey, count: usize, handler: F) -> Self
        where
            F: Fn(&str, &str, &str) -> (u16, &'static str, String) + Send + Sync + 'static,
        {
            let fp = sha256_hex(cert.cert.der().as_ref());
            let key = PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into();
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let server_cfg = Arc::new(
                ServerConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(vec![cert.cert.der().clone()], key)
                    .unwrap(),
            );
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let handler = Arc::new(handler);
            let stop = Arc::new(AtomicBool::new(false));
            let stop_flag = Arc::clone(&stop);

            let handle = thread::spawn(move || {
                for _ in 0..count {
                    let Ok((tcp, _)) = listener.accept() else {
                        break;
                    };
                    if stop_flag.load(Ordering::Relaxed) {
                        break;
                    }
                    let conn = ServerConnection::new(Arc::clone(&server_cfg)).unwrap();
                    let mut tls = StreamOwned::new(conn, tcp);
                    let mut buf = [0u8; 4096];
                    let n = match tls.read(&mut buf) {
                        Ok(n) if n > 0 => n,
                        _ => continue,
                    };
                    let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let (head, body) = req.split_once("\r\n\r\n").unwrap_or((&req, ""));
                    let first_line = head.lines().next().unwrap_or("");
                    let (status, ct, resp_body) = handler(first_line, head, body);
                    let resp = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                        resp_body.len()
                    );
                    let _ = tls.write_all(resp.as_bytes());
                    let _ = tls.flush();
                }
            });

            Self {
                port,
                fp,
                stop,
                handle: Some(handle),
            }
        }

        fn target(&self) -> RouterTarget {
            RouterTarget {
                scheme: Scheme::Https,
                host: "127.0.0.1".into(),
                port: self.port,
            }
        }
    }

    impl Drop for TestTlsServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            let _ = TcpStream::connect(("127.0.0.1", self.port));
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }

    #[test]
    fn get_status_tofu_pins_on_valid_vpn_director_200() {
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let body = r#"{"service":"vpn-director","ip":"192.168.50.10","active":true,"paused":false,"stopped":false,"route":"xray","effective_route":"xray","failover":false,"routes":[{"id":"xray","type":"xray","connected":true,"description":""}],"tunnels_degraded":false}"#;
        let srv = TestTlsServer::spawn(cert, 1, move |line, _, _| {
            assert!(line.starts_with("GET /api/self HTTP/1.1"));
            (200, "application/json", body.into())
        });

        let client = RouterClient::new(srv.target(), None);
        let outcome = client.get_status(false).unwrap();
        assert_eq!(outcome.status.ip, "192.168.50.10");
        assert!(outcome.status.active);
        assert_eq!(
            outcome.observed_cert_sha256.as_deref(),
            Some(srv.fp.as_str())
        );
    }

    #[test]
    fn get_status_tofu_pins_on_valid_vpn_director_403_not_allowed() {
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let srv = TestTlsServer::spawn(cert, 1, |_, _, _| {
            (
                403,
                "application/json",
                r#"{"service":"vpn-director","error":"not_allowed","ip":"192.168.50.10","message":"not enabled"}"#.into(),
            )
        });

        let client = RouterClient::new(srv.target(), None);
        let err = client.get_status(false).unwrap_err();
        assert_eq!(
            err,
            ApiError::NotAllowed {
                ip: "192.168.50.10".into(),
                observed_cert_sha256: Some(srv.fp.clone()),
            }
        );
    }

    #[test]
    fn get_status_foreign_https_server_never_returns_pin() {
        for (ct, payload) in [
            ("text/html", "<html>Router Admin</html>"),
            ("application/json", r#"{"ok":true}"#),
        ] {
            let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
            let payload_owned = payload.to_string();
            let srv =
                TestTlsServer::spawn(cert, 1, move |_, _, _| (200, ct, payload_owned.clone()));

            let client = RouterClient::new(srv.target(), None);
            let err = client.get_status(false).unwrap_err();
            assert!(
                matches!(err, ApiError::UnexpectedServer(_)),
                "expected UnexpectedServer for {payload}, got {err:?}"
            );
        }
    }

    #[test]
    fn get_status_pinned_cert_mismatch_returns_cert_mismatch() {
        let cert_a = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let cert_b = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let fp_a = sha256_hex(cert_a.cert.der().as_ref());
        let srv = TestTlsServer::spawn(cert_b, 1, |_, _, _| (200, "application/json", "{}".into()));

        let client = RouterClient::new(srv.target(), Some(fp_a.clone()));
        let err = client.get_status(false).unwrap_err();
        assert_eq!(
            err,
            ApiError::CertMismatch(CertMismatch {
                expected: fp_a,
                actual: srv.fp.clone(),
            })
        );
    }

    #[test]
    fn mutations_send_csrf_header_and_json_content_type() {
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let srv = TestTlsServer::spawn(cert, 4, |line, head, body| {
            let lower = head.to_ascii_lowercase();
            assert!(
                lower.contains("x-vpn-director-self: 1"),
                "missing CSRF header in {head}"
            );
            if line.starts_with("POST /api/self/pause") {
                (200, "application/json", r#"{"ok":true}"#.into())
            } else if line.starts_with("POST /api/self/resume") {
                (
                    409,
                    "application/json",
                    r#"{"service":"vpn-director","error":"vpn_stopped","message":"stopped"}"#
                        .into(),
                )
            } else if line.starts_with("POST /api/self/route") {
                assert!(
                    lower.contains("content-type: application/json"),
                    "missing JSON content-type in {head}"
                );
                if body.contains("wgc1") {
                    (200, "application/json", r#"{"ok":true}"#.into())
                } else {
                    (
                        429,
                        "application/json",
                        r#"{"service":"vpn-director","error":"rate_limited","message":"slow down"}"#.into(),
                    )
                }
            } else {
                (404, "application/json", r#"{"error":"not found"}"#.into())
            }
        });

        let client = RouterClient::new(srv.target(), Some(srv.fp.clone()));
        client.pause().unwrap();
        assert_eq!(client.resume().unwrap_err(), ApiError::RouterStopped);
        client.set_route("wgc1").unwrap();
        assert_eq!(
            client.set_route("ovpnc1").unwrap_err(),
            ApiError::RateLimited
        );
    }

    #[test]
    fn ipv4_only_resolver_filters_out_ipv6() {
        let v6 = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 8444, 0, 0));
        let v4 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 168, 50, 1), 8444));
        assert_eq!(filter_ipv4_addrs(vec![v6, v4]).unwrap(), vec![v4]);
        assert!(filter_ipv4_addrs(vec![v6]).is_err());
    }

    #[test]
    fn chunked_and_content_length_http11_parsing() {
        let raw_cl = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"ok\":true}";
        let mut r = BufReader::new(Cursor::new(&raw_cl[..]));
        let (st, body) = read_http11_response(&mut r).unwrap();
        assert_eq!(st, 200);
        assert_eq!(body, br#"{"ok":true}"#);

        let raw_chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{\"ok\"\r\n6\r\n:true}\r\n0\r\n\r\n";
        let mut r2 = BufReader::new(Cursor::new(&raw_chunked[..]));
        let (st2, body2) = read_http11_response(&mut r2).unwrap();
        assert_eq!(st2, 200);
        assert_eq!(body2, br#"{"ok":true}"#);

        let big = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
            MAX_RESPONSE_BYTES + 1,
            "a".repeat(MAX_RESPONSE_BYTES + 1)
        );
        let mut r3 = BufReader::new(Cursor::new(big.into_bytes()));
        assert!(read_http11_response(&mut r3).is_err());
    }

    #[test]
    fn get_status_500_without_service_marker_is_http_error_when_pinned_and_unexpected_when_unpinned(
    ) {
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let srv = TestTlsServer::spawn(cert, 2, |_, _, _| {
            (
                500,
                "application/json",
                r#"{"error":"failed to load configuration"}"#.into(),
            )
        });

        let pinned_client = RouterClient::new(srv.target(), Some(srv.fp.clone()));
        assert_eq!(
            pinned_client.get_status(false).unwrap_err(),
            ApiError::HttpError {
                status: 500,
                message: "failed to load configuration".into(),
            }
        );

        let unpinned_client = RouterClient::new(srv.target(), None);
        assert!(matches!(
            unpinned_client.get_status(false).unwrap_err(),
            ApiError::UnexpectedServer(_)
        ));
    }
}
