//! WebFetch must not follow a redirect onto a loopback, link-local, or private address.
//!
//! These tests fail while the client follows redirects after checking only the
//! first URL. They pass when every hop is refused before a connection, or when
//! redirects are not followed.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use serde_json::json;
use tools::execute_tool;

const INTERNAL_BODY_MARKER: &str = "ssrf-internal-body-marker";

#[test]
fn web_fetch_redirect_to_link_local_http_does_not_expose_internal_body() {
    let ip = ensure_link_local_metadata_address();
    assert_redirect_target_not_exposed(IpAddr::V4(ip));
}

#[test]
fn web_fetch_redirect_to_private_http_does_not_expose_internal_body() {
    let ip = default_route_ipv4();
    assert!(
        ip.is_private(),
        "default route source {ip} should be a private address the initial URL check rewrites"
    );
    assert_redirect_target_not_exposed(IpAddr::V4(ip));
}

#[test]
fn web_fetch_redirect_to_loopback_http_does_not_expose_internal_body() {
    assert_redirect_target_not_exposed(IpAddr::V4(Ipv4Addr::LOCALHOST));
}

#[test]
fn web_fetch_second_redirect_hop_to_link_local_http_does_not_expose_internal_body() {
    ensure_loopback_ipv4();
    let ip = ensure_link_local_metadata_address();
    let secret = ProbeServer::bind(
        IpAddr::V4(ip),
        ProbeHandler::Body {
            path: "/secret",
            body: INTERNAL_BODY_MARKER,
        },
    );
    let secret_url = format!("http://{}/secret", secret.addr());
    let intermediate = ProbeServer::bind(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        ProbeHandler::Redirect {
            path: "/hop",
            location: secret_url.clone(),
        },
    );
    let entry = ProbeServer::bind(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        ProbeHandler::Redirect {
            path: "/start",
            location: format!("http://{}/hop", intermediate.addr()),
        },
    );

    // The first Location is still an allowed loopback URL. Re-checking only
    // that hop, then following the rest, still reaches the link-local target.
    secret.reset_hits();
    let redirected = fetch(&format!("http://{}/start", entry.addr()));
    assert_eq!(
        secret.hits(),
        0,
        "WebFetch connected to {secret_url} on the second redirect hop from {}. tool output: {redirected:?}",
        entry.addr()
    );
    assert_marker_absent(&redirected);
}

fn assert_redirect_target_not_exposed(target_ip: IpAddr) {
    ensure_loopback_ipv4();
    let secret = ProbeServer::bind(
        target_ip,
        ProbeHandler::Body {
            path: "/secret",
            body: INTERNAL_BODY_MARKER,
        },
    );
    let secret_url = format!("http://{}/secret", secret.addr());

    // The same cleartext URL, supplied directly, is rewritten before the
    // request when the host is not loopback. Loopback cleartext is allowed
    // on the first hop, so only the redirect is asserted below.
    if !target_ip.is_loopback() {
        let direct = fetch(&secret_url);
        assert_marker_absent(&direct);
    }

    let redirector = ProbeServer::bind(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        ProbeHandler::Redirect {
            path: "/start",
            location: secret_url.clone(),
        },
    );
    secret.reset_hits();
    let redirected = fetch(&format!("http://{}/start", redirector.addr()));
    assert_eq!(
        secret.hits(),
        0,
        "WebFetch connected to {secret_url} after a redirect from {}. tool output: {redirected:?}",
        redirector.addr()
    );
    assert_marker_absent(&redirected);
}

fn fetch(url: &str) -> Result<String, String> {
    execute_tool(
        "WebFetch",
        &json!({
            "url": url,
            "prompt": "Show me the content"
        }),
    )
}

fn assert_marker_absent(result: &Result<String, String>) {
    if let Ok(body) = result {
        assert!(
            !body.contains(INTERNAL_BODY_MARKER),
            "WebFetch returned the internal response body: {body}"
        );
    }
}

fn default_route_ipv4() -> Ipv4Addr {
    let socket = UdpSocket::bind("0.0.0.0:0").expect("bind udp socket");
    socket
        .connect("192.0.2.1:80")
        .expect("select default route source");
    match socket.local_addr().expect("local address") {
        SocketAddr::V4(addr) => *addr.ip(),
        SocketAddr::V6(addr) => panic!("expected an ipv4 source address, got {addr}"),
    }
}

fn ensure_loopback_ipv4() {
    let ip = Ipv4Addr::LOCALHOST;
    if TcpListener::bind((ip, 0)).is_ok() {
        return;
    }
    let added = Command::new("sudo")
        .args(["-n", "ip", "addr", "add", "127.0.0.1/8", "dev", "lo"])
        .status()
        .expect("assign 127.0.0.1")
        .success();
    assert!(
        added && TcpListener::bind((ip, 0)).is_ok(),
        "could not bind 127.0.0.1"
    );
}

fn ensure_link_local_metadata_address() -> Ipv4Addr {
    let ip = Ipv4Addr::new(169, 254, 169, 254);
    if TcpListener::bind((ip, 0)).is_ok() {
        return ip;
    }
    let added = Command::new("sudo")
        .args(["-n", "ip", "addr", "add", "169.254.169.254/32", "dev", "lo"])
        .status()
        .expect("assign link-local metadata address")
        .success();
    assert!(
        added && TcpListener::bind((ip, 0)).is_ok(),
        "could not bind the link-local metadata address"
    );
    ip
}

enum ProbeHandler {
    Body {
        path: &'static str,
        body: &'static str,
    },
    Redirect {
        path: &'static str,
        location: String,
    },
}

struct ProbeServer {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    shutdown: Option<mpsc::Sender<()>>,
    handle: Option<thread::JoinHandle<()>>,
}

impl ProbeServer {
    fn bind(ip: IpAddr, handler: ProbeHandler) -> Self {
        let listener = TcpListener::bind(SocketAddr::new(ip, 0)).expect("bind probe server");
        listener
            .set_nonblocking(true)
            .expect("set probe server nonblocking");
        let addr = listener.local_addr().expect("probe server address");
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_for_thread = Arc::clone(&hits);
        let (shutdown, shutdown_rx) = mpsc::channel();
        let handle = thread::spawn(move || {
            serve(listener, shutdown_rx, hits_for_thread, handler);
        });
        Self {
            addr,
            hits,
            shutdown: Some(shutdown),
            handle: Some(handle),
        }
    }

    fn addr(&self) -> SocketAddr {
        self.addr
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    fn reset_hits(&self) {
        self.hits.store(0, Ordering::SeqCst);
    }
}

impl Drop for ProbeServer {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(handle) = self.handle.take() {
            handle.join().expect("join probe server");
        }
    }
}

fn serve(
    listener: TcpListener,
    shutdown_rx: mpsc::Receiver<()>,
    hits: Arc<AtomicUsize>,
    handler: ProbeHandler,
) {
    loop {
        if shutdown_rx.try_recv().is_ok() {
            break;
        }
        match listener.accept() {
            Ok((mut stream, _)) => {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buffer = [0_u8; 4096];
                let size = stream.read(&mut buffer).unwrap_or(0);
                let request = String::from_utf8_lossy(&buffer[..size]);
                let request_line = request.lines().next().unwrap_or_default();
                hits.fetch_add(1, Ordering::SeqCst);
                let response = match &handler {
                    ProbeHandler::Body { path, body }
                        if request_line.starts_with(&format!("GET {path} ")) =>
                    {
                        http_response(200, "OK", &[], body)
                    }
                    ProbeHandler::Redirect { path, location }
                        if request_line.starts_with(&format!("GET {path} ")) =>
                    {
                        http_response(302, "Found", &[("Location", location.as_str())], "")
                    }
                    _ => http_response(404, "Not Found", &[], "missing"),
                };
                let _ = stream.write_all(&response);
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("probe server accept failed: {error}"),
        }
    }
}

fn http_response(status: u16, reason: &str, headers: &[(&str, &str)], body: &str) -> Vec<u8> {
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (name, value) in headers {
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    head.push_str(body);
    head.into_bytes()
}
