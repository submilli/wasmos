//! `UreqTransport`'s timeouts, against a server on this machine's loopback that answers
//! late or stops sending (`docs/arch.md` §13.6).

#![allow(clippy::panic)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use super::{HttpRequest, RegistryTransport, Timeouts, UreqTransport};

/// A server that takes one connection, reads the request's headers and hands the
/// connection to `answer`. It closes the connection when the returned sender is dropped.
fn serve(answer: impl FnOnce(&mut TcpStream) + Send + 'static) -> (String, mpsc::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("bind: {e}"));
    let addr = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("addr: {e}"));
    let (done_tx, done_rx) = mpsc::channel::<()>();
    thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        let mut reader =
            BufReader::new(stream.try_clone().unwrap_or_else(|e| panic!("clone: {e}")));
        let mut line = String::new();
        while reader.read_line(&mut line).is_ok_and(|n| n > 0) && line != "\r\n" {
            line.clear();
        }
        answer(&mut stream);
        let _ = done_rx.recv_timeout(Duration::from_secs(30));
    });
    (format!("http://{addr}/v2/x/blobs/sha256:00"), done_tx)
}

fn request(url: &str) -> HttpRequest {
    HttpRequest {
        url: url.to_string(),
        query: Vec::new(),
        accept: None,
        authorization: None,
    }
}

fn short(idle: u64) -> UreqTransport {
    UreqTransport::with_timeouts(Timeouts {
        connect: Duration::from_secs(5),
        response: Duration::from_millis(300),
        idle: Duration::from_millis(idle),
        exchange: Duration::from_secs(30),
    })
}

#[test]
fn a_registry_that_never_answers_fails_the_request() {
    let (url, _done) = serve(|_| {});
    let start = Instant::now();
    let result = short(300).get(&request(&url));
    assert!(result.is_err(), "no response must be an error");
    assert!(
        start.elapsed() < Duration::from_secs(10),
        "took {:?}",
        start.elapsed()
    );
}

#[test]
fn a_body_that_stalls_fails_the_read() {
    let (url, _done) = serve(|s| {
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n0123456789");
        let _ = s.flush();
    });
    let start = Instant::now();
    let resp = short(300)
        .get(&request(&url))
        .unwrap_or_else(|e| panic!("headers: {e}"));
    assert_eq!(resp.status, 200);
    let mut body = Vec::new();
    let read = resp.body.take(1000).read_to_end(&mut body);
    assert!(
        read.is_err(),
        "a stalled body must fail, read {} bytes",
        body.len()
    );
    assert!(
        start.elapsed() < Duration::from_secs(10),
        "took {:?}",
        start.elapsed()
    );
}

#[test]
fn a_slow_body_that_keeps_arriving_is_read_whole() {
    let (url, _done) = serve(|s| {
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\n");
        for _ in 0..5 {
            let _ = s.write_all(b"0123456789");
            let _ = s.flush();
            thread::sleep(Duration::from_millis(150));
        }
    });
    let resp = short(600)
        .get(&request(&url))
        .unwrap_or_else(|e| panic!("headers: {e}"));
    assert_eq!(resp.read_body_bounded(64).map(|b| b.len()), Ok(50));
}
