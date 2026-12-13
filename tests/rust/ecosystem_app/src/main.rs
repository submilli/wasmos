use std::net::{Ipv4Addr, SocketAddr};

use axum::extract::Json;
use axum::routing::post;
use axum::Router;
use clap::Parser;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

extern "C" {
    fn wasmos_c_mul_add(a: i64, b: i64, c: i64) -> i64;
}

#[derive(Debug, Error)]
enum AppError {
    #[error("invalid count: {0}")]
    InvalidCount(i64),
    #[error("i/o failure: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Parser, PartialEq, Eq)]
#[command(name = "ecosystem_app", version = "0.1.0")]
struct Cli {
    #[arg(long, default_value_t = 3)]
    count: i64,
    #[arg(long, default_value = "wasmos")]
    label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct Payload {
    label: String,
    value: i64,
}

fn validate_count(n: i64) -> Result<i64, AppError> {
    if n <= 0 {
        return Err(AppError::InvalidCount(n));
    }
    Ok(n)
}

async fn echo_handler(Json(mut req): Json<Payload>) -> Json<Payload> {
    req.value = unsafe { wasmos_c_mul_add(req.value, 10, 2) };
    Json(req)
}

async fn run_axum_roundtrip(label: &str, value: i64) -> Result<Payload, AppError> {
    let app = Router::new().route("/compute", post(echo_handler));
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
    let addr = listener.local_addr()?;

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    let body = serde_json::to_string(&Payload {
        label: label.to_string(),
        value,
    })
    .expect("serialize request");
    let http_req = format!(
        "POST /compute HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );

    let mut stream = TcpStream::connect(addr).await?;
    stream.write_all(http_req.as_bytes()).await?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await?;
    let _ = shutdown_tx.send(());
    let _ = server.await;

    let text = String::from_utf8(raw).expect("utf-8 response");
    assert!(
        text.starts_with("HTTP/1.1 200 OK"),
        "unexpected HTTP response: {text}"
    );
    let (_, resp_body) = text.split_once("\r\n\r\n").expect("http body delimiter");
    let parsed: Payload = serde_json::from_str(resp_body).expect("deserialize response");
    Ok(parsed)
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    let cli = Cli::parse();
    let count = validate_count(cli.count).expect("valid count");
    let resp = run_axum_roundtrip(&cli.label, count)
        .await
        .expect("axum roundtrip");
    println!("ecosystem ok: label={} value={}", resp.label, resp.value);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serde_json_and_thiserror_work() {
        let orig = Payload {
            label: "rust".to_string(),
            value: 7,
        };
        let encoded = serde_json::to_string(&orig).expect("serialize");
        let decoded: Payload = serde_json::from_str(&encoded).expect("deserialize");
        assert_eq!(orig, decoded);

        let err = validate_count(-5).unwrap_err();
        assert_eq!(err.to_string(), "invalid count: -5");
    }

    #[test]
    fn clap_derive_parses_args() {
        let cli = Cli::parse_from(["ecosystem_app", "--count", "4", "--label", "self-hosted"]);
        assert_eq!(
            cli,
            Cli {
                count: 4,
                label: "self-hosted".to_string(),
            }
        );
    }

    #[test]
    fn cc_c_helper_links_and_runs() {
        let res = unsafe { wasmos_c_mul_add(6, 7, 1) };
        assert_eq!(res, 43);
    }

    #[test]
    fn getrandom_returns_nonzero_entropy() {
        let mut buf1 = [0u8; 32];
        let mut buf2 = [0u8; 32];
        getrandom::fill(&mut buf1).expect("getrandom 1");
        getrandom::fill(&mut buf2).expect("getrandom 2");
        assert_ne!(buf1, [0u8; 32]);
        assert_ne!(buf1, buf2);
    }

    #[test]
    fn rustix_and_socket2_work_on_wasm64_linux() {
        let pid = rustix::process::getpid();
        assert!(pid.as_raw_nonzero().get() > 0);

        let stat = rustix::fs::stat("/").expect("rustix stat /");
        assert!(stat.st_ino > 0 || stat.st_mode > 0);

        let sock = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .expect("socket2 create");
        sock.set_nonblocking(true).expect("set_nonblocking");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn tokio_axum_loopback_http_and_concurrency() {
        let mut handles = Vec::new();
        for i in 1..=4i64 {
            handles.push(tokio::spawn(async move {
                run_axum_roundtrip(&format!("req-{i}"), i)
                    .await
                    .expect("roundtrip")
            }));
        }
        for (idx, h) in handles.into_iter().enumerate() {
            let expected = (idx as i64 + 1) * 10 + 2;
            let payload = h.await.expect("join");
            assert_eq!(payload.value, expected);
        }
    }
}
