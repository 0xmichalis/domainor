use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use reqwest::Client;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::pki_types::PrivatePkcs8KeyDer;

use crate::input::Result;

pub struct Request {
    pub target: String,
    pub host: String,
    pub authorization: Option<String>,
    pub body: Vec<u8>,
}

impl Request {
    pub fn response(status: &str, headers: &str, body: &[u8]) -> Vec<u8> {
        let initial = format!(
            "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n{headers}\r\n",
            body.len(),
        );
        [initial.as_bytes(), body].concat()
    }
}

type Handler = dyn Fn(&Request) -> Result<Vec<u8>> + Send + Sync;

pub struct Fixture {
    pub client: Client,
    pub requests: Arc<Mutex<Vec<Request>>>,
    running: JoinHandle<Result<()>>,
}

impl Fixture {
    pub async fn start(
        hosts: &[&str],
        handler: impl Fn(&Request) -> Result<Vec<u8>> + Send + Sync + 'static,
    ) -> Result<Self> {
        let rcgen::CertifiedKey { cert, signing_key } = rcgen::generate_simple_self_signed(
            hosts
                .iter()
                .map(|host| (*host).to_owned())
                .collect::<Vec<_>>(),
        )
        .map_err(|_| "fixture_certificate")?;
        let tls = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
            )
            .map_err(|_| "fixture_tls")?;
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|_| "fixture_bind")?;
        let address = listener.local_addr().map_err(|_| "fixture_addr")?;
        let mut builder = crate::http::builder().add_root_certificate(
            reqwest::Certificate::from_der(cert.der()).map_err(|_| "fixture_client_cert")?,
        );
        for host in hosts {
            builder = builder.resolve(host, address);
        }
        let client = builder.build().map_err(|_| "fixture_client")?;
        let requests = Arc::new(Mutex::new(Vec::new()));
        let captured = requests.clone();
        let handler: Arc<Handler> = Arc::new(handler);
        let acceptor = TlsAcceptor::from(Arc::new(tls));
        let running = tokio::spawn(async move {
            // A full CT lookup budget can issue 96 queries to each of three resolvers.
            for _ in 0..320 {
                let (socket, _) = listener.accept().await.map_err(|_| "fixture_accept")?;
                tokio::time::timeout(
                    Duration::from_secs(2),
                    reply(&acceptor, socket, &captured, handler.as_ref()),
                )
                .await
                .map_err(|_| "fixture_timeout")??;
            }
            Err("fixture_request_limit")
        });
        Ok(Self {
            client,
            requests,
            running,
        })
    }

    pub async fn run<T>(&self, test: impl Future<Output = Result<T>>) -> Result<T> {
        tokio::time::timeout(Duration::from_secs(10), test)
            .await
            .map_err(|_| "fixture_test_deadline")?
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.running.abort();
    }
}

async fn reply(
    acceptor: &TlsAcceptor,
    socket: TcpStream,
    captured: &Mutex<Vec<Request>>,
    handler: &Handler,
) -> Result<()> {
    let mut stream = acceptor
        .accept(socket)
        .await
        .map_err(|_| "fixture_accept_tls")?;
    let mut bytes = Vec::new();
    let end = loop {
        let byte = stream.read_u8().await.map_err(|_| "fixture_read_head")?;
        bytes.push(byte);
        if bytes.ends_with(b"\r\n\r\n") {
            break bytes.len() - 4;
        }
        if bytes.len() == 8192 {
            return Err("fixture_header_limit");
        }
    };
    let head = std::str::from_utf8(&bytes[..end]).map_err(|_| "fixture_header_encoding")?;
    let mut lines = head.split("\r\n");
    let target = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .ok_or("fixture_bad_target")?
        .to_owned();
    let mut request = Request {
        target,
        host: String::new(),
        authorization: None,
        body: Vec::new(),
    };
    let mut length = 0;
    for line in lines {
        let (key, value) = line.split_once(':').ok_or("fixture_bad_header")?;
        let value = value.trim();
        match key.to_ascii_lowercase().as_str() {
            "content-length" => length = value.parse().map_err(|_| "fixture_content_length")?,
            "host" => request.host = value.to_owned(),
            "authorization" => request.authorization = Some(value.to_owned()),
            _ => {}
        }
    }
    if length > 65_535 {
        return Err("fixture_body_limit");
    }
    request.body.resize(length, 0);
    stream
        .read_exact(&mut request.body)
        .await
        .map_err(|_| "fixture_read_body")?;
    let response = handler(&request)?;
    captured
        .lock()
        .map_err(|_| "fixture_requests_lock")?
        .push(request);
    stream
        .write_all(&response)
        .await
        .map_err(|_| "fixture_write")?;
    // Closing immediately after a complete response models HTTP/1.1 Connection: close.
    let _shutdown = stream.shutdown().await;
    Ok(())
}
