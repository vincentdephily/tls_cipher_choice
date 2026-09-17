use rustls::{
    crypto::{aws_lc_rs as provider, CryptoProvider},
    pki_types::{CertificateDer, PrivateKeyDer},
    version::{TLS12, TLS13},
    CipherSuite, ClientConfig, ClientConnection, ProtocolVersion, RootCertStore, ServerConfig,
    ServerConnection, StreamOwned, SupportedCipherSuite, SupportedProtocolVersion,
};
use std::{
    io::{BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    sync::{mpsc, Arc},
    thread,
    time::Duration,
};

fn load_certs() -> Result<Vec<CertificateDer<'static>>, std::io::Error> {
    let mut reader = BufReader::new(&include_bytes!("../server.crt")[..]);
    rustls_pemfile::certs(&mut reader).collect::<Result<Vec<_>, _>>()
}

fn load_private_key() -> Result<PrivateKeyDer<'static>, std::io::Error> {
    let mut reader = BufReader::new(&include_bytes!("../server.key")[..]);
    rustls_pemfile::private_key(&mut reader)?.ok_or(std::io::Error::other("No private key found"))
}

fn make_crypto_provider(suites: &[SupportedCipherSuite]) -> CryptoProvider {
    let mut provider = provider::default_provider();
    provider.cipher_suites = suites.to_vec();
    provider
}

/// Start a TLS server with the specified cipher suites, accept one connection, read data, and then close.
fn listen(
    suites: &[SupportedCipherSuite],
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<(), Box<dyn std::error::Error>> {
    println!("Listen {:?}", suites);

    // Setup
    let crypto_provider = Arc::new(make_crypto_provider(suites));
    let config = Arc::new(
        ServerConfig::builder_with_provider(crypto_provider)
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(certs, key)?,
    );

    // Accept one connection with timeout
    let listener = TcpListener::bind("localhost:8433")?;
    listener.set_nonblocking(true)?;
    let start = std::time::Instant::now();
    let stream = loop {
        match listener.accept() {
            Ok((s, _)) => break s,
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if start.elapsed().as_millis() > 1000 {
                    return Err("Accept timeout".into());
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(e.into()),
        }
    };
    let conn = ServerConnection::new(config)?;
    let mut tls = StreamOwned::new(conn, stream);

    // Read some data
    let mut buf = [0u8; 256];
    match tls.read(&mut buf) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {}
        Err(e) => return Err(e.into()),
    }

    Ok(())
}

/// Establish a TLS connection with the specified cipher suites and versions, return the negotiated cipher suite ID and TLS version.
fn connect(
    suites: &[SupportedCipherSuite],
    versions: &[&'static SupportedProtocolVersion],
    certs: Vec<CertificateDer<'static>>,
) -> Result<(CipherSuite, ProtocolVersion), Box<dyn std::error::Error>> {
    println!("Connect {:?} {:?}", versions, suites);

    // Setup
    let mut root_store = RootCertStore::empty();
    for cert in certs {
        root_store.add(cert)?;
    }
    let crypto_provider = Arc::new(make_crypto_provider(suites));
    let config = Arc::new(
        ClientConfig::builder_with_provider(crypto_provider)
            .with_protocol_versions(versions)?
            .with_root_certificates(root_store)
            .with_no_client_auth(),
    );

    // Connect
    let stream = TcpStream::connect("localhost:8433")?;
    let conn = ClientConnection::new(config, "localhost".try_into()?)?;
    let mut tls = StreamOwned::new(conn, stream);

    // Send some data
    tls.write_all(b"Hello from client")?;

    // Get negotiated cipher and version
    let suite = tls.conn.negotiated_cipher_suite().ok_or("No cipher suite negotiated")?;
    let version = tls.conn.protocol_version().ok_or("No protocol version negotiated")?;

    Ok((suite.suite(), version))
}

fn check(
    srv_suite: &[SupportedCipherSuite],
    cli_suite: &[SupportedCipherSuite],
    versions: &[&'static SupportedProtocolVersion],
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> String {
    // Start server in a separate thread
    let srv_suite = srv_suite.to_vec();
    let srv_certs = certs.clone();
    let srv_key = key.clone_key();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let result = listen(&srv_suite, srv_certs, srv_key);
        tx.send(result.map_err(|e| format!("{e}"))).unwrap();
    });

    // Give server time to start
    thread::sleep(Duration::from_millis(100));

    // Connect client
    let result = match connect(cli_suite, versions, certs) {
        Ok((cipher, version)) => format!("{:?} {:?}", version, cipher),
        Err(e) => format!("Connect error: {}", e),
    };

    // Wait for server to finish
    match rx.recv() {
        Ok(Ok(())) => {}
        Ok(Err(e)) => eprintln!("Server error: {}", e),
        Err(e) => eprintln!("Server communication error: {}", e),
    }

    result
}

fn main() {
    use provider::cipher_suite::*;

    // Load certificates once
    let certs = load_certs().expect("Failed to load certificates");
    let key = load_private_key().expect("Failed to load private key");

    // TLS 1.3 cipher suites
    let s_base = &[
        TLS13_AES_128_GCM_SHA256, //1.3
        TLS13_AES_256_GCM_SHA384, //1.3
        TLS13_CHACHA20_POLY1305_SHA256, //1.3
        TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, //1.2
        TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, //.2
    ];
    let mut s_base_rev = *s_base;
    s_base_rev.reverse();

    let s_aes_prefer_128 = &[TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384];
    let s_aes_prefer_256 = &[TLS13_AES_256_GCM_SHA384, TLS13_AES_128_GCM_SHA256];
    let s_aes_128 = &[TLS13_AES_128_GCM_SHA256];
    let s_aes_256 = &[TLS13_AES_256_GCM_SHA384];
    let s_chacha = &[TLS13_CHACHA20_POLY1305_SHA256];

    let s_ecdhe_prefer_128 =
        &[TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384];
    let s_ecdhe_prefer_256 =
        &[TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256];
    let s_ecdhe_256 = &[TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384];

    let v12 = &[&TLS12];
    let v12_v13 = &[&TLS12, &TLS13];

    let test_cases: &[(
        &str,
        &[SupportedCipherSuite],
        &[SupportedCipherSuite],
        &[&SupportedProtocolVersion],
        &str,
    )] = &[
        // No surprise here
        ("Any cipher", s_base, s_base, v12_v13, "TLS13_AES_128"),
        // Filter out TLS1.2 ciphers, then obeys cipher preference
        ("Any cipher, reversed", &s_base_rev, &s_base_rev, v12_v13, "TLS13_CHACHA20"),
        ("AES, want 128", s_aes_prefer_128, s_aes_128, v12_v13, "TLS13_AES_128"),
        ("AES, want 256", s_aes_prefer_256, s_aes_256, v12_v13, "TLS13_AES_256"),
        ("AES, srv want 256", s_aes_256, s_aes_prefer_128, v12_v13, "TLS13_AES_256"),
        ("AES, want chacha", s_chacha, s_chacha, v12_v13, "TLS13_CHACHA20"),
        // Filter out tls1.3
        ("Any cipher, tls1.2", s_base, s_base, v12, "ECDHE_RSA_WITH_AES_128"),
        ("Any cipher, reversed, tls1.2", &s_base_rev, &s_base_rev, v12, "ECDHE_RSA_WITH_AES_256"),
        (
            "ECDHE, prefer 256",
            s_ecdhe_prefer_256,
            s_ecdhe_prefer_256,
            v12,
            "ECDHE_RSA_WITH_AES_256",
        ),
        (
            "ECDHE, prefer 128",
            s_ecdhe_prefer_128,
            s_ecdhe_prefer_128,
            v12,
            "ECDHE_RSA_WITH_AES_128",
        ),
        ("ECDHE, want 256", s_ecdhe_prefer_256, s_ecdhe_256, v12, "ECDHE_RSA_WITH_AES_256"),
        // Disjoint cipher list fails the handshake
        ("AES, disjoint wants", s_aes_128, s_aes_256, v12_v13, "HandshakeFailure"),
        // Illegalcipher/version combination fails before connection
        ("AES, tls1.2", s_aes_128, s_aes_128, v12, "no usable cipher suites configured"),
    ];

    for tc in test_cases {
        let (name, srv_suite, cli_suite, versions, expect) = tc;
        println!("==== {name} ====");
        let result = check(srv_suite, cli_suite, versions, certs.clone(), key.clone_key());
        if !result.contains(expect) {
            println!("FAILED: expected '{}', got '{}'\n", expect, result);
        } else {
            println!("OK    : got '{}'\n", result);
        }
    }
}
