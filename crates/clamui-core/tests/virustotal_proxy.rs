//! Runs in its own process because it sets proxy environment variables.

use clamui_core::virustotal::VirusTotalClient;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::Duration;

#[test]
fn requests_go_through_the_https_proxy_from_the_environment() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    for name in [
        "NO_PROXY",
        "no_proxy",
        "ALL_PROXY",
        "all_proxy",
        "https_proxy",
    ] {
        std::env::remove_var(name);
    }
    std::env::set_var("HTTPS_PROXY", format!("http://{address}"));

    let (sender, received) = mpsc::channel();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut line = String::new();
            let _ = BufReader::new(&stream).read_line(&mut line);
            let _ = stream.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
            if sender.send(line).is_err() {
                return;
            }
        }
    });

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("sample");
    std::fs::write(&path, b"proxy test").unwrap();
    let cancelled = Arc::new(AtomicBool::new(false));
    let scan = {
        let cancelled = Arc::clone(&cancelled);
        let path = path.to_str().unwrap().to_owned();
        thread::spawn(move || {
            VirusTotalClient::new(&"a".repeat(64))
                .unwrap()
                .scan_file(&path, &cancelled)
        })
    };

    let request = received.recv_timeout(Duration::from_secs(20));
    cancelled.store(true, Ordering::Relaxed);
    let request = request.expect("VirusTotal request did not reach the proxy");
    assert!(
        request.starts_with("CONNECT www.virustotal.com:443 "),
        "{request}"
    );
    assert!(scan.join().unwrap().is_error());
}
