use clamui_core::credentials::{
    attributes, mask_api_key, validate_virustotal_api_key, Account, SERVICE_NAME,
};
use clamui_core::virustotal::{
    HttpBody, HttpRequest, HttpResponse, HttpTransport, TransportError, VTScanPhase, VTScanResult,
    VTScanStatus, VirusTotalClient, VT_API_BASE,
};
use std::collections::VecDeque;
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, FileExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tempfile::TempDir;

#[derive(Default)]
struct FakeHttp {
    requests: Mutex<Vec<HttpRequest>>,
    responses: Mutex<VecDeque<Result<HttpResponse, TransportError>>>,
}

impl FakeHttp {
    fn scripted(responses: Vec<Result<HttpResponse, TransportError>>) -> Self {
        Self {
            requests: Mutex::new(Vec::new()),
            responses: Mutex::new(responses.into()),
        }
    }

    fn requests(&self) -> Vec<HttpRequest> {
        self.requests.lock().unwrap().clone()
    }
}

impl HttpTransport for FakeHttp {
    fn execute(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        if let HttpBody::File { upload, .. } = &request.body {
            let count = io::copy(&mut upload.reader(), &mut io::sink())
                .map_err(|_| TransportError::Other)?;
            assert_eq!(count, upload.len());
        }
        self.requests.lock().unwrap().push(request);
        self.responses
            .lock()
            .unwrap()
            .pop_front()
            .expect("fake protocol response was not scripted")
    }
}
struct SwapAfterLookupHttp {
    selected: PathBuf,
    replacement: PathBuf,
    requests: Mutex<Vec<HttpRequest>>,
    responses: Mutex<VecDeque<Result<HttpResponse, TransportError>>>,
    swapped: AtomicBool,
}

impl SwapAfterLookupHttp {
    fn scripted(
        selected: PathBuf,
        replacement: PathBuf,
        responses: Vec<Result<HttpResponse, TransportError>>,
    ) -> Self {
        Self {
            selected,
            replacement,
            requests: Mutex::new(Vec::new()),
            responses: Mutex::new(responses.into()),
            swapped: AtomicBool::new(false),
        }
    }

    fn requests(&self) -> Vec<HttpRequest> {
        self.requests.lock().unwrap().clone()
    }
}

impl HttpTransport for SwapAfterLookupHttp {
    fn execute(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        if matches!(&request.body, HttpBody::Empty)
            && request.url.contains("/files/")
            && !self.swapped.swap(true, Ordering::SeqCst)
        {
            fs::remove_file(&self.selected).unwrap();
            symlink(&self.replacement, &self.selected).unwrap();
        }
        self.requests.lock().unwrap().push(request);
        self.responses
            .lock()
            .unwrap()
            .pop_front()
            .expect("fake protocol response was not scripted")
    }
}

fn json_response(status: u16, value: &str) -> Result<HttpResponse, TransportError> {
    Ok(HttpResponse {
        status,
        body: value.as_bytes().to_vec(),
    })
}

fn fixture_dir() -> TempDir {
    tempfile::tempdir().unwrap()
}

fn temporary_file(directory: &TempDir, name: &str, contents: &[u8]) -> PathBuf {
    let path = directory.path().join(name);
    let mut file = File::create(&path).unwrap();
    file.write_all(contents).unwrap();
    path
}

fn report(malicious: u64, suspicious: u64) -> String {
    serde_json::json!({
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": malicious,
                    "suspicious": suspicious,
                    "undetected": 50,
                    "timeout": 2,
                    "custom_bucket": 3,
                },
                "last_analysis_results": {
                    "Engine A": {"category": "malicious", "result": "Example"},
                    "Engine B": {"category": "suspicious", "result": null},
                    "Engine C": {"category": "undetected", "result": null},
                },
                "last_analysis_date": 0,
            }
        }
    })
    .to_string()
}

#[test]
fn credential_attributes_and_key_format_match_python_keyring_records() {
    let vt_attributes = attributes(Account::VirusTotalApiKey);
    assert_eq!(vt_attributes.get("service"), Some(&SERVICE_NAME));
    assert_eq!(vt_attributes.get("username"), Some(&"virustotal_api_key"));
    assert_eq!(
        attributes(Account::PortmasterApiToken).get("username"),
        Some(&"portmaster_api_token")
    );

    assert!(validate_virustotal_api_key(&"A1".repeat(32)).is_ok());
    assert!(validate_virustotal_api_key(&"a".repeat(63)).is_err());
    assert!(validate_virustotal_api_key(&format!("{}g", "a".repeat(63))).is_err());
    assert_eq!(mask_api_key(Some("abcdef0123456789")), "abcd...");
    assert_eq!(mask_api_key(Some("abcdefgh")), "abcd...");
    assert_eq!(mask_api_key(Some("abcdefg")), "****");
    assert_eq!(mask_api_key(Some("short")), "****");
    assert_eq!(mask_api_key(Some("")), "Not set");
    assert_eq!(mask_api_key(None), "Not set");
}

#[test]
fn fake_http_hash_lookup_counts_only_engines_that_scanned_without_uploading() {
    let fake = Arc::new(FakeHttp::scripted(vec![json_response(200, &report(1, 1))]));
    let client =
        VirusTotalClient::with_transport("a1", "http://fake/api/v3", fake.clone()).unwrap();
    let fixture = fixture_dir();
    let path = temporary_file(&fixture, "known", b"known");
    let result = client.scan_file(path.to_str().unwrap(), &AtomicBool::new(false));

    assert_eq!(result.status, VTScanStatus::Detected);
    assert_eq!(result.detections, 2);
    // timeout and unknown buckets are not engines that scanned the file
    assert_eq!(result.total_engines, 52);
    assert_eq!(result.detection_details.len(), 2);
    assert_eq!(
        result.scan_date.as_deref(),
        Some("1970-01-01T00:00:00+00:00")
    );
    let requests = fake.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].url,
        "http://fake/api/v3/files/7117fff2d0fd294462b3c802b7cb8753579f23f3946b99cf55f38e873f013f10"
    );
    assert!(matches!(requests[0].body, HttpBody::Empty));
}

#[test]
fn scan_accepts_percent_encoded_local_file_uri_without_changing_result_identity() {
    let fake = Arc::new(FakeHttp::scripted(vec![json_response(200, &report(0, 0))]));
    let client =
        VirusTotalClient::with_transport("a1", "http://fake/api/v3", fake.clone()).unwrap();
    let fixture = fixture_dir();
    let path = temporary_file(&fixture, "scan target", b"known URI sample");
    let uri = format!("file://{}", path.to_str().unwrap().replace(' ', "%20"));

    let result = client.scan_file(&uri, &AtomicBool::new(false));

    assert_eq!(result.status, VTScanStatus::Clean);
    assert_eq!(result.file_path, uri);
    assert_eq!(fake.requests().len(), 1);
}

#[test]
fn unknown_hash_is_not_clean_and_does_not_upload_by_default() {
    let fake = Arc::new(FakeHttp::scripted(vec![json_response(404, "{}")]));
    let client =
        VirusTotalClient::with_transport("a1", "http://fake/api/v3", fake.clone()).unwrap();
    let fixture = fixture_dir();
    let path = temporary_file(&fixture, "unknown", b"previously unknown content");

    let result = client.scan_file(path.to_str().unwrap(), &AtomicBool::new(false));

    assert_eq!(result.status, VTScanStatus::NotFound);
    assert!(!result.is_clean());
    let requests = fake.requests();
    assert_eq!(requests.len(), 1);
    assert!(matches!(requests[0].body, HttpBody::Empty));
}

#[test]
fn consented_upload_uses_completed_analysis_without_a_second_hash_lookup() {
    let fake = Arc::new(FakeHttp::scripted(vec![
        json_response(404, "{}"),
        json_response(200, r#"{"data":{"id":"analysis-123"}}"#),
        json_response(
            200,
            r#"{
            "data": {"attributes": {
                "status": "completed",
                "stats": {"malicious": 1, "suspicious": 1, "undetected": 7, "timeout": 1},
                "results": {
                    "Engine A": {"category": "malicious", "result": "Example"},
                    "Engine B": {"category": "suspicious", "result": null},
                    "Engine C": {"category": "undetected", "result": null}
                },
                "date": 60
            }}
        }"#,
        ),
    ]));
    let client =
        VirusTotalClient::with_transport("a1", "http://fake/api/v3", fake.clone()).unwrap();
    let fixture = fixture_dir();
    let path = temporary_file(&fixture, "unknown", b"previously unknown content");
    let sha256 = "a2e375fe91c9bfe12c181baf395184f0b38dc596ed12a78acbea2dde456b12dd";
    let result = client.scan_file_with_upload(
        path.to_str().unwrap(),
        sha256,
        &Arc::new(AtomicBool::new(false)),
    );

    assert_eq!(result.status, VTScanStatus::Detected);
    assert_eq!(result.file_path, path.to_str().unwrap());
    assert_eq!(result.sha256, sha256);
    assert_eq!(result.detections, 2);
    assert_eq!(result.total_engines, 9);
    assert_eq!(result.detection_details.len(), 2);
    assert_eq!(
        result.detection_details[0].result.as_deref(),
        Some("Example")
    );
    assert_eq!(
        result.scan_date.as_deref(),
        Some("1970-01-01T00:01:00+00:00")
    );
    let requests = fake.requests();
    assert_eq!(requests.len(), 3);
    assert_eq!(
        requests[0].url,
        format!("http://fake/api/v3/files/{sha256}")
    );
    assert!(requests[1].url.ends_with("/files"));
    assert!(matches!(requests[1].body, HttpBody::File { .. }));
    assert!(requests[2].url.ends_with("/analyses/analysis-123"));
}

#[test]
fn consent_for_a_previous_hash_does_not_upload_changed_contents() {
    let fake = Arc::new(FakeHttp::scripted(vec![json_response(404, "{}")]));
    let client =
        VirusTotalClient::with_transport("a1", "http://fake/api/v3", fake.clone()).unwrap();
    let fixture = fixture_dir();
    let path = temporary_file(&fixture, "unknown", b"previously unknown content");
    let lookup = client.scan_file(path.to_str().unwrap(), &AtomicBool::new(false));
    fs::write(&path, b"private replacement data").unwrap();

    let result = client.scan_file_with_upload(
        path.to_str().unwrap(),
        &lookup.sha256,
        &Arc::new(AtomicBool::new(false)),
    );

    assert_eq!(result.status, VTScanStatus::Error);
    assert_eq!(
        result.error_message.as_deref(),
        Some("File changed before upload")
    );
    assert_eq!(fake.requests().len(), 1);
}

#[test]
fn failed_poll_and_incomplete_upload_responses_do_not_fall_back_to_hash_lookup() {
    for (response, poll_response) in [
        ("{}", None),
        (
            r#"{"data":{"id":"analysis-123"}}"#,
            Some(json_response(404, "{}")),
        ),
        (
            r#"{"data":{"id":"analysis-123"}}"#,
            Some(json_response(
                200,
                r#"{"data":{"attributes":{"status":"completed","stats":{"timeout":2}}}}"#,
            )),
        ),
    ] {
        let requests = 2 + usize::from(poll_response.is_some());
        let mut responses = vec![json_response(404, "{}"), json_response(200, response)];
        responses.extend(poll_response);
        let fake = Arc::new(FakeHttp::scripted(responses));
        let client =
            VirusTotalClient::with_transport("a1", "http://fake/api/v3", fake.clone()).unwrap();
        let fixture = fixture_dir();
        let path = temporary_file(&fixture, "unknown", b"previously unknown content");

        let cancelled = Arc::new(AtomicBool::new(false));
        let hash = VirusTotalClient::calculate_sha256(&path, &cancelled).unwrap();
        let result = client.scan_file_with_upload(path.to_str().unwrap(), &hash, &cancelled);

        assert_eq!(result.status, VTScanStatus::Error);
        assert_eq!(fake.requests().len(), requests);
    }
}

#[test]
fn path_substitution_is_rejected_before_upload() {
    let fixture = fixture_dir();
    let selected = temporary_file(&fixture, "selected", b"selected sample");
    let replacement = temporary_file(&fixture, "replacement", b"replacement bytes");
    let fake = Arc::new(SwapAfterLookupHttp::scripted(
        selected.clone(),
        replacement,
        vec![json_response(404, "{}")],
    ));
    let client =
        VirusTotalClient::with_transport("a1", "http://fake/api/v3", fake.clone()).unwrap();

    let cancelled = Arc::new(AtomicBool::new(false));
    let hash = VirusTotalClient::calculate_sha256(&selected, &cancelled).unwrap();
    let result = client.scan_file_with_upload(selected.to_str().unwrap(), &hash, &cancelled);

    assert_eq!(result.status, VTScanStatus::Error);
    assert_eq!(
        result.error_message.as_deref(),
        Some("File changed before upload")
    );
    let requests = fake.requests();
    assert_eq!(requests.len(), 1);
    assert!(matches!(requests[0].body, HttpBody::Empty));
}

#[test]
fn fake_http_large_file_requests_one_time_url_before_streaming_upload() {
    let fake = Arc::new(FakeHttp::scripted(vec![
        json_response(404, "{}"),
        json_response(
            200,
            r#"{"data":"https://www.virustotal.com/_ah/upload/once"}"#,
        ),
        json_response(200, r#"{"data":{"id":"analysis-123"}}"#),
        json_response(
            200,
            r#"{"data":{"attributes":{"status":"completed","stats":{"undetected":1}}}}"#,
        ),
    ]));
    let client =
        VirusTotalClient::with_transport("a1", "http://fake/api/v3", fake.clone()).unwrap();
    let fixture = fixture_dir();
    let path = temporary_file(&fixture, "large", &[]);
    File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(32 * 1024 * 1024 + 1)
        .unwrap();
    let cancelled = Arc::new(AtomicBool::new(false));
    let hash = VirusTotalClient::calculate_sha256(&path, &cancelled).unwrap();
    let result = client.scan_file_with_upload(path.to_str().unwrap(), &hash, &cancelled);

    assert_eq!(result.status, VTScanStatus::Clean);
    let requests = fake.requests();
    assert_eq!(requests.len(), 4);
    assert!(requests[1].url.ends_with("/files/upload_url"));
    assert_eq!(
        requests[2].url,
        "https://www.virustotal.com/_ah/upload/once"
    );
    assert!(
        matches!(requests[2].body, HttpBody::File { ref upload, .. } if upload.len() > 32 * 1024 * 1024)
    );
}

fn large_upload_requests(
    base_url: &str,
    upload_url: &str,
    path: &Path,
    hash: &str,
) -> (VTScanResult, Vec<HttpRequest>) {
    let fake = Arc::new(FakeHttp::scripted(vec![
        json_response(404, "{}"),
        json_response(200, &serde_json::json!({ "data": upload_url }).to_string()),
        json_response(200, r#"{"data":{"id":"analysis-123"}}"#),
        json_response(
            200,
            r#"{"data":{"attributes":{"status":"completed","stats":{"undetected":1}}}}"#,
        ),
    ]));
    let client = VirusTotalClient::with_transport("a1", base_url, fake.clone()).unwrap();
    let cancelled = Arc::new(AtomicBool::new(false));
    let result = client.scan_file_with_upload(path.to_str().unwrap(), hash, &cancelled);
    (result, fake.requests())
}

#[test]
fn large_file_upload_url_must_stay_on_the_api_origin() {
    let fixture = fixture_dir();
    let path = temporary_file(&fixture, "large-origin", &[]);
    File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(32 * 1024 * 1024 + 1)
        .unwrap();
    let hash =
        VirusTotalClient::calculate_sha256(&path, &Arc::new(AtomicBool::new(false))).unwrap();

    let accepted = "https://www.virustotal.com/_ah/upload/AMmfu6b/";
    let (result, requests) = large_upload_requests(VT_API_BASE, accepted, &path, &hash);
    assert_eq!(result.status, VTScanStatus::Clean);
    assert_eq!(requests[2].url, accepted);

    for rejected in [
        "https://upload.example/_ah/upload/AMmfu6b/",
        "https://virustotal.com/_ah/upload/AMmfu6b/",
        "https://www.virustotal.com.example/_ah/upload/AMmfu6b/",
        "http://www.virustotal.com/_ah/upload/AMmfu6b/",
        "https://www.virustotal.com:8443/_ah/upload/AMmfu6b/",
        "https://upload@www.virustotal.com/_ah/upload/AMmfu6b/",
        "https://www.virustotal.com/_ah/upload/AMmfu6b/?next=1",
        "https://www.virustotal.com/_ah/upload/AMmfu6b/#part",
        "https://www.virustotal.com/api/v3/files",
        "https://www.virustotal.com/_ah/upload/",
        "/_ah/upload/AMmfu6b/",
    ] {
        let (result, requests) = large_upload_requests(VT_API_BASE, rejected, &path, &hash);
        assert_eq!(result.status, VTScanStatus::Error, "{rejected}");
        assert_eq!(
            result.error_message.as_deref(),
            Some("Failed to obtain upload URL for large file"),
            "{rejected}"
        );
        assert_eq!(requests.len(), 2, "{rejected}");
    }
}

#[test]
fn fifo_is_rejected_without_blocking_or_contacting_transport() {
    let fake = Arc::new(FakeHttp::default());
    let client =
        VirusTotalClient::with_transport("a1", "http://fake/api/v3", fake.clone()).unwrap();
    let fixture = fixture_dir();
    let path = fixture.path().join("sample.fifo");
    let path_c = CString::new(path.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(path_c.as_ptr(), 0o600) }, 0);

    let result = client.scan_file(path.to_str().unwrap(), &AtomicBool::new(false));

    assert_eq!(result.status, VTScanStatus::Error);
    assert_eq!(
        result.error_message.as_deref(),
        Some("Path is not a regular file")
    );
    assert!(fake.requests().is_empty());
}

#[test]
fn cancelled_operation_never_uses_transport() {
    let fake = Arc::new(FakeHttp::default());
    let client =
        VirusTotalClient::with_transport("a1", "http://fake/api/v3", fake.clone()).unwrap();
    let fixture = fixture_dir();
    let path = temporary_file(&fixture, "cancelled", b"cancelled");
    let result = client.scan_file(path.to_str().unwrap(), &AtomicBool::new(true));

    assert_eq!(result.status, VTScanStatus::Error);
    assert_eq!(result.error_message.as_deref(), Some("Scan cancelled"));
    assert!(fake.requests().is_empty());
}

#[test]
fn ipc_upload_requires_an_explicit_valid_sha256() {
    let temp = fixture_dir();
    let ctx = clamui_core::Context::with_paths(clamui_core::common::Paths {
        home: temp.path().to_owned(),
        config_dir: temp.path().join("config"),
        data_dir: temp.path().join("data"),
    })
    .unwrap();
    for args in [
        serde_json::json!({"path": "/test", "allow_upload": true}),
        serde_json::json!({"path": "/test", "allow_upload": true, "expected_sha256": null}),
        serde_json::json!({"path": "/test", "allow_upload": true, "expected_sha256": "z".repeat(64)}),
        serde_json::json!({"path": "/test", "allow_upload": false, "expected_sha256": "a".repeat(64)}),
    ] {
        let error = clamui_core::dispatch(&ctx, "virustotal.scan", args).unwrap_err();
        assert_eq!(error, "Invalid expected_sha256 argument");
    }
}

struct RewriteAfterSnapshotHttp {
    selected: PathBuf,
    uploads: Mutex<Vec<Vec<u8>>>,
}

impl HttpTransport for RewriteAfterSnapshotHttp {
    fn execute(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        if let HttpBody::File { upload, .. } = request.body {
            let mut reader = upload.reader();
            let mut first = [0; 4];
            reader.read_exact(&mut first).unwrap();
            let mut uploads = self.uploads.lock().unwrap();
            if uploads.is_empty() {
                let file = File::options().write(true).open(&self.selected).unwrap();
                file.write_all_at(b"changed!", 4).unwrap();
            }
            let mut received = first.to_vec();
            reader.read_to_end(&mut received).unwrap();
            uploads.push(received);
            if uploads.len() == 1 {
                return Err(TransportError::Connection);
            }
            json_response(200, r#"{"data":{"id":"analysis-123"}}"#)
        } else if request.url.contains("/analyses/") {
            json_response(
                200,
                r#"{"data":{"attributes":{"status":"completed","stats":{"undetected":1}}}}"#,
            )
        } else {
            assert!(request.url.contains("/files/"));
            json_response(404, "{}")
        }
    }
}

#[test]
fn upload_and_retry_send_the_same_approved_copy_even_if_source_changes() {
    let temp = fixture_dir();
    let original = b"0123456789ab";
    let path = temporary_file(&temp, "rewrite", original);
    let fake = Arc::new(RewriteAfterSnapshotHttp {
        selected: path.clone(),
        uploads: Mutex::default(),
    });
    let client =
        VirusTotalClient::with_transport("a1", "http://fake/api/v3", fake.clone()).unwrap();
    let cancelled = Arc::new(AtomicBool::new(false));
    let hash = VirusTotalClient::calculate_sha256(&path, &cancelled).unwrap();

    let result = client.scan_file_with_upload(path.to_str().unwrap(), &hash, &cancelled);

    assert_eq!(result.status, VTScanStatus::Clean);
    assert_eq!(
        *fake.uploads.lock().unwrap(),
        [original.to_vec(), original.to_vec()]
    );
    assert_eq!(fs::read(path).unwrap(), b"0123changed!");
}

struct CancelUploadHttp {
    cancelled: Arc<AtomicBool>,
    released: Mutex<Vec<u8>>,
}

impl HttpTransport for CancelUploadHttp {
    fn execute(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let HttpBody::File { upload, .. } = request.body else {
            assert!(request.url.contains("/files/"));
            return json_response(404, "{}");
        };
        let mut reader = upload.reader();
        let mut first = [0; 4];
        reader.read_exact(&mut first).unwrap();
        let mut released = self.released.lock().unwrap();
        released.extend(first);
        self.cancelled.store(true, Ordering::SeqCst);

        let error = reader.read_to_end(&mut released).unwrap_err();
        assert_ne!(error.kind(), io::ErrorKind::Interrupted);
        Err(TransportError::Other)
    }
}

#[test]
fn cancellation_stops_reads_from_an_active_upload() {
    let temp = fixture_dir();
    let path = temporary_file(&temp, "cancel", b"0123456789ab");
    let cancelled = Arc::new(AtomicBool::new(false));
    let fake = Arc::new(CancelUploadHttp {
        cancelled: Arc::clone(&cancelled),
        released: Mutex::default(),
    });
    let client =
        VirusTotalClient::with_transport("a1", "http://fake/api/v3", fake.clone()).unwrap();
    let hash = VirusTotalClient::calculate_sha256(&path, &cancelled).unwrap();

    let result = client.scan_file_with_upload(path.to_str().unwrap(), &hash, &cancelled);

    assert_eq!(result.error_message.as_deref(), Some("Scan cancelled"));
    assert_eq!(&*fake.released.lock().unwrap(), b"0123");
}

#[test]
fn inconclusive_file_reports_do_not_count_as_clean() {
    for attributes in [
        r#"{}"#,
        r#"{"last_analysis_stats":{}}"#,
        r#"{"last_analysis_stats":{"timeout":2,"type-unsupported":4}}"#,
    ] {
        let fake = Arc::new(FakeHttp::scripted(vec![json_response(
            200,
            &format!(r#"{{"data":{{"attributes":{attributes}}}}}"#),
        )]));
        let client = VirusTotalClient::with_transport("a1", "http://fake/api/v3", fake).unwrap();
        let temp = fixture_dir();
        let path = temporary_file(&temp, "known", b"known");

        let result = client.scan_file(path.to_str().unwrap(), &AtomicBool::new(false));

        assert_eq!(result.status, VTScanStatus::Pending);
        assert!(!result.is_clean());
    }
}

#[test]
fn post_upload_http_outcome_distinguishes_pending_from_rejected_access() {
    for (http_status, expected) in [
        (429, VTScanStatus::Pending),
        (503, VTScanStatus::Pending),
        (401, VTScanStatus::Error),
        (403, VTScanStatus::Error),
    ] {
        let fake = Arc::new(FakeHttp::scripted(vec![
            json_response(404, "{}"),
            json_response(200, r#"{"data":{"id":"analysis-123"}}"#),
            json_response(http_status, "{}"),
        ]));
        let client =
            VirusTotalClient::with_transport("a1", "http://fake/api/v3", fake.clone()).unwrap();
        let temp = fixture_dir();
        let path = temporary_file(&temp, "upload", b"0123456789ab");
        let cancelled = Arc::new(AtomicBool::new(false));
        let hash = VirusTotalClient::calculate_sha256(&path, &cancelled).unwrap();

        let result = client.scan_file_with_upload(path.to_str().unwrap(), &hash, &cancelled);

        assert_eq!(result.status, expected);
        if expected == VTScanStatus::Pending {
            assert_eq!(
                result.permalink.as_deref(),
                Some(format!("https://www.virustotal.com/gui/file/{hash}").as_str())
            );
            assert_eq!(
                result.error_message.as_deref(),
                Some("VirusTotal received the file. Check its analysis status on VirusTotal.")
            );
        }
        assert_eq!(fake.requests().len(), 3);
    }
}

fn recorded_phases() -> (
    Arc<Mutex<Vec<VTScanPhase>>>,
    impl Fn(VTScanPhase) + Send + Sync,
) {
    let phases = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&phases);
    (phases, move |phase| sink.lock().unwrap().push(phase))
}

#[test]
fn upload_scan_reports_each_phase_in_order() {
    let fake = Arc::new(FakeHttp::scripted(vec![
        json_response(404, "{}"),
        json_response(404, "{}"),
        json_response(200, r#"{"data":{"id":"analysis-123"}}"#),
        json_response(
            200,
            r#"{"data":{"attributes":{"status":"completed","stats":{"undetected":3}}}}"#,
        ),
    ]));
    let (phases, progress) = recorded_phases();
    let client = VirusTotalClient::with_transport("a1", "http://fake/api/v3", fake.clone())
        .unwrap()
        .with_progress(progress);
    let fixture = fixture_dir();
    let path = temporary_file(&fixture, "unknown", b"previously unknown content");
    let sha256 = "a2e375fe91c9bfe12c181baf395184f0b38dc596ed12a78acbea2dde456b12dd";

    // Without consent the scan stops after the lookup and never reports an upload.
    let result = client.scan_file(path.to_str().unwrap(), &AtomicBool::new(false));
    assert_eq!(result.status, VTScanStatus::NotFound);
    assert_eq!(
        *phases.lock().unwrap(),
        [VTScanPhase::Hashing, VTScanPhase::Lookup]
    );
    assert_eq!(fake.requests().len(), 1);
    phases.lock().unwrap().clear();

    let result = client.scan_file_with_upload(
        path.to_str().unwrap(),
        sha256,
        &Arc::new(AtomicBool::new(false)),
    );

    assert_eq!(result.status, VTScanStatus::Clean);
    assert_eq!(
        *phases.lock().unwrap(),
        [
            VTScanPhase::Hashing,
            VTScanPhase::Lookup,
            VTScanPhase::Uploading,
            VTScanPhase::Analyzing,
        ]
    );
}

#[test]
fn rate_limit_wait_is_reported_and_cancellable() {
    let fake = Arc::new(FakeHttp::scripted(
        (0..4).map(|_| json_response(200, &report(0, 0))).collect(),
    ));
    let cancelled = Arc::new(AtomicBool::new(false));
    let phases = Arc::new(Mutex::new(Vec::new()));
    let client = VirusTotalClient::with_transport("a1", "http://fake/api/v3", fake.clone())
        .unwrap()
        .with_progress({
            let phases = Arc::clone(&phases);
            let cancelled = Arc::clone(&cancelled);
            move |phase| {
                phases.lock().unwrap().push(phase);
                if phase == VTScanPhase::RateLimit {
                    cancelled.store(true, Ordering::SeqCst);
                }
            }
        });
    let fixture = fixture_dir();
    let path = temporary_file(&fixture, "known", b"known content");
    for _ in 0..4 {
        let result = client.scan_file(path.to_str().unwrap(), &cancelled);
        assert_eq!(result.status, VTScanStatus::Clean);
    }
    phases.lock().unwrap().clear();

    let result = client.scan_file(path.to_str().unwrap(), &cancelled);

    assert_eq!(result.status, VTScanStatus::Error);
    assert_eq!(result.error_message.as_deref(), Some("Scan cancelled"));
    assert_eq!(
        *phases.lock().unwrap(),
        [
            VTScanPhase::Hashing,
            VTScanPhase::Lookup,
            VTScanPhase::RateLimit,
        ]
    );
    assert_eq!(fake.requests().len(), 4);
}
