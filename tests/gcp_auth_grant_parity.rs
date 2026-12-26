#![cfg(target_os = "linux")]

use gcp_auth::{CustomServiceAccount, TokenProvider};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn new_fixture_root() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("gam-grant-fixture-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .expect("private synthetic fixture directory")
}

fn checked_fixture_path(home: &Path, supplied: &Path) -> Result<PathBuf, &'static str> {
    // Canonicalize untrusted environment paths before any file access. The
    // only allowed location is an owned direct child of the fixed Linux temp
    // root, and the only allowed file is that directory's synthetic fixture.
    let temp_root = fs::canonicalize("/tmp").map_err(|_| "fixture temp root")?;
    let root = fs::canonicalize(home).map_err(|_| "fixture home")?;
    if !root.starts_with(&temp_root) {
        return Err("fixture home outside temp root");
    }
    if root.as_os_str() != home.as_os_str() || root.parent() != Some(temp_root.as_path()) {
        return Err("fixture home not exact canonical child");
    }
    if !root
        .file_name()
        .is_some_and(|name| name.to_string_lossy().starts_with("gam-grant-fixture-"))
    {
        return Err("fixture home name");
    }
    let root_meta = fs::metadata(&root).map_err(|_| "fixture home metadata")?;
    let process_uid = fs::metadata("/proc/self")
        .map_err(|_| "fixture process ownership")?
        .uid();
    if !root_meta.is_dir()
        || root_meta.permissions().mode() & 0o7777 != 0o700
        || root_meta.uid() != process_uid
    {
        return Err("fixture home not private and owned");
    }
    let path = fs::canonicalize(supplied).map_err(|_| "fixture file path")?;
    if !path.starts_with(&root) {
        return Err("fixture file outside home");
    }
    if path.as_os_str() != supplied.as_os_str() || path != root.join("fixture.json") {
        return Err("fixture file not exact canonical path");
    }
    let meta = fs::metadata(&path).map_err(|_| "fixture file metadata")?;
    if !meta.is_file()
        || meta.permissions().mode() & 0o7777 != 0o600
        || meta.uid() != root_meta.uid()
    {
        return Err("fixture file not private and owned");
    }
    Ok(path)
}

#[test]
fn synthetic_adc_path_rejects_other_files_and_noncanonical_paths() {
    let scratch = new_fixture_root();
    let other = new_fixture_root();
    let root = fs::canonicalize(scratch.path()).unwrap();
    let other_root = fs::canonicalize(other.path()).unwrap();
    let fixture = root.join("fixture.json");
    let other_file = other_root.join("fixture.json");
    for path in [&fixture, &other_file] {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap();
    }
    assert_eq!(checked_fixture_path(&root, &fixture), Ok(fixture.clone()));
    assert!(checked_fixture_path(&root, &other_file).is_err());
    let alias = root.join("alias.json");
    std::os::unix::fs::symlink(&fixture, &alias).unwrap();
    assert!(checked_fixture_path(&root, &alias).is_err());
    let noncanonical = root.join(".").join("fixture.json");
    assert!(checked_fixture_path(&root, &noncanonical).is_err());
    fs::set_permissions(&fixture, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(checked_fixture_path(&root, &fixture).is_err());
    fs::remove_file(&fixture).unwrap();
    std::os::unix::fs::symlink(&other_file, &fixture).unwrap();
    assert!(checked_fixture_path(&root, &fixture).is_err());
}

const MAX_FIXTURE_BYTES: usize = 8192;
const FIXTURE_PREFIX: &str =
    r#"{"project_id":"fixture-project","client_email":"fixture@example.invalid","private_key":"#;

fn loopback_endpoint(port: u16) -> String {
    assert_ne!(port, 0);
    http::Uri::builder()
        .scheme(http::uri::Scheme::HTTP)
        .authority(std::net::SocketAddrV4::new(Ipv4Addr::LOCALHOST, port).to_string())
        .path_and_query("/token")
        .build()
        .unwrap()
        .to_string()
}

fn synthetic_fixture_json(key: &str, endpoint: &str) -> String {
    format!(
        "{FIXTURE_PREFIX}{},\"token_uri\":{}}}",
        serde_json::to_string(key).unwrap(),
        serde_json::to_string(endpoint).unwrap()
    )
}

fn matches_synthetic_fixture(bytes: &[u8], endpoint: &str) -> bool {
    // The fixture is written locally in this one canonical field order.
    // Validate the exact closed framing and bounded, single escaped key value
    // instead of deserializing arbitrary bytes from an environment-selected file.
    if bytes.len() > MAX_FIXTURE_BYTES {
        return false;
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let suffix = format!(
        ",\"token_uri\":{}}}",
        serde_json::to_string(endpoint).unwrap()
    );
    let Some(encoded) = text
        .strip_prefix(FIXTURE_PREFIX)
        .and_then(|s| s.strip_suffix(&suffix))
        .and_then(|s| s.strip_prefix('"'))
        .and_then(|s| s.strip_suffix('"'))
    else {
        return false;
    };
    // The locally generated PEM is encoded as one JSON string. Its alphabet
    // permits base64, marker text and escaped newlines only, never extra
    // JSON structure, arbitrary escapes or embedded quotes.
    !encoded.is_empty()
        && encoded.split("\\n").any(|line| !line.is_empty())
        && encoded.split("\\n").all(|line| {
            line.bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=' | b'-' | b' '))
        })
}

#[test]
fn synthetic_fixture_framing_rejects_unbounded_or_altered_json() {
    let endpoint = loopback_endpoint(40123);
    let other_endpoint = loopback_endpoint(40124);
    let valid = synthetic_fixture_json("synthetic-key\n", &endpoint);
    assert!(matches_synthetic_fixture(valid.as_bytes(), &endpoint));
    assert!(!matches_synthetic_fixture(
        valid.as_bytes(),
        &other_endpoint
    ));
    assert!(!matches_synthetic_fixture(
        synthetic_fixture_json("bad\"key", &endpoint).as_bytes(),
        &endpoint
    ));
    assert!(!matches_synthetic_fixture(
        synthetic_fixture_json("bad\tkey", &endpoint).as_bytes(),
        &endpoint
    ));
    assert!(!matches_synthetic_fixture(
        valid
            .replace("\"fixture-project\"", "\"other-project\"")
            .as_bytes(),
        &endpoint
    ));
    assert!(!matches_synthetic_fixture(
        format!("{valid} ").as_bytes(),
        &endpoint
    ));
    assert!(!matches_synthetic_fixture(
        synthetic_fixture_json(&"A".repeat(MAX_FIXTURE_BYTES), &endpoint).as_bytes(),
        &endpoint
    ));
}

fn decode_jwt_part(input: &str) -> Value {
    // The only data decoded here is the locally generated fixture assertion.
    let mut bytes = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in input.bytes().take_while(|c| *c != b'=') {
        let sextet = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => panic!("invalid synthetic assertion encoding"),
        };
        acc = (acc << 6) | u32::from(sextet);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    serde_json::from_slice(&bytes).expect("synthetic assertion JSON")
}

fn receive(
    stream: &mut TcpStream,
    endpoint: &str,
    expected_scope: &str,
    result: &str,
    expiry: u64,
) {
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut request = Vec::new();
    let mut buf = [0u8; 1024];
    let header_end = loop {
        let n = stream.read(&mut buf).unwrap();
        assert!(n > 0 && request.len() + n <= 16_384);
        request.extend_from_slice(&buf[..n]);
        if let Some(i) = request.windows(4).position(|x| x == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let header = std::str::from_utf8(&request[..header_end]).unwrap();
    assert!(header.starts_with("POST /token HTTP/1."));
    let n: usize = header
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse().unwrap())
        })
        .expect("bounded fixture HTTP body length");
    assert!(n <= 8192);
    while request.len() < header_end + n {
        let got = stream.read(&mut buf).unwrap();
        assert!(got > 0 && request.len() + got <= 16_384);
        request.extend_from_slice(&buf[..got]);
    }
    let body = std::str::from_utf8(&request[header_end..header_end + n]).unwrap();
    let mut url = reqwest::Url::parse(endpoint).unwrap();
    url.set_query(Some(body));
    let fields: BTreeMap<_, _> = url.query_pairs().into_owned().collect();
    assert_eq!(fields.len(), 2);
    assert_eq!(
        fields["grant_type"],
        "urn:ietf:params:oauth:grant-type:jwt-bearer"
    );
    let jwt: Vec<_> = fields["assertion"].split('.').collect();
    assert_eq!(jwt.len(), 3);
    assert!(!jwt[2].is_empty());
    let claims = decode_jwt_part(jwt[1]);
    let h = decode_jwt_part(jwt[0]);
    assert_eq!(h["alg"], "RS256");
    assert_eq!(claims["iss"], "fixture@example.invalid");
    assert_eq!(claims["aud"], endpoint);
    assert_eq!(claims["scope"], expected_scope);
    let iat = claims["iat"].as_i64().unwrap();
    let exp = claims["exp"].as_i64().unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    assert!((now - iat).abs() <= 10);
    assert_eq!(exp - iat, 3595);
    let response = json!({"access_token": result, "expires_in": expiry}).to_string();
    write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", response.len(), response).unwrap();
    stream.flush().unwrap();
}

async fn assert_provider(
    provider: &dyn TokenProvider,
    scope: &str,
    expected: &str,
) -> Arc<gcp_auth::Token> {
    assert_eq!(
        &*provider.project_id().await.expect("fixture identity"),
        "fixture-project"
    );
    let token = provider
        .token(&[scope])
        .await
        .expect("loopback fixture grant");
    assert_eq!(token.as_str(), expected);
    token
}

// Called only by the parent with a process-local, newly created fixture file.
#[tokio::test]
async fn explicit_adc_fixture_child() {
    if std::env::var_os("GAM_SYNTHETIC_ADC_CHILD").is_none() {
        return;
    }
    let supplied = PathBuf::from(
        std::env::var_os("GOOGLE_APPLICATION_CREDENTIALS").expect("fixture file path"),
    );
    let home = PathBuf::from(std::env::var_os("HOME").expect("fixture home"));
    let path = checked_fixture_path(&home, &supplied).expect("exact private synthetic fixture");
    let port = std::env::var("GAM_SYNTHETIC_ADC_PORT")
        .expect("fixture port")
        .parse::<u16>()
        .expect("numeric fixture port");
    let endpoint = loopback_endpoint(port);
    let mut bytes = Vec::new();
    fs::File::open(&path)
        .expect("private fixture file")
        .take((MAX_FIXTURE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .expect("bounded fixture read");
    assert!(
        matches_synthetic_fixture(&bytes, &endpoint),
        "not the exact synthetic grant fixture"
    );
    // Explicit selected fake file is present and valid; provider cannot fall back to host ADC.
    let provider = gcp_auth::provider().await.expect("explicit fake ADC");
    assert!(
        !assert_provider(&*provider, "urn:fixture:adc", "fixture-result-e")
            .await
            .has_expired()
    );
}

#[tokio::test]
async fn service_account_grant_expiry_scope_and_identity_parity() {
    let generated = Command::new("openssl")
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
        ])
        .output()
        .expect("OpenSSL for ephemeral fixture key");
    assert!(generated.status.success(), "fixture key generation failed");
    let key = String::from_utf8(generated.stdout).expect("fixture PKCS8 key");

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let endpoint = loopback_endpoint(port);
    let creds = synthetic_fixture_json(&key, &endpoint);
    let scratch = new_fixture_root();
    let root = fs::canonicalize(scratch.path()).unwrap();
    let temp_root = fs::canonicalize("/tmp").unwrap();
    if !root.starts_with(&temp_root) {
        panic!("synthetic fixture outside temp root");
    }
    assert_eq!(root.parent(), Some(temp_root.as_path()));
    let path = root.join("fixture.json");
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    file.write_all(creds.as_bytes()).unwrap();
    drop(file);

    let server_endpoint = endpoint.clone();
    let server = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(20);
        for (scope, result, expiry) in [
            ("urn:fixture:json", "fixture-result-a", 19),
            ("urn:fixture:json", "fixture-result-b", 120),
            ("urn:fixture:second", "fixture-result-c", 120),
            ("urn:fixture:file", "fixture-result-d", 120),
            ("urn:fixture:adc", "fixture-result-e", 120),
        ] {
            let mut stream = loop {
                match listener.accept() {
                    Ok((s, host)) => {
                        assert!(host.ip().is_loopback());
                        break s;
                    }
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        thread::sleep(Duration::from_millis(10))
                    }
                    Err(_) => panic!("loopback grant was not observed"),
                }
            };
            receive(&mut stream, &server_endpoint, scope, result, expiry);
        }
    });
    assert!(CustomServiceAccount::from_json("{}").is_err());
    assert!(CustomServiceAccount::from_file(root.join("missing.json")).is_err());
    let provider =
        CustomServiceAccount::from_json(&creds).expect("explicit synthetic JSON constructor");
    assert!(
        assert_provider(&provider, "urn:fixture:json", "fixture-result-a")
            .await
            .has_expired()
    );
    let fresh = assert_provider(&provider, "urn:fixture:json", "fixture-result-b").await;
    assert!(!fresh.has_expired());
    let cached = provider.token(&["urn:fixture:json"]).await.unwrap();
    assert!(Arc::ptr_eq(&fresh, &cached));
    let separate = assert_provider(&provider, "urn:fixture:second", "fixture-result-c").await;
    assert!(!Arc::ptr_eq(&fresh, &separate));
    assert!(!separate.has_expired());

    let provider =
        CustomServiceAccount::from_file(&path).expect("explicit synthetic file constructor");
    assert!(
        !assert_provider(&provider, "urn:fixture:file", "fixture-result-d")
            .await
            .has_expired()
    );

    // No process-global mutation and no real credentials inherited.
    let child = Command::new("/proc/self/exe")
        .args(["--exact", "explicit_adc_fixture_child"])
        .env_clear()
        .env("HOME", &root)
        .env("TMPDIR", "/tmp")
        .env("GOOGLE_APPLICATION_CREDENTIALS", &path)
        .env("GAM_SYNTHETIC_ADC_CHILD", "1")
        .env("GAM_SYNTHETIC_ADC_PORT", port.to_string())
        .output()
        .expect("isolated fake ADC child");
    assert!(
        child.status.success(),
        "isolated explicit ADC fixture failed"
    );
    server.join().unwrap();
}
