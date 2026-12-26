#![cfg(target_os = "linux")]

use gcp_auth::{CustomServiceAccount, TokenProvider};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("gam-grant-fixture-{}-{now}", std::process::id()));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("own synthetic fixture directory");
        Self(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0.join("fixture.json"));
        let _ = fs::remove_dir(&self.0);
    }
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
    let path = PathBuf::from(
        std::env::var_os("GOOGLE_APPLICATION_CREDENTIALS").expect("fixture file path"),
    );
    assert_eq!(path.file_name().unwrap(), "fixture.json");
    let home = PathBuf::from(std::env::var_os("HOME").expect("fixture home"));
    assert_eq!(path.parent(), Some(home.as_path()));
    assert!(home.starts_with(std::env::temp_dir()));
    assert!(
        home.file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("gam-grant-fixture-")
    );
    assert_eq!(
        fs::symlink_metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(fs::symlink_metadata(&path).unwrap().file_type().is_file());
    let value: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let uri = reqwest::Url::parse(value["token_uri"].as_str().unwrap()).unwrap();
    assert_eq!(
        uri.host_str()
            .and_then(|host| host.parse::<Ipv4Addr>().ok()),
        Some(Ipv4Addr::LOCALHOST)
    );
    assert_eq!(uri.scheme(), "http");
    assert!(uri.port().is_some());
    assert!(uri.username().is_empty() && uri.password().is_none());
    assert!(uri.query().is_none() && uri.fragment().is_none());
    assert_eq!(uri.path(), "/token");
    assert_eq!(value["project_id"], "fixture-project");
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
    let endpoint = http::Uri::builder()
        .scheme(http::uri::Scheme::HTTP)
        .authority(listener.local_addr().unwrap().to_string())
        .path_and_query("/token")
        .build()
        .unwrap()
        .to_string();
    let creds = json!({"project_id":"fixture-project", "client_email":"fixture@example.invalid", "private_key": key, "token_uri":endpoint}).to_string();
    let scratch = Scratch::new();
    let path = scratch.0.join("fixture.json");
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
    assert!(CustomServiceAccount::from_file(scratch.0.join("missing.json")).is_err());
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
    let child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "explicit_adc_fixture_child"])
        .env_clear()
        .env("HOME", &scratch.0)
        .env("TMPDIR", scratch.0.parent().unwrap())
        .env("GOOGLE_APPLICATION_CREDENTIALS", &path)
        .env("GAM_SYNTHETIC_ADC_CHILD", "1")
        .output()
        .expect("isolated fake ADC child");
    assert!(
        child.status.success(),
        "isolated explicit ADC fixture failed"
    );
    server.join().unwrap();
}
