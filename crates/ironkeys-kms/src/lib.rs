//! An AWS KMS client for IronKeys: private keys stay in KMS, and this sends
//! digests to sign and peer public keys to agree with.
//!
//! Requests are SigV4-signed with the host's AWS credentials and sent over
//! IronSocketLayer's TLS 1.3 client, authenticated against the bundled public
//! root store. No AWS SDK, third-party TLS library or C code is involved.
//!
//! Moved from IronPrivacyGuard's `src/kms.rs` (commit `0e6344d`): the
//! credential chain, SigV4, the endpoints, the transport and the KMS calls,
//! with IPG's types replaced by this crate's own and its JSON by IronCrypto's
//! `ic-json`. IPG's identity formats and its ML-DSA signing are not here.
//!
//! # Configuration
//!
//! Credentials follow the AWS SDK order: `AWS_ACCESS_KEY_ID` and
//! `AWS_SECRET_ACCESS_KEY` (with optional `AWS_SESSION_TOKEN`), web identity
//! federation, a static profile, an IAM Identity Center profile, container
//! credentials, then EC2 instance credentials through IMDSv2.
//! `IRONKEYS_KMS_FIPS=1` selects the FIPS endpoints and narrows the handshake
//! to P-384 or P-256 with AES-GCM. `IRONKEYS_KMS_ENDPOINT` overrides the KMS
//! endpoint for local tests and allows plain HTTP only on loopback. A
//! [`Client`] can be given each of these directly instead, which takes
//! precedence over the environment.
//!
//! Nothing here is FIPS 140 validated on the client side. AWS's HSMs are; this
//! client and IronCrypto are not.
mod json;
mod secrets;
mod tls_roots;

use ic_core::traits::{Digest as _, Mac};
use ic_hash::Sha256;
use ic_json::Json;
use ic_mac::HmacSha256;
use json::At as _;
use secrets::Zeroizing;
use std::{
    io::{Read, Write},
    net::TcpStream,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// An error with a stable code, as IronPrivacyGuard reports them.
#[derive(Debug)]
pub struct Error {
    /// The stable code, such as `authentication_failed` or `provider_error`.
    pub code: &'static str,
    /// A description for a person. AWS text in it is redacted.
    pub message: String,
    /// Whether repeating the operation unchanged may succeed.
    pub retryable: bool,
}

/// The result of an operation in this crate.
pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    /// A non-retryable error.
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            retryable: false,
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::new("io_error", e.to_string())
    }
}

impl From<ic_core::Error> for Error {
    fn from(e: ic_core::Error) -> Self {
        // A failed self-test leaves IronCrypto refusing every operation,
        // hashes included; that is not the caller's input at fault.
        if matches!(
            e.kind(),
            ic_core::ErrorKind::ModuleErrorState | ic_core::ErrorKind::SelfTestFailed
        ) {
            return Self::new(
                "internal_error",
                "The cryptographic module is in its error state and refuses service",
            );
        }
        Self::new(
            "authentication_failed",
            "Cryptographic operation rejected its input",
        )
    }
}

fn hex(data: impl AsRef<[u8]>) -> String {
    ic_core::codec::hex(data.as_ref())
}

/// Read at most `limit` bytes, growing by copying into wiped buffers because
/// responses and credential files hold secrets.
fn read_limited(mut reader: impl Read, limit: u64) -> Result<Zeroizing<Vec<u8>>> {
    let mut data = Zeroizing::new(Vec::new());
    let mut chunk = Zeroizing::new([0u8; 8192]);
    loop {
        let n = match reader.read(&mut chunk[..]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        if (data.len() + n) as u64 > limit {
            return Err(Error::new(
                "limit_exceeded",
                "Input exceeds documented size limit",
            ));
        }
        if data.capacity() - data.len() < n {
            let size = (data.len() + n).max(data.capacity() * 2).max(8192);
            let mut grown = Zeroizing::new(Vec::with_capacity(size));
            grown.extend_from_slice(&data);
            data = grown;
        }
        data.extend_from_slice(&chunk[..n]);
    }
    Ok(data)
}

/// Require an uncompressed P-384 point on the curve.
fn p384_point(encoded: &[u8]) -> Result<()> {
    if encoded.len() != 97
        || encoded[0] != 0x04
        || ic_ec::p384::AffinePoint::from_sec1(encoded).is_none()
    {
        return Err(Error::new(
            "invalid_format",
            "Expected an uncompressed P-384 point on the curve",
        ));
    }
    Ok(())
}

/// The partition and region of a KMS key ARN.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyArn {
    /// The AWS partition, such as `aws` or `aws-us-gov`.
    pub partition: String,
    /// The region the key lives in.
    pub region: String,
}

/// Parse an exact KMS key ARN. Aliases are refused because they can be
/// repointed.
pub fn parse_arn(arn: &str) -> Result<KeyArn> {
    let invalid = || {
        Error::new(
            "invalid_request",
            "Expected a KMS key ARN arn:<partition>:kms:<region>:<account>:key/<id>; aliases are not accepted",
        )
    };
    let parts: Vec<&str> = arn.splitn(6, ':').collect();
    let [prefix, partition, service, region, account, resource] = parts[..] else {
        return Err(invalid());
    };
    let id = resource.strip_prefix("key/").ok_or_else(invalid)?;
    let region_ok = !region.is_empty()
        && region.len() <= 32
        && region
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if prefix != "arn"
        || !matches!(
            partition,
            "aws" | "aws-us-gov" | "aws-cn" | "aws-iso" | "aws-iso-b"
        )
        || service != "kms"
        || !region_ok
        || account.len() != 12
        || !account.bytes().all(|b| b.is_ascii_digit())
        || id.is_empty()
        || id.len() > 64
        || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(invalid());
    }
    Ok(KeyArn {
        partition: partition.into(),
        region: region.into(),
    })
}

const MAX_RESPONSE_BYTES: u64 = 1024 * 1024;
/// DER SubjectPublicKeyInfo prefix for an uncompressed named-curve P-384 point.
const P384_SPKI_PREFIX: [u8; 23] = [
    0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b,
    0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
];

/// AWS credentials for one request.
#[derive(Clone)]
struct Credentials {
    access_key: String,
    secret_key: Zeroizing<String>,
    session_token: Option<Zeroizing<String>>,
}

/// The AWS credential chain, in SDK order: environment variables, web identity
/// federation, a static profile in the shared credentials file, an IAM Identity
/// Center (SSO) profile with a cached `aws sso login` token, container credentials
/// (ECS task roles, EKS Pod Identity), then EC2 instance-profile credentials through
/// IMDSv2.
fn credentials(
    region: &str,
    partition: &str,
    fips: bool,
    session: Option<&str>,
) -> Result<Credentials> {
    let env = |name| std::env::var(name).ok().filter(|v: &String| !v.is_empty());
    if let (Some(access_key), Some(secret)) =
        (env("AWS_ACCESS_KEY_ID"), env("AWS_SECRET_ACCESS_KEY"))
    {
        return Ok(Credentials {
            access_key,
            secret_key: Zeroizing::new(secret),
            session_token: env("AWS_SESSION_TOKEN").map(Zeroizing::new),
        });
    }
    if let Some(credentials) = web_identity_credentials(region, partition, fips, session)? {
        return Ok(credentials);
    }
    if let Some(credentials) = shared_file_credentials()? {
        return Ok(credentials);
    }
    if let Some(credentials) = sso_credentials(fips)? {
        return Ok(credentials);
    }
    if let Some(credentials) = container_credentials()? {
        return Ok(credentials);
    }
    if !env("AWS_EC2_METADATA_DISABLED").is_some_and(|v| v.eq_ignore_ascii_case("true"))
        && let Some(credentials) = instance_credentials()?
    {
        return Ok(credentials);
    }
    Err(unavailable())
}

/// A static profile (`AWS_PROFILE`, default `default`) from `AWS_SHARED_CREDENTIALS_FILE`
/// or `~/.aws/credentials`. A missing file or profile is not an error.
fn shared_file_credentials() -> Result<Option<Credentials>> {
    let env = |name| std::env::var(name).ok().filter(|v: &String| !v.is_empty());
    let Some(path) = env("AWS_SHARED_CREDENTIALS_FILE")
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
                .map(|home| std::path::Path::new(&home).join(".aws").join("credentials"))
        })
    else {
        return Ok(None);
    };
    let Ok(file) = std::fs::File::open(&path) else {
        return Ok(None);
    };
    let profile = env("AWS_PROFILE").unwrap_or_else(|| "default".into());
    let text = Zeroizing::new(
        String::from_utf8(read_limited(file, 65536)?.to_vec())
            .map_err(|_| Error::new("provider_unavailable", "AWS credentials file is not UTF-8"))?,
    );
    let (mut section, mut access_key, mut secret, mut token) = (String::new(), None, None, None);
    for line in text.lines().map(str::trim) {
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            section = name.trim().into();
        } else if section == profile
            && let Some((key, value)) = line.split_once('=')
        {
            let value = value.trim().to_string();
            match key.trim() {
                "aws_access_key_id" => access_key = Some(value),
                "aws_secret_access_key" => secret = Some(Zeroizing::new(value)),
                "aws_session_token" => token = Some(Zeroizing::new(value)),
                _ => {}
            }
        }
    }
    Ok(match (access_key, secret) {
        (Some(access_key), Some(secret_key)) => Some(Credentials {
            access_key,
            secret_key,
            session_token: token,
        }),
        _ => None,
    })
}

fn home() -> Option<std::path::PathBuf> {
    std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
}

/// `key = value` pairs of one section of an AWS INI file.
fn ini_section(text: &str, section: &str) -> Option<std::collections::BTreeMap<String, String>> {
    let (mut current, mut found, mut values) =
        (String::new(), false, std::collections::BTreeMap::new());
    for line in text.lines().map(str::trim) {
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            current = name.split_whitespace().collect::<Vec<_>>().join(" ");
            found |= current == section;
        } else if current == section
            && let Some((key, value)) = line.split_once('=')
        {
            values.insert(key.trim().to_string(), value.trim().to_string());
        }
    }
    found.then_some(values)
}

/// Unix seconds from an RFC 3339 UTC timestamp `YYYY-MM-DDTHH:MM:SS[.fff](Z|UTC)`.
fn unix_time(text: &str) -> Option<u64> {
    let number = |range: std::ops::Range<usize>| text.get(range)?.parse::<i64>().ok();
    let (year, month, day) = (number(0..4)?, number(5..7)?, number(8..10)?);
    let (hour, minute, second) = (number(11..13)?, number(14..16)?, number(17..19)?);
    if text.get(4..5)? != "-" || text.get(10..11)? != "T" || !(1..=12).contains(&month) {
        return None;
    }
    let rest = &text[19..];
    let rest = rest
        .strip_prefix('.')
        .map_or(rest, |r| r.trim_start_matches(|c: char| c.is_ascii_digit()));
    if !matches!(rest, "Z" | "UTC" | "+00:00") {
        return None;
    }
    // Days from civil (proleptic Gregorian), inverse of amz_date.
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    u64::try_from(days * 86400 + hour * 3600 + minute * 60 + second).ok()
}

/// IAM Identity Center credentials for a profile in `AWS_CONFIG_FILE` or
/// `~/.aws/config` with `sso_account_id`, `sso_role_name` and either an
/// `sso_session` or legacy `sso_start_url`/`sso_region`. Uses the token cached by
/// `aws sso login`; IPG never refreshes or creates SSO tokens.
fn sso_credentials(fips: bool) -> Result<Option<Credentials>> {
    let env = |name| std::env::var(name).ok().filter(|v: &String| !v.is_empty());
    let Some(config) = env("AWS_CONFIG_FILE")
        .map(std::path::PathBuf::from)
        .or_else(|| home().map(|h| h.join(".aws").join("config")))
    else {
        return Ok(None);
    };
    let Ok(file) = std::fs::File::open(&config) else {
        return Ok(None);
    };
    let text = String::from_utf8(read_limited(file, 65536)?.to_vec())
        .map_err(|_| Error::new("provider_unavailable", "AWS config file is not UTF-8"))?;
    let profile = env("AWS_PROFILE").unwrap_or_else(|| "default".into());
    let section = if profile == "default" {
        "default".to_string()
    } else {
        format!("profile {profile}")
    };
    let Some(values) = ini_section(&text, &section) else {
        return Ok(None);
    };
    let (Some(account), Some(role)) = (values.get("sso_account_id"), values.get("sso_role_name"))
    else {
        return Ok(None);
    };
    let session = match values.get("sso_session") {
        Some(name) => ini_section(&text, &format!("sso-session {name}")).ok_or_else(|| {
            Error::new(
                "provider_unavailable",
                "AWS profile names a missing sso-session",
            )
        })?,
        None => values.clone(),
    };
    let (Some(start_url), Some(region)) = (session.get("sso_start_url"), session.get("sso_region"))
    else {
        return Err(Error::new(
            "provider_unavailable",
            "SSO profile lacks sso_start_url or sso_region",
        ));
    };
    let expired = || {
        Error::new(
            "provider_unavailable",
            "No unexpired AWS SSO token for this profile; run `aws sso login`",
        )
    };
    // Pick the matching cached token with the latest expiry.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| expired())?
        .as_secs();
    let cache = home()
        .ok_or_else(expired)?
        .join(".aws")
        .join("sso")
        .join("cache");
    let mut token: Option<(u64, Zeroizing<String>)> = None;
    for entry in std::fs::read_dir(&cache).map_err(|_| expired())?.flatten() {
        let Ok(file) = std::fs::File::open(entry.path()) else {
            continue;
        };
        let Ok(data) = read_limited(file, 65536) else {
            continue;
        };
        let Ok(value) = json::parse(&data) else {
            continue;
        };
        let (Some(url), Some(access), Some(expires)) = (
            value.at("startUrl").as_str(),
            value.at("accessToken").as_str(),
            value.at("expiresAt").as_str().and_then(unix_time),
        ) else {
            continue;
        };
        if url == start_url
            && expires > now + 60
            && token.as_ref().is_none_or(|(t, _)| expires > *t)
        {
            token = Some((expires, Zeroizing::new(access.to_string())));
        }
    }
    let (_, token) = token.ok_or_else(expired)?;
    let endpoint = match env("AWS_ENDPOINT_URL_SSO") {
        Some(url) => {
            let (endpoint, _) = if url.starts_with("https://") {
                let authority = url.trim_start_matches("https://").trim_end_matches('/');
                let (host, port) = split_authority(authority, 443).ok_or_else(|| {
                    Error::new("invalid_request", "AWS_ENDPOINT_URL_SSO is not a valid URL")
                })?;
                (
                    Endpoint {
                        tls: true,
                        host,
                        port,
                    },
                    String::new(),
                )
            } else {
                http_url(&url).ok_or_else(|| {
                    Error::new("provider_unavailable", "Invalid AWS_ENDPOINT_URL_SSO")
                })?
            };
            if !endpoint.tls && !matches!(endpoint.host.as_str(), "localhost" | "127.0.0.1" | "::1")
            {
                return Err(Error::new(
                    "provider_unavailable",
                    "Plain-HTTP AWS endpoints are allowed only on loopback",
                ));
            }
            endpoint
        }
        None => Endpoint {
            tls: true,
            host: format!("portal.sso.{region}.amazonaws.com"),
            port: 443,
        },
    };
    let host = endpoint.authority();
    let request = Zeroizing::new(
        format!(
            "GET /federation/credentials?account_id={}&role_name={} HTTP/1.1\r\nhost: {host}\r\nx-amz-sso_bearer_token: {}\r\nconnection: close\r\n\r\n",
            form(account),
            form(role),
            token.as_str()
        )
        .into_bytes(),
    );
    let (status, body) = parse_response(&transport(&endpoint, &request, fips)?.0)?;
    if status == 401 || status == 403 {
        return Err(Error::new(
            "authentication_failed",
            "AWS SSO rejected the cached token or role; run `aws sso login`",
        ));
    }
    if status != 200 {
        return Err(Error::new(
            "provider_unavailable",
            format!("AWS SSO portal returned HTTP {status}"),
        ));
    }
    let value = json::parse(&body)
        .map_err(|_| Error::new("provider_unavailable", "Malformed AWS SSO response"))?;
    let role = &value.at("roleCredentials");
    let field = |name: &str| {
        role.at(name)
            .as_str()
            .filter(|v| !v.is_empty())
            .map(String::from)
    };
    let invalid = || Error::new("provider_unavailable", "Malformed AWS SSO response");
    Ok(Some(Credentials {
        access_key: field("accessKeyId").ok_or_else(invalid)?,
        secret_key: Zeroizing::new(field("secretAccessKey").ok_or_else(invalid)?),
        session_token: field("sessionToken").map(Zeroizing::new),
    }))
}

/// Temporary credentials JSON as returned by IMDS and container endpoints.
fn temporary(body: &[u8]) -> Result<Credentials> {
    let invalid = || Error::new("provider_unavailable", "Malformed AWS credential response");
    let value = json::parse(body).map_err(|_| invalid())?;
    let field = |name: &str| {
        value
            .at(name)
            .as_str()
            .filter(|v| !v.is_empty())
            .map(String::from)
    };
    Ok(Credentials {
        access_key: field("AccessKeyId").ok_or_else(invalid)?,
        secret_key: Zeroizing::new(field("SecretAccessKey").ok_or_else(invalid)?),
        session_token: field("Token").map(Zeroizing::new),
    })
}

/// Parse `http://host[:port]/path`. Credential endpoints never use TLS.
fn http_url(url: &str) -> Option<(Endpoint, String)> {
    let rest = url.strip_prefix("http://")?;
    let (authority, path) = rest
        .split_once('/')
        .map_or((rest, "/".to_string()), |(a, p)| (a, format!("/{p}")));
    let (host, port) = split_authority(authority, 80)?;
    Some((
        Endpoint {
            tls: false,
            host,
            port,
        },
        path,
    ))
}

/// Container credentials: `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI` against the ECS
/// agent, or `AWS_CONTAINER_CREDENTIALS_FULL_URI` limited, like the SDKs, to loopback
/// and the ECS and EKS Pod Identity link-local agents.
fn container_credentials() -> Result<Option<Credentials>> {
    let env = |name| std::env::var(name).ok().filter(|v: &String| !v.is_empty());
    let url = if let Some(relative) = env("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI") {
        format!("http://169.254.170.2{relative}")
    } else if let Some(full) = env("AWS_CONTAINER_CREDENTIALS_FULL_URI") {
        full
    } else {
        return Ok(None);
    };
    let (endpoint, path) = http_url(&url).ok_or_else(|| {
        Error::new(
            "provider_unavailable",
            "Container credential URI must be an http:// URL",
        )
    })?;
    let allowed = endpoint.host == "169.254.170.2"
        || endpoint.host == "169.254.170.23"
        || endpoint.host == "fd00:ec2::23"
        || endpoint.host == "localhost"
        || endpoint.host.starts_with("127.")
        || endpoint.host == "::1";
    if !allowed {
        return Err(Error::new(
            "provider_unavailable",
            "Container credential host must be loopback or an ECS/EKS agent address",
        ));
    }
    let token = match env("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE") {
        Some(file) => Some(Zeroizing::new(
            String::from_utf8(read_limited(std::fs::File::open(file)?, 16384)?.to_vec())
                .map_err(|_| Error::new("provider_unavailable", "Container token is not UTF-8"))?
                .trim()
                .to_string(),
        )),
        None => env("AWS_CONTAINER_AUTHORIZATION_TOKEN").map(Zeroizing::new),
    };
    let mut headers = Vec::new();
    if let Some(token) = &token {
        headers.push(("authorization", token.as_str()));
    }
    let (status, body) = http(&endpoint, "GET", &path, &headers, Duration::from_secs(5))?;
    if status != 200 {
        return Err(Error::new(
            "provider_unavailable",
            format!("Container credential endpoint returned HTTP {status}"),
        ));
    }
    temporary(&body).map(Some)
}

/// EC2 instance-profile credentials through IMDSv2 (session token required).
fn instance_credentials() -> Result<Option<Credentials>> {
    let base = std::env::var("AWS_EC2_METADATA_SERVICE_ENDPOINT")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "http://169.254.169.254".into());
    let Some((endpoint, _)) = http_url(&base) else {
        return Err(Error::new(
            "provider_unavailable",
            "Invalid AWS_EC2_METADATA_SERVICE_ENDPOINT",
        ));
    };
    // Off EC2 the address does not answer; fail fast and report no credentials.
    let timeout = Duration::from_secs(1);
    let Ok((200, token)) = http(
        &endpoint,
        "PUT",
        "/latest/api/token",
        &[("x-aws-ec2-metadata-token-ttl-seconds", "300")],
        timeout,
    ) else {
        return Ok(None);
    };
    let token = Zeroizing::new(String::from_utf8(token.to_vec()).map_err(|_| unavailable())?);
    let headers = [("x-aws-ec2-metadata-token", token.as_str())];
    let path = "/latest/meta-data/iam/security-credentials/";
    let (status, roles) = http(&endpoint, "GET", path, &headers, timeout)?;
    let role = String::from_utf8(roles.to_vec()).unwrap_or_default();
    let role = role.lines().next().unwrap_or("").trim();
    if status != 200
        || role.is_empty()
        || !role.bytes().all(|b| b.is_ascii_graphic())
        || role.contains('/')
    {
        return Ok(None);
    }
    let (status, body) = http(
        &endpoint,
        "GET",
        &format!("{path}{role}"),
        &headers,
        timeout,
    )?;
    if status != 200 {
        return Err(Error::new(
            "provider_unavailable",
            format!("IMDS returned HTTP {status}"),
        ));
    }
    temporary(&body).map(Some)
}

/// A plain-HTTP request to a credential endpoint.
fn http(
    endpoint: &Endpoint,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    timeout: Duration,
) -> Result<(u16, Zeroizing<Vec<u8>>)> {
    let host = if endpoint.host.contains(':') {
        format!("[{}]:{}", endpoint.host, endpoint.port)
    } else {
        format!("{}:{}", endpoint.host, endpoint.port)
    };
    let mut request = format!("{method} {path} HTTP/1.1\r\nhost: {host}\r\n");
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("content-length: 0\r\nconnection: close\r\n\r\n");
    let wire = Zeroizing::new(request.into_bytes());
    parse_response(&exchange(endpoint, &wire, timeout, fips_env())?.0)
}

fn unavailable() -> Error {
    Error::new(
        "provider_unavailable",
        "No AWS credentials: set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY, web identity (AWS_WEB_IDENTITY_TOKEN_FILE and AWS_ROLE_ARN), a static profile, container credentials, or run with an EC2 instance profile",
    )
}

fn hex_sha256(data: &[u8]) -> Result<String> {
    Ok(hex(Sha256::digest(data)?))
}
fn hmac(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    Ok(HmacSha256::mac(key, data)?.as_ref().to_vec())
}

/// AWS Signature Version 4 `Authorization` header for a request whose headers are
/// already lowercase, trimmed and sorted by name. `amz_date` is `YYYYMMDDTHHMMSSZ`.
#[allow(clippy::too_many_arguments)]
fn sigv4_authorization(
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
    region: &str,
    service: &str,
    amz_date: &str,
    access_key: &str,
    secret_key: &str,
) -> Result<String> {
    let date = &amz_date[..8];
    let canonical_headers: String = headers.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let signed_headers = headers
        .iter()
        .map(|(k, _)| *k)
        .collect::<Vec<_>>()
        .join(";");
    let canonical_request = format!(
        "{method}\n{path}\n\n{canonical_headers}\n{signed_headers}\n{}",
        hex_sha256(body)?
    );
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex_sha256(canonical_request.as_bytes())?
    );
    let key = Zeroizing::new(format!("AWS4{secret_key}"));
    let mut signing = Zeroizing::new(hmac(key.as_bytes(), date.as_bytes())?);
    for part in [region, service, "aws4_request"] {
        signing = Zeroizing::new(hmac(&signing, part.as_bytes())?);
    }
    let signature = hex(hmac(&signing, string_to_sign.as_bytes())?);
    Ok(format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
    ))
}

/// UTC `YYYYMMDDTHHMMSSZ` from Unix seconds (civil-from-days, proleptic Gregorian).
fn amz_date(unix: u64) -> String {
    let (days, seconds) = ((unix / 86400) as i64, unix % 86400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z",
        seconds / 3600,
        seconds / 60 % 60,
        seconds % 60
    )
}

#[derive(Clone)]
struct Endpoint {
    tls: bool,
    /// Without brackets, even for IPv6 literals.
    host: String,
    port: u16,
}
impl Endpoint {
    /// The Host header: IPv6 literals in brackets, default ports omitted.
    fn authority(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if (self.tls && self.port == 443) || (!self.tls && self.port == 80) {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

/// Split `host`, `host:port`, `[v6]` or `[v6]:port`; the host loses its brackets.
fn split_authority(authority: &str, default_port: u16) -> Option<(String, u16)> {
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, rest) = rest.split_once(']')?;
        let port = match rest.strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None if rest.is_empty() => default_port,
            None => return None,
        };
        (host, port)
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) if !host.contains(':') => (host, port.parse().ok()?),
            Some(_) => return None,
            None => (authority, default_port),
        }
    };
    (!host.is_empty()).then(|| (host.to_string(), port))
}
/// The regional (or FIPS) endpoint, unless the host overrides it. Overrides without
/// TLS are accepted only for loopback test services.
/// Resolve a service endpoint: a host override (`IPG_KMS_ENDPOINT`, or the SDK's
/// `AWS_ENDPOINT_URL_STS`), else the regional or FIPS endpoint. Overrides without TLS
/// are accepted only for loopback test services.
/// An endpoint override: `http(s)://host[:port]`, with plain HTTP only on
/// loopback. `source` names where the value came from, for the error.
fn endpoint_url(source: &str, value: &str) -> Result<Endpoint> {
    let invalid = || {
        Error::new(
            "provider_unavailable",
            format!("{source} must be an http(s)://host[:port] URL"),
        )
    };
    let (tls, rest) = if let Some(rest) = value.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = value.strip_prefix("http://") {
        (false, rest)
    } else {
        return Err(invalid());
    };
    let authority = rest.trim_end_matches('/');
    let (host, port) =
        split_authority(authority, if tls { 443 } else { 80 }).ok_or_else(invalid)?;
    if !tls && !matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1") {
        return Err(Error::new(
            "provider_unavailable",
            "Plain-HTTP AWS endpoints are allowed only on loopback",
        ));
    }
    Ok(Endpoint { tls, host, port })
}

/// Whether `IRONKEYS_KMS_FIPS=1` asks for FIPS mode. A client set with
/// [`Client::with_fips`] does not consult it.
fn fips_env() -> bool {
    std::env::var("IRONKEYS_KMS_FIPS").is_ok_and(|v| v == "1")
}

fn endpoint(service: &str, region: &str, partition: &str, fips: bool) -> Result<Endpoint> {
    let variable = if service == "kms" {
        "IRONKEYS_KMS_ENDPOINT"
    } else {
        "AWS_ENDPOINT_URL_STS"
    };
    if let Some(value) = std::env::var(variable).ok().filter(|v| !v.is_empty()) {
        return endpoint_url(variable, &value);
    }
    let suffix = if partition == "aws-cn" {
        "amazonaws.com.cn"
    } else {
        "amazonaws.com"
    };
    Ok(Endpoint {
        tls: true,
        host: if fips {
            format!("{service}-fips.{region}.{suffix}")
        } else {
            format!("{service}.{region}.{suffix}")
        },
        port: 443,
    })
}

/// Form-encode a value for an STS query body (RFC 3986 unreserved characters kept).
fn form(value: &str) -> String {
    value
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}
/// The text of the first `<tag>` element in an STS XML response, entity-decoded.
fn xml_text(xml: &str, tag: &str) -> Option<String> {
    let start = xml.find(&format!("<{tag}>"))? + tag.len() + 2;
    let end = start + xml[start..].find(&format!("</{tag}>"))?;
    Some(
        xml[start..end]
            .trim()
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&apos;", "'")
            .replace("&amp;", "&"),
    )
}

/// Web identity federation (EKS IRSA, CI OIDC): exchange the token in
/// `AWS_WEB_IDENTITY_TOKEN_FILE` for role credentials with an unsigned STS
/// AssumeRoleWithWebIdentity call in the key's region.
fn web_identity_credentials(
    region: &str,
    partition: &str,
    fips: bool,
    session: Option<&str>,
) -> Result<Option<Credentials>> {
    let env = |name| std::env::var(name).ok().filter(|v: &String| !v.is_empty());
    let (Some(token_file), Some(role)) = (env("AWS_WEB_IDENTITY_TOKEN_FILE"), env("AWS_ROLE_ARN"))
    else {
        return Ok(None);
    };
    let token = Zeroizing::new(
        String::from_utf8(read_limited(std::fs::File::open(token_file)?, 16384)?.to_vec())
            .map_err(|_| Error::new("provider_unavailable", "Web identity token is not UTF-8"))?
            .trim()
            .to_string(),
    );
    let session =
        env("AWS_ROLE_SESSION_NAME").unwrap_or_else(|| session.unwrap_or("ironkeys").to_string());
    let body = Zeroizing::new(format!(
        "Action=AssumeRoleWithWebIdentity&Version=2011-06-15&RoleArn={}&RoleSessionName={}&WebIdentityToken={}",
        form(&role),
        form(&session),
        form(&token)
    ));
    let endpoint = endpoint("sts", region, partition, fips)?;
    let host = endpoint.authority();
    let mut wire = Zeroizing::new(
        format!(
            "POST / HTTP/1.1\r\nhost: {host}\r\ncontent-type: application/x-www-form-urlencoded\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes(),
    );
    wire.extend_from_slice(body.as_bytes());
    let (status, response) = parse_response(&transport(&endpoint, &wire, fips)?.0)?;
    let xml = Zeroizing::new(String::from_utf8_lossy(&response).into_owned());
    if status != 200 {
        let code = xml_text(&xml, "Code").unwrap_or_default();
        return Err(Error::new(
            if status < 500 {
                "authentication_failed"
            } else {
                "provider_error"
            },
            format!(
                "STS {status} {}: web identity was not accepted",
                redact(&code, 64)
            ),
        ));
    }
    let field = |tag| xml_text(&xml, tag).filter(|v| !v.is_empty());
    let invalid = || Error::new("provider_error", "Malformed STS credential response");
    Ok(Some(Credentials {
        access_key: field("AccessKeyId").ok_or_else(invalid)?,
        secret_key: Zeroizing::new(field("SecretAccessKey").ok_or_else(invalid)?),
        session_token: Some(Zeroizing::new(field("SessionToken").ok_or_else(invalid)?)),
    }))
}

fn transport(
    endpoint: &Endpoint,
    request: &[u8],
    fips: bool,
) -> Result<(Zeroizing<Vec<u8>>, Option<Transport>)> {
    exchange(endpoint, request, Duration::from_secs(30), fips)
}

fn network_error(error: std::io::Error) -> Error {
    Error {
        code: "provider_error",
        message: format!("AWS network error: {error}"),
        retryable: true,
    }
}

/// Map a TLS failure. Authentication rejection is not a transient outage and
/// never suggests retrying; only transport failures remain retryable.
fn tls_error(error: std::io::Error) -> Error {
    use ironsocketlayer::ErrorKind as Tls;
    let Some(tls) = error
        .get_ref()
        .and_then(|e| e.downcast_ref::<ironsocketlayer::Error>())
    else {
        return network_error(error);
    };
    let code = match tls.kind() {
        Tls::UnknownCa
        | Tls::BadCertificate
        | Tls::CertificateExpired
        | Tls::CertificateNameMismatch
        | Tls::BadCertificateStatus => "key_not_trusted",
        // IronCrypto refused locally; AWS's endpoint is not at fault.
        Tls::FipsModule => "internal_error",
        _ => "authentication_failed",
    };
    Error::new(code, format!("AWS TLS validation failed: {tls}"))
}

/// The key-exchange groups offered to AWS endpoints, in preference order: the
/// CNSA 2.0 hybrid first, then the other post-quantum hybrid, then classical
/// groups for an endpoint that offers no hybrid (reported as not quantum-safe
/// by [`Transport`]).
const GROUPS: [ironsocketlayer::enums::NamedGroup; 5] = {
    use ironsocketlayer::enums::NamedGroup as G;
    [
        G::SecP384r1MlKem1024,
        G::X25519MlKem768,
        G::Secp384r1,
        G::X25519,
        G::Secp256r1,
    ]
};

/// The groups offered in FIPS mode: the CNSA 2.0 hybrid, then P-384 alone.
const FIPS_GROUPS: [ironsocketlayer::enums::NamedGroup; 2] = {
    use ironsocketlayer::enums::NamedGroup as G;
    [G::SecP384r1MlKem1024, G::Secp384r1]
};

/// The TLS client configuration for AWS endpoints, built once per process
/// for each mode: TLS 1.3 against the bundled public roots, HTTP/1.1, no
/// session resumption, and AES-256-GCM first with no AES-128.
///
/// Outside FIPS mode the client offers [`GROUPS`] and ChaCha20-Poly1305 as a
/// second suite, and sends key shares for both hybrids so that an endpoint
/// without the CNSA 2.0 hybrid costs no HelloRetryRequest. In FIPS mode it
/// offers [`FIPS_GROUPS`] with AES-256-GCM only, matching the FIPS endpoints
/// it then connects to.
fn tls_config(fips: bool) -> Result<std::sync::Arc<ironsocketlayer::config::ClientConfig>> {
    use ironsocketlayer::config::{ClientConfig, Profile};
    use ironsocketlayer::enums::CipherSuite;
    static CONFIGS: [std::sync::OnceLock<std::sync::Arc<ClientConfig>>; 2] =
        [std::sync::OnceLock::new(), std::sync::OnceLock::new()];
    let slot = &CONFIGS[usize::from(fips)];
    if let Some(config) = slot.get() {
        return Ok(config.clone());
    }
    let unavailable = |e: ironsocketlayer::Error| {
        Error::new("provider_error", format!("TLS configuration failed: {e}"))
    };
    let mut config = ClientConfig::new(Profile::Default, tls_roots::root_store()?)
        .map_err(unavailable)?
        .with_alpn(&[b"http/1.1"]);
    // Each connection carries one request; tickets would only be retained state.
    config.tickets = None;
    if fips {
        config.common.groups = FIPS_GROUPS.to_vec();
        config.common.suites = vec![CipherSuite::TlsAes256GcmSha384];
        config.initial_key_shares = 1;
    } else {
        config.common.groups = GROUPS.to_vec();
        config.common.suites = vec![
            CipherSuite::TlsAes256GcmSha384,
            CipherSuite::TlsChaCha20Poly1305Sha256,
        ];
        config.initial_key_shares = 2;
    }
    Ok(slot.get_or_init(|| std::sync::Arc::new(config)).clone())
}

/// What the TLS session of one request to an AWS endpoint negotiated.
///
/// The stack's default prefers the CNSA 2.0 hybrid (ML-KEM-1024 with P-384),
/// accepts another post-quantum hybrid, and connects classically only when an
/// endpoint offers no hybrid, which it reports as not quantum-safe.
/// [`Transport::diagnostic`] says which of these happened and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transport {
    /// The host connected to.
    pub host: String,
    /// IronSocketLayer's identifier of the negotiated key-exchange group,
    /// such as `group:secp384r1mlkem1024`.
    pub group: &'static str,
    /// IronSocketLayer's identifier of the negotiated cipher suite.
    pub suite: &'static str,
    /// Whether the key exchange was the CNSA 2.0 hybrid, SecP384r1MLKEM1024.
    pub cnsa2: bool,
    /// Whether the key exchange included ML-KEM. When false the session is
    /// not quantum-safe: a recording of it could be decrypted by a quantum
    /// computer that breaks the classical group.
    pub quantum_safe: bool,
}

impl Transport {
    fn of(
        host: &str,
        group: Option<ironsocketlayer::enums::NamedGroup>,
        suite: Option<ironsocketlayer::enums::CipherSuite>,
    ) -> Self {
        use ironsocketlayer::enums::NamedGroup as G;
        Self {
            host: host.to_string(),
            group: group.map_or("group:unknown", |g| g.id()),
            suite: suite.map_or("suite:unknown", |s| s.id()),
            cnsa2: group == Some(G::SecP384r1MlKem1024),
            quantum_safe: matches!(
                group,
                Some(G::SecP384r1MlKem1024 | G::X25519MlKem768 | G::SecP256r1MlKem768)
            ),
        }
    }

    /// `None` for a CNSA 2.0 session. Otherwise what was negotiated, why the
    /// CNSA 2.0 hybrid was not, and what would reach it.
    pub fn diagnostic(&self) -> Option<String> {
        if self.cnsa2 {
            return None;
        }
        let (class, offered) = if self.quantum_safe {
            (
                "post-quantum, but not CNSA 2.0",
                "SecP384r1MLKEM1024, which this client offers first",
            )
        } else {
            (
                "not quantum-safe: classical key exchange only",
                "any post-quantum hybrid this client offers \
                 (SecP384r1MLKEM1024, X25519MLKEM768)",
            )
        };
        let hint = if self.host.contains("-fips.") {
            ""
        } else {
            " AWS's kms-fips endpoint in us-east-1 accepted SecP384r1MLKEM1024 when \
             checked (FIPS mode, IRONKEYS_KMS_FIPS=1)."
        };
        Some(format!(
            "{} negotiated {} ({class}): the endpoint did not select {offered}.{hint}",
            self.host, self.group
        ))
    }
}

fn exchange(
    endpoint: &Endpoint,
    request: &[u8],
    timeout: Duration,
    fips: bool,
) -> Result<(Zeroizing<Vec<u8>>, Option<Transport>)> {
    use std::net::ToSocketAddrs;
    let network = network_error;
    let host = endpoint.host.trim_matches(['[', ']']);
    let address = (host, endpoint.port)
        .to_socket_addrs()
        .map_err(network)?
        .next()
        .ok_or_else(|| network(std::io::ErrorKind::NotFound.into()))?;
    let socket = TcpStream::connect_timeout(&address, timeout).map_err(network)?;
    socket.set_read_timeout(Some(timeout)).map_err(network)?;
    socket.set_write_timeout(Some(timeout)).map_err(network)?;
    let (response, session) = if endpoint.tls {
        use ironsocketlayer::stream::{Timeouts, TlsStream};
        use std::io::Read as _;
        let mut client = TlsStream::connect_with(
            socket,
            tls_config(fips)?,
            host,
            Timeouts::new(timeout, timeout),
        )
        .map_err(tls_error)?;
        let session = Transport::of(host, client.report().group, client.report().suite);
        client.write_all(request).map_err(tls_error)?;
        client.flush().map_err(tls_error)?;
        // A read ends cleanly only at the server's authenticated close_notify,
        // so truncated responses are errors and are never parsed.
        let mut response = Zeroizing::new(Vec::with_capacity(16 * 1024));
        let mut chunk = Zeroizing::new([0u8; 8192]);
        loop {
            let n = match client.read(&mut chunk[..]) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(tls_error(e)),
            };
            if (response.len() + n) as u64 > MAX_RESPONSE_BYTES {
                return Err(Error::new(
                    "provider_error",
                    "KMS response exceeds size limit",
                ));
            }
            if response.capacity() - response.len() < n {
                let mut grown = Zeroizing::new(Vec::with_capacity(
                    (response.len() + n).max(response.capacity() * 2),
                ));
                grown.extend_from_slice(&response);
                response = grown;
            }
            response.extend_from_slice(&chunk[..n]);
        }
        (response, Some(session))
    } else {
        let mut stream = socket;
        stream.write_all(request).map_err(network)?;
        match read_limited(&mut stream, MAX_RESPONSE_BYTES) {
            Ok(response) => (response, None),
            Err(error) if error.code == "limit_exceeded" => {
                return Err(Error::new(
                    "provider_error",
                    "KMS response exceeds size limit",
                ));
            }
            Err(error) => return Err(network(std::io::Error::other(error.message))),
        }
    };
    if response.len() as u64 > MAX_RESPONSE_BYTES {
        return Err(Error::new(
            "provider_error",
            "KMS response exceeds size limit",
        ));
    }
    Ok((response, session))
}

/// Split an HTTP/1.1 response into status and body, decoding chunked transfer.
fn parse_response(raw: &[u8]) -> Result<(u16, Zeroizing<Vec<u8>>)> {
    let malformed = || Error::new("provider_error", "Malformed KMS HTTP response");
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(malformed)?;
    let head = std::str::from_utf8(&raw[..split]).map_err(|_| malformed())?;
    let mut body = Zeroizing::new(raw[split + 4..].to_vec());
    let mut lines = head.split("\r\n");
    let status: u16 = lines
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or_else(malformed)?;
    let chunked = lines.any(|l| {
        let l = l.to_ascii_lowercase();
        l.starts_with("transfer-encoding:") && l.contains("chunked")
    });
    if chunked {
        // Sized up front: decoded data never exceeds the chunked body.
        let (mut decoded, mut rest) = (Zeroizing::new(Vec::with_capacity(body.len())), &body[..]);
        loop {
            let end = rest
                .windows(2)
                .position(|w| w == b"\r\n")
                .ok_or_else(malformed)?;
            let size_text = std::str::from_utf8(&rest[..end]).map_err(|_| malformed())?;
            let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16)
                .map_err(|_| malformed())?;
            rest = &rest[end + 2..];
            if size == 0 {
                break;
            }
            decoded.extend_from_slice(rest.get(..size).ok_or_else(malformed)?);
            rest = rest.get(size + 2..).ok_or_else(malformed)?;
        }
        body = decoded;
    }
    Ok((status, body))
}

fn base64(data: &[u8]) -> String {
    ic_core::codec::b64(data)
}
fn unbase64(text: &str) -> Result<Vec<u8>> {
    ic_core::codec::unb64(text)
        .map_err(|_| Error::new("provider_error", "Invalid base64 in KMS response"))
}

/// Provider text made safe to return to an agent: ARNs and 12-digit account
/// IDs are redacted, control characters dropped, and the length bounded.
fn redact(text: &str, limit: usize) -> String {
    let mut out = Vec::new();
    for word in text.split(' ') {
        let digits = word.chars().filter(char::is_ascii_digit).count();
        out.push(if word.contains("arn:") {
            "[arn]"
        } else if digits >= 12 {
            "[id]"
        } else {
            word
        });
    }
    out.join(" ")
        .chars()
        .filter(|c| !c.is_control())
        .take(limit)
        .collect()
}

fn kms_error(status: u16, body: &[u8]) -> Error {
    let parsed = json::parse(body).unwrap_or(Json::Null);
    let kind = parsed
        .at("__type")
        .as_str()
        .unwrap_or("")
        .rsplit('#')
        .next()
        .unwrap_or("")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.')
        .take(64)
        .collect::<String>();
    let message = redact(
        parsed
            .at("message")
            .as_str()
            .or(parsed.at("Message").as_str())
            .unwrap_or(""),
        300,
    );
    let detail = format!("KMS {status} {kind}: {message}");
    let (code, retryable) = match kind.as_str() {
        "AccessDeniedException"
        | "UnrecognizedClientException"
        | "InvalidSignatureException"
        | "ExpiredTokenException"
        | "IncompleteSignature"
        | "InvalidClientTokenId" => ("authentication_failed", false),
        "NotFoundException" => ("hardware_not_found", false),
        "DisabledException" | "KMSInvalidStateException" | "KeyUnavailableException" => {
            ("policy_mismatch", false)
        }
        "InvalidKeyUsageException" | "UnsupportedOperationException" => {
            ("mechanism_unsupported", false)
        }
        "ThrottlingException"
        | "LimitExceededException"
        | "DependencyTimeoutException"
        | "KMSInternalException" => ("provider_error", true),
        _ => ("provider_error", status >= 500),
    };
    Error {
        code,
        message: detail,
        retryable,
    }
}

/// A KMS client for one region: each call is one SigV4-signed JSON request on
/// its own connection.
pub struct Client {
    region: String,
    partition: String,
    /// Set by [`Client::with_endpoint`]; otherwise the environment or the
    /// region's public endpoint.
    endpoint: Option<Endpoint>,
    /// Set by [`Client::with_credentials`]; otherwise the credential chain.
    credentials: Option<Credentials>,
    /// Set by [`Client::with_fips`]; otherwise `IRONKEYS_KMS_FIPS`.
    fips: Option<bool>,
    /// Set by [`Client::with_role_session_name`].
    session: Option<String>,
    /// The TLS session of this client's most recent KMS request.
    last: std::sync::Mutex<Option<Transport>>,
}
impl Client {
    fn call(&self, action: &str, request: Json) -> Result<Json> {
        let fips = self.fips.unwrap_or_else(fips_env);
        let credentials = match &self.credentials {
            Some(credentials) => credentials.clone(),
            None => credentials(&self.region, &self.partition, fips, self.session.as_deref())?,
        };
        let endpoint = match &self.endpoint {
            Some(endpoint) => endpoint.clone(),
            None => endpoint("kms", &self.region, &self.partition, fips)?,
        };
        let body = request.to_string().into_bytes();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::new("clock_unavailable", "Host clock precedes Unix epoch"))?
            .as_secs();
        let date = amz_date(now);
        let host = endpoint.authority();
        let target = format!("TrentService.{action}");
        let mut headers = vec![
            ("content-type", "application/x-amz-json-1.1"),
            ("host", host.as_str()),
            ("x-amz-date", date.as_str()),
        ];
        if let Some(token) = &credentials.session_token {
            headers.push(("x-amz-security-token", token.as_str()));
        }
        headers.push(("x-amz-target", target.as_str()));
        let authorization = sigv4_authorization(
            "POST",
            "/",
            &headers,
            &body,
            &self.region,
            "kms",
            &date,
            &credentials.access_key,
            &credentials.secret_key,
        )?;
        let mut request = String::from("POST / HTTP/1.1\r\n");
        for (name, value) in &headers {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
        request.push_str(&format!(
            "authorization: {authorization}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            body.len()
        ));
        let mut wire = Zeroizing::new(request.into_bytes());
        wire.extend_from_slice(&body);
        let (raw, session) = transport(&endpoint, &wire, fips)?;
        if let Some(session) = session {
            *self.last.lock().unwrap_or_else(|e| e.into_inner()) = Some(session);
        }
        let (status, response) = parse_response(&raw)?;
        if status != 200 {
            return Err(kms_error(status, &response));
        }
        json::parse(&response).map_err(|_| Error::new("provider_error", "Malformed KMS response"))
    }

    /// Fetch a key's public point and require the expected spec and usage.
    fn public_point(&self, arn: &str, usage: &str) -> Result<Vec<u8>> {
        let response = self.call("GetPublicKey", Json::object([("KeyId", Json::str(arn))]))?;
        if response.at("KeySpec").as_str() != Some("ECC_NIST_P384") {
            return Err(Error::new(
                "mechanism_unsupported",
                "KMS key is not ECC_NIST_P384",
            ));
        }
        if response.at("KeyUsage").as_str() != Some(usage) {
            return Err(Error::new(
                "policy_mismatch",
                format!("KMS key usage must be {usage}"),
            ));
        }
        let spki = unbase64(response.at("PublicKey").as_str().unwrap_or(""))?;
        let point = spki
            .strip_prefix(&P384_SPKI_PREFIX[..])
            .ok_or_else(|| Error::new("provider_error", "Unexpected KMS public key encoding"))?;
        p384_point(point)?;
        Ok(point.to_vec())
    }
}

/// Decode a DER ECDSA signature into fixed-width 48-byte r || s.
fn der_signature(der: &[u8]) -> Result<Vec<u8>> {
    let invalid = || Error::new("provider_error", "Malformed ECDSA signature from KMS");
    let integer = |input: &[u8]| -> Result<(Vec<u8>, usize)> {
        let (&tag, rest) = input.split_first().ok_or_else(invalid)?;
        let (&length, rest) = rest.split_first().ok_or_else(invalid)?;
        let length = usize::from(length);
        if tag != 0x02 || length == 0 || length > 49 || rest.len() < length {
            return Err(invalid());
        }
        let value = &rest[..length];
        let trimmed = if value.len() == 49 && value[0] == 0 {
            &value[1..]
        } else {
            value
        };
        if trimmed.len() > 48 {
            return Err(invalid());
        }
        let mut out = vec![0; 48 - trimmed.len()];
        out.extend_from_slice(trimmed);
        Ok((out, 2 + length))
    };
    let body = match der {
        [0x30, length, body @ ..] if usize::from(*length) == body.len() => body,
        [0x30, 0x81, length, body @ ..] if usize::from(*length) == body.len() => body,
        _ => return Err(invalid()),
    };
    let (r, used) = integer(body)?;
    let (s, rest) = integer(&body[used..])?;
    if used + rest != body.len() {
        return Err(invalid());
    }
    Ok([r, s].concat())
}

/// DER SubjectPublicKeyInfo prefix for an ML-DSA-65 key (id-ml-dsa-65,
/// 2.16.840.1.101.3.4.3.18, no parameters) followed by the 1952-byte key.
const MLDSA65_SPKI_PREFIX: [u8; 22] = [
    0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
];
const MLDSA65_PUBLIC_KEY_LEN: usize = 1952;
const MLDSA65_SIGNATURE_LEN: usize = 3309;

impl Client {
    /// The raw 1952-byte public key of the `ML_DSA_65` `SIGN_VERIFY` key at
    /// `arn`.
    pub fn mldsa65_public_key(&self, arn: &str) -> Result<Vec<u8>> {
        let response = self.call("GetPublicKey", Json::object([("KeyId", Json::str(arn))]))?;
        if response.at("KeySpec").as_str() != Some("ML_DSA_65") {
            return Err(Error::new(
                "mechanism_unsupported",
                "KMS key is not ML_DSA_65",
            ));
        }
        if response.at("KeyUsage").as_str() != Some("SIGN_VERIFY") {
            return Err(Error::new(
                "policy_mismatch",
                "KMS key usage must be SIGN_VERIFY",
            ));
        }
        let spki = unbase64(response.at("PublicKey").as_str().unwrap_or(""))?;
        let key = spki
            .strip_prefix(&MLDSA65_SPKI_PREFIX[..])
            .filter(|key| key.len() == MLDSA65_PUBLIC_KEY_LEN)
            .ok_or_else(|| Error::new("provider_error", "Unexpected KMS ML-DSA key encoding"))?;
        Ok(key.to_vec())
    }

    /// Sign a FIPS 204 message representative (external mu) with the
    /// `ML_DSA_65` key at `arn`. The caller computes `mu` from the public
    /// key, its context and the message; the result is the 3309-byte pure
    /// ML-DSA-65 signature over that message.
    pub fn sign_mldsa65_mu(&self, arn: &str, mu: &[u8; 64]) -> Result<Vec<u8>> {
        let response = self.call(
            "Sign",
            Json::object([
                ("KeyId", Json::str(arn)),
                ("Message", Json::str(base64(mu))),
                ("MessageType", Json::str("EXTERNAL_MU")),
                ("SigningAlgorithm", Json::str("ML_DSA_SHAKE_256")),
            ]),
        )?;
        let signature = unbase64(response.at("Signature").as_str().unwrap_or(""))?;
        if signature.len() != MLDSA65_SIGNATURE_LEN {
            return Err(Error::new(
                "provider_error",
                "KMS returned an unexpected ML-DSA signature length",
            ));
        }
        Ok(signature)
    }

    /// A client for the region and partition of `arn`.
    pub fn for_key(arn: &str) -> Result<Self> {
        let parsed = parse_arn(arn)?;
        Ok(Self {
            region: parsed.region,
            partition: parsed.partition,
            endpoint: None,
            credentials: None,
            fips: None,
            session: None,
            last: std::sync::Mutex::new(None),
        })
    }

    /// What the TLS session of this client's most recent KMS request
    /// negotiated, or `None` before the first request and for a plain-HTTP
    /// endpoint (a test endpoint set with [`Client::with_endpoint`]). Check
    /// [`Transport::diagnostic`] to report a session that was not CNSA 2.0 or
    /// not quantum-safe.
    pub fn last_transport(&self) -> Option<Transport> {
        self.last.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Turn FIPS mode on or off for this client, whatever `IRONKEYS_KMS_FIPS`
    /// says: the `kms-fips` and `sts-fips` endpoints, and a handshake
    /// narrowed to SecP384r1MLKEM1024 (ML-KEM-1024 with P-384), then P-384
    /// alone, with AES-256-GCM. This selects endpoints and algorithms; it does
    /// not make this client a validated module.
    pub fn with_fips(mut self, fips: bool) -> Self {
        self.fips = Some(fips);
        self
    }

    /// The role session name for web identity federation when
    /// `AWS_ROLE_SESSION_NAME` is not set. The default is `ironkeys`.
    pub fn with_role_session_name(mut self, name: &str) -> Self {
        self.session = Some(name.into());
        self
    }

    /// Send requests to `url` (`http(s)://host[:port]`) instead of the
    /// region's endpoint, taking precedence over `IRONKEYS_KMS_ENDPOINT`.
    /// Plain HTTP is accepted only for a loopback host.
    pub fn with_endpoint(mut self, url: &str) -> Result<Self> {
        self.endpoint = Some(endpoint_url("The KMS endpoint", url)?);
        Ok(self)
    }

    /// Sign requests with these credentials instead of searching the
    /// credential chain. The client keeps its copies in wiped buffers.
    pub fn with_credentials(
        mut self,
        access_key: &str,
        secret_key: &str,
        session_token: Option<&str>,
    ) -> Self {
        self.credentials = Some(Credentials {
            access_key: access_key.into(),
            secret_key: Zeroizing::new(secret_key.into()),
            session_token: session_token.map(|token| Zeroizing::new(token.into())),
        });
        self
    }

    /// The uncompressed P-384 public point of the key at `arn`, which must be
    /// an `ECC_NIST_P384` key of `usage`: `SIGN_VERIFY` or `KEY_AGREEMENT`.
    pub fn p384_public_point(&self, arn: &str, usage: &str) -> Result<Vec<u8>> {
        self.public_point(arn, usage)
    }

    /// Sign a SHA-384 digest with the `SIGN_VERIFY` key at `arn`. The result
    /// is fixed-width `r || s`.
    pub fn sign_p384_digest(&self, arn: &str, digest: &[u8; 48]) -> Result<Vec<u8>> {
        let response = self.call(
            "Sign",
            Json::object([
                ("KeyId", Json::str(arn)),
                ("Message", Json::str(base64(digest))),
                ("MessageType", Json::str("DIGEST")),
                ("SigningAlgorithm", Json::str("ECDSA_SHA_384")),
            ]),
        )?;
        der_signature(&unbase64(response.at("Signature").as_str().unwrap_or(""))?)
    }

    /// ECDH between the `KEY_AGREEMENT` key at `arn` and an uncompressed
    /// P-384 peer point. KMS returns the raw shared secret to this process.
    pub fn derive_shared_secret(
        &self,
        arn: &str,
        peer: &[u8],
    ) -> Result<ic_core::Zeroizing<Vec<u8>>> {
        p384_point(peer)?;
        let spki = [&P384_SPKI_PREFIX[..], peer].concat();
        let response = self.call(
            "DeriveSharedSecret",
            Json::object([
                ("KeyId", Json::str(arn)),
                ("KeyAgreementAlgorithm", Json::str("ECDH")),
                ("PublicKey", Json::str(base64(&spki))),
            ]),
        )?;
        let shared = ic_core::Zeroizing::new(unbase64(
            response.at("SharedSecret").as_str().unwrap_or(""),
        )?);
        if shared.len() != 48 {
            return Err(Error::new(
                "provider_error",
                "KMS returned an unexpected shared secret length",
            ));
        }
        Ok(shared)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_module_is_not_blamed_on_the_input() {
        use ic_core::ErrorKind as K;
        for kind in [K::ModuleErrorState, K::SelfTestFailed] {
            assert_eq!(
                Error::from(ic_core::Error::new(kind, "test")).code,
                "internal_error"
            );
        }
        for kind in [K::AuthenticationFailed, K::InvalidLength] {
            let error = Error::from(ic_core::Error::new(kind, "test"));
            assert_eq!(error.code, "authentication_failed");
        }
    }

    #[test]
    fn an_explicit_endpoint_allows_plain_http_only_on_loopback() {
        let arn = "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";
        let client = || Client::for_key(arn).unwrap();
        for url in [
            "http://127.0.0.1:8080",
            "http://localhost:1/",
            "http://[::1]:9",
            "https://kms.example.com",
        ] {
            assert!(client().with_endpoint(url).is_ok(), "{url}");
        }
        for url in [
            "http://kms.example.com",
            "http://10.0.0.1:8080",
            "ftp://127.0.0.1",
            "127.0.0.1:8080",
        ] {
            assert!(client().with_endpoint(url).is_err(), "{url}");
        }
        assert!(Client::for_key("alias/signing").is_err());
    }

    #[test]
    fn tls_configuration_accepts_bundled_roots() {
        // The real bundled data; no test verifier or custom roots are installed.
        assert_eq!(tls_roots::root_store().unwrap().len(), 121);
    }

    #[test]
    fn fips_mode_selects_fips_endpoints_and_a_narrowed_handshake() {
        use ironsocketlayer::enums::{CipherSuite, NamedGroup};
        // Skipped when the environment overrides the endpoints under test.
        if ["IRONKEYS_KMS_ENDPOINT", "AWS_ENDPOINT_URL_STS"]
            .iter()
            .any(|name| std::env::var(name).is_ok_and(|v| !v.is_empty()))
        {
            return;
        }
        let host = |service, region, partition, fips| {
            endpoint(service, region, partition, fips).unwrap().host
        };
        assert_eq!(
            host("kms", "us-east-1", "aws", false),
            "kms.us-east-1.amazonaws.com"
        );
        assert_eq!(
            host("kms", "us-east-1", "aws", true),
            "kms-fips.us-east-1.amazonaws.com"
        );
        assert_eq!(
            host("sts", "us-gov-west-1", "aws-us-gov", true),
            "sts-fips.us-gov-west-1.amazonaws.com"
        );
        assert_eq!(
            host("kms", "cn-north-1", "aws-cn", false),
            "kms.cn-north-1.amazonaws.com.cn"
        );
        // Each mode has its own configuration; one does not leak into the other.
        let narrowed = tls_config(true).unwrap();
        assert_eq!(
            narrowed.common.groups,
            [NamedGroup::SecP384r1MlKem1024, NamedGroup::Secp384r1]
        );
        assert_eq!(narrowed.common.suites, [CipherSuite::TlsAes256GcmSha384]);
        let default = tls_config(false).unwrap();
        assert_ne!(default.common.groups, narrowed.common.groups);
        assert_eq!(
            tls_config(true).unwrap().common.groups,
            narrowed.common.groups
        );
    }

    #[test]
    fn the_default_handshake_is_cnsa_first_with_no_aes_128() {
        use ironsocketlayer::enums::{CipherSuite, NamedGroup as G};
        let config = tls_config(false).unwrap();
        // CNSA 2.0 hybrid, the other hybrid, then classical P-384, X25519,
        // P-256 for an endpoint with no hybrid.
        assert_eq!(
            config.common.groups,
            [
                G::SecP384r1MlKem1024,
                G::X25519MlKem768,
                G::Secp384r1,
                G::X25519,
                G::Secp256r1
            ]
        );
        assert_eq!(
            config.common.suites,
            [
                CipherSuite::TlsAes256GcmSha384,
                CipherSuite::TlsChaCha20Poly1305Sha256
            ]
        );
        // Both hybrids carry a share in the first flight, so an endpoint
        // without the CNSA 2.0 hybrid needs no HelloRetryRequest.
        assert_eq!(
            ironsocketlayer::client::initial_share_groups(&config),
            [G::SecP384r1MlKem1024, G::X25519MlKem768]
        );
        for config in [tls_config(false).unwrap(), tls_config(true).unwrap()] {
            assert!(
                !config
                    .common
                    .suites
                    .contains(&CipherSuite::TlsAes128GcmSha256)
            );
        }
    }

    #[test]
    fn a_session_is_classed_by_its_group_and_explained_unless_cnsa() {
        use ironsocketlayer::enums::{CipherSuite, NamedGroup as G};
        let suite = Some(CipherSuite::TlsAes256GcmSha384);
        let cnsa = Transport::of(
            "kms-fips.us-east-1.amazonaws.com",
            Some(G::SecP384r1MlKem1024),
            suite,
        );
        assert!(cnsa.cnsa2 && cnsa.quantum_safe);
        assert_eq!(cnsa.group, "group:secp384r1mlkem1024");
        assert_eq!(cnsa.suite, "suite:tls-aes-256-gcm-sha384");
        assert_eq!(cnsa.diagnostic(), None);

        for hybrid in [G::X25519MlKem768, G::SecP256r1MlKem768] {
            let t = Transport::of("kms.us-east-1.amazonaws.com", Some(hybrid), suite);
            assert!(t.quantum_safe && !t.cnsa2);
            let d = t.diagnostic().unwrap();
            assert!(d.contains("post-quantum, but not CNSA 2.0"), "{d}");
            assert!(d.contains("IRONKEYS_KMS_FIPS=1"), "{d}");
        }

        for classical in [
            Some(G::Secp384r1),
            Some(G::X25519),
            Some(G::Secp256r1),
            None,
        ] {
            let t = Transport::of("kms.us-east-1.amazonaws.com", classical, suite);
            assert!(!t.quantum_safe && !t.cnsa2);
            let d = t.diagnostic().unwrap();
            assert!(d.contains("not quantum-safe"), "{d}");
        }

        // A FIPS endpoint is not told to try FIPS mode.
        let fips = Transport::of(
            "kms-fips.us-east-1.amazonaws.com",
            Some(G::Secp384r1),
            suite,
        );
        let d = fips.diagnostic().unwrap();
        assert!(
            d.contains("not quantum-safe") && !d.contains("IRONKEYS_KMS_FIPS"),
            "{d}"
        );
    }

    /// Handshakes with the public KMS endpoints in us-east-1, sending one
    /// unsigned GET (KMS refuses it; only the TLS session is checked). Needs
    /// network access, so it runs only with `IRONKEYS_TEST_KMS_TLS=1`. No
    /// credentials are used and nothing billable happens.
    #[test]
    fn aws_kms_endpoints_negotiate_the_expected_hybrids() {
        if std::env::var("IRONKEYS_TEST_KMS_TLS").as_deref() != Ok("1") {
            return;
        }
        let probe = |host: &str, fips: bool| {
            let endpoint = Endpoint {
                host: host.to_string(),
                port: 443,
                tls: true,
            };
            let request = format!(
                "GET / HTTP/1.1
host: {host}
connection: close

"
            );
            exchange(&endpoint, request.as_bytes(), Duration::from_secs(30), fips)
                .unwrap()
                .1
                .unwrap()
        };
        let fips = probe("kms-fips.us-east-1.amazonaws.com", true);
        assert_eq!(fips.group, "group:secp384r1mlkem1024");
        assert_eq!(fips.suite, "suite:tls-aes-256-gcm-sha384");
        assert!(fips.cnsa2);
        let regular = probe("kms.us-east-1.amazonaws.com", false);
        assert!(regular.quantum_safe, "{regular:?}");
        eprintln!("{}", regular.diagnostic().unwrap_or_default());
    }

    #[test]
    fn tls_validation_failures_never_suggest_network_retries() {
        use ironsocketlayer::ErrorKind as Tls;
        let wrap = |kind| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                ironsocketlayer::Error::new(kind, "test"),
            )
        };
        for (kind, code) in [
            (Tls::UnknownCa, "key_not_trusted"),
            (Tls::CertificateNameMismatch, "key_not_trusted"),
            (Tls::CertificateExpired, "key_not_trusted"),
            (Tls::HandshakeFailure, "authentication_failed"),
            (Tls::FipsModule, "internal_error"),
            (Tls::Decode, "authentication_failed"),
        ] {
            let error = tls_error(wrap(kind));
            assert!(!error.retryable);
            assert_eq!(error.code, code);
            assert!(error.message.starts_with("AWS TLS validation failed"));
        }
        // A transport failure without a TLS cause stays a retryable outage.
        let closed = tls_error(std::io::ErrorKind::UnexpectedEof.into());
        assert_eq!(closed.code, "provider_error");
        assert!(closed.retryable);
        let timeout = network_error(std::io::ErrorKind::TimedOut.into());
        assert_eq!(timeout.code, "provider_error");
        assert!(timeout.retryable);
    }

    #[test]
    fn sigv4_matches_the_published_get_vanilla_vector() {
        // AWS Signature Version 4 test suite, "get-vanilla".
        let authorization = sigv4_authorization(
            "GET",
            "/",
            &[
                ("host", "example.amazonaws.com"),
                ("x-amz-date", "20150830T123600Z"),
            ],
            b"",
            "us-east-1",
            "service",
            "20150830T123600Z",
            "AKIDEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
        )
        .unwrap();
        assert_eq!(
            authorization,
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
        );
    }

    #[test]
    fn dates_encodings_and_arns() {
        assert_eq!(amz_date(0), "19700101T000000Z");
        assert_eq!(amz_date(1_440_938_160), "20150830T123600Z");
        assert_eq!(amz_date(951_782_400), "20000229T000000Z");
        for data in [&b""[..], b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar"] {
            assert_eq!(unbase64(&base64(data)).unwrap(), data);
        }
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64(b"fo"), "Zm8=");
        let parse = parse_arn;
        assert!(
            parse("arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab")
                .is_ok()
        );
        assert!(parse("arn:aws:kms:us-east-1:123456789012:alias/name").is_err());
        assert!(parse("arn:aws:s3:us-east-1:123456789012:key/x").is_err());
        assert!(parse("arn:aws:kms:us-east-1:12345:key/1234").is_err());
    }

    #[test]
    fn der_signatures_decode_to_fixed_width() {
        let mut der = vec![0x30, 0x65, 0x02, 0x31, 0x00];
        der.extend([0xff; 48]);
        der.extend([0x02, 0x30]);
        der.extend([0x01; 48]);
        let raw = der_signature(&der).unwrap();
        assert_eq!(&raw[..48], &[0xff; 48]);
        assert_eq!(&raw[48..], &[0x01; 48]);
        let short = [0x30, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x07];
        let raw = der_signature(&short).unwrap();
        assert_eq!((raw[47], raw[95]), (5, 7));
        assert!(der_signature(&[0x30, 0x03, 0x02, 0x01, 0x05]).is_err());
    }

    #[test]
    fn rfc3339_times_and_ini_sections() {
        assert_eq!(unix_time("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(unix_time("2015-08-30T12:36:00Z"), Some(1_440_938_160));
        assert_eq!(unix_time("2000-02-29T00:00:00.123Z"), Some(951_782_400));
        assert_eq!(
            unix_time("2026-09-28T20:00:00UTC"),
            unix_time("2026-09-28T20:00:00Z")
        );
        assert!(unix_time("2026-13-01T00:00:00Z").is_none());
        assert!(unix_time("2026-09-28T20:00:00+02:00").is_none());
        let ini = "[default]\nregion = x\n[profile  dev]\nsso_session = corp\n[sso-session corp]\nsso_region = us-east-1\n";
        assert_eq!(
            ini_section(ini, "profile dev").unwrap()["sso_session"],
            "corp"
        );
        assert_eq!(
            ini_section(ini, "sso-session corp").unwrap()["sso_region"],
            "us-east-1"
        );
        assert!(ini_section(ini, "profile missing").is_none());
    }

    #[test]
    fn sts_encoding_and_xml() {
        assert_eq!(form("a b/c+d=e"), "a%20b%2Fc%2Bd%3De");
        let xml =
            "<R><AccessKeyId>ASIA1</AccessKeyId><SecretAccessKey>s&amp;/+</SecretAccessKey></R>";
        assert_eq!(xml_text(xml, "AccessKeyId").unwrap(), "ASIA1");
        assert_eq!(xml_text(xml, "SecretAccessKey").unwrap(), "s&/+");
        assert!(xml_text(xml, "SessionToken").is_none());
    }

    #[test]
    fn chunked_and_plain_responses_parse() {
        let plain = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
        let parsed = |raw: &[u8]| parse_response(raw).map(|(s, b)| (s, b.to_vec()));
        assert_eq!(parsed(plain).unwrap(), (200, b"{}".to_vec()));
        let chunked = b"HTTP/1.1 400 Bad\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n";
        assert_eq!(parsed(chunked).unwrap(), (400, b"{}".to_vec()));
        assert!(parse_response(b"garbage").is_err());
    }
}
