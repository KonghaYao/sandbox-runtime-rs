use base64::{Engine, engine::general_purpose::STANDARD};
use rand::{RngCore, rngs::OsRng};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CertificateRevocationListParams,
    DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyIdMethod, KeyPair,
    KeyUsagePurpose, PKCS_RSA_SHA256, SerialNumber,
};
use rsa::{
    RsaPrivateKey,
    pkcs1::DecodeRsaPrivateKey,
    pkcs8::{DecodePrivateKey, EncodePrivateKey},
    traits::PublicKeyParts,
};
use rustls::{ClientConfig, RootCertStore, ServerConfig, pki_types::CertificateDer};
use serde_json::Value;
use sha1::{Digest, Sha1};
use std::{
    collections::{HashSet, VecDeque},
    fs, io,
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use tempfile::TempDir;
use time::{Duration, OffsetDateTime};

fn error(message: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("tlsTerminate: {message}"),
    )
}
fn checked_key_directory(path: &Path, config: &Value, create: bool) -> io::Result<PathBuf> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    if !path.is_absolute()
        || path
            .components()
            .any(|c| c == std::path::Component::ParentDir)
    {
        return Err(error(
            "credentials.caKeyDir must be absolute without parent components",
        ));
    }
    // 逐段拒绝符号链接，避免 canonicalize 隐藏了不安全的原始路径。
    for ancestor in path.ancestors() {
        match fs::symlink_metadata(ancestor) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(error("credentials.caKeyDir cannot contain symbolic links"));
            }
            Ok(_) => (),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        }
    }
    let overlap = |a: &Path, b: &Path| a.starts_with(b) || b.starts_with(a);
    let resolve = |path: &Path| -> io::Result<PathBuf> {
        let way = srt_core::util::real_path::way_to(
            path.to_str()
                .ok_or_else(|| error("credentials.caKeyDir requires UTF-8 paths"))?,
        )?;
        if way
            .not_there
            .as_ref()
            .is_some_and(|e| e.kind() != io::ErrorKind::NotFound)
        {
            return Err(error("credentials.caKeyDir cannot resolve path"));
        }
        let mut out = PathBuf::from(if way.real.is_empty() { "/" } else { &way.real });
        for part in way.rest {
            out.push(part);
        }
        Ok(out)
    };
    let candidate = resolve(path)?;
    let mut roots = vec![
        PathBuf::from("/tmp"),
        PathBuf::from("/var/tmp"),
        PathBuf::from("/dev/shm"),
        std::env::temp_dir(),
    ];
    if let Some(tmp) = std::env::var_os("TMPDIR") {
        roots.push(tmp.into());
    }
    for root in roots {
        let canonical = fs::canonicalize(&root).unwrap_or(root);
        if overlap(&candidate, &canonical) {
            return Err(error("credentials.caKeyDir overlaps a temporary root"));
        }
    }
    let cwd = std::env::current_dir()?;
    if cwd.starts_with(&candidate)
        || std::env::var_os("HOME").is_some_and(|h| Path::new(&h).starts_with(&candidate))
    {
        return Err(error("credentials.caKeyDir cannot contain cwd or home"));
    }
    for entry in config["filesystem"]["allowWrite"]
        .as_array()
        .into_iter()
        .flatten()
    {
        let raw = entry
            .as_str()
            .or_else(|| entry["path"].as_str())
            .ok_or_else(|| error("credentials.caKeyDir cannot check allowWrite"))?;
        if raw.contains(['*', '?', '[']) {
            return Err(error(
                "credentials.caKeyDir cannot prove isolation from allowWrite glob",
            ));
        }
        let home = std::env::var("HOME").unwrap_or_default();
        let normalized = srt_core::path::normalize(raw, true, &home, &cwd);
        let root = resolve(Path::new(&normalized))?;
        if overlap(&candidate, &root) {
            return Err(error("credentials.caKeyDir overlaps allowWrite"));
        }
    }
    if !path.exists() && create {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)?;
    }
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_dir()
        || meta.uid() != nix::unistd::geteuid().as_raw()
        || meta.mode() & 0o777 != 0o700
    {
        return Err(error(
            "credentials.caKeyDir must be an euid-owned directory with mode 0700",
        ));
    }
    fs::canonicalize(path)
}

fn crypto_error(_: impl std::fmt::Display) -> io::Error {
    error("invalid CA certificate or RSA private key")
}
fn rsa_key() -> io::Result<KeyPair> {
    let key = RsaPrivateKey::new(&mut OsRng, 2048).map_err(crypto_error)?;
    let der = key.to_pkcs8_der().map_err(crypto_error)?;
    KeyPair::from_pkcs8_der_and_sign_algo(&der.as_bytes().into(), &PKCS_RSA_SHA256)
        .map_err(crypto_error)
}
fn serial() -> SerialNumber {
    let mut bytes = [0; 16];
    OsRng.fill_bytes(&mut bytes);
    bytes[0] = (bytes[0] & 0x3f) | 0x40;
    SerialNumber::from_slice(&bytes)
}
fn encode_pem(der: &[u8]) -> String {
    let encoded = STANDARD.encode(der);
    let mut result = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        result.push_str(std::str::from_utf8(chunk).expect("base64"));
        result.push('\n');
    }
    result.push_str("-----END CERTIFICATE-----\n");
    result
}
fn certs(bytes: &[u8]) -> io::Result<Vec<CertificateDer<'static>>> {
    rustls_pemfile::certs(&mut io::Cursor::new(bytes)).collect()
}
fn write_file(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)?
        .write_all(bytes)
}

// 不派生 Debug：私钥仅保留在进程内或权限为 0600 的 CA 文件中。
pub struct MitmCa {
    _directory: TempDir,
    _key_run: Option<TempDir>,
    key_directory: Option<PathBuf>,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub trust_bundle_path: PathBuf,
    pub cert_der: CertificateDer<'static>,
    pub thumbprint: String,
    pub crl_der: Vec<u8>,
    issuer: Certificate,
    key: KeyPair,
    leaf_key: KeyPair,
    cache: Mutex<VecDeque<(String, Arc<ServerConfig>)>>,
    pub upstream: Arc<ClientConfig>,
    pub tunnels: Arc<tokio::sync::Semaphore>,
    pub handshake_timeout: std::time::Duration,
    exclude_domains: Vec<String>,
}
impl MitmCa {
    pub fn terminates(&self, host: &str, port: u16) -> bool {
        !self
            .exclude_domains
            .iter()
            .any(|pattern| srt_core::domain::matches_port(host, port, pattern))
    }
}
impl MitmCa {
    pub fn from_pem(pem: &str) -> io::Result<Self> {
        if !pem.contains("-----BEGIN CERTIFICATE-----")
            || !(pem.contains("-----BEGIN PRIVATE KEY-----")
                || pem.contains("-----BEGIN RSA PRIVATE KEY-----"))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "proxy-only: the CA PEM needs a private key and a certificate",
            ));
        }
        Self::create_inner(&serde_json::json!({}), Some(pem))
    }
    pub fn key_dir(&self) -> Option<&Path> {
        self.key_directory.as_deref()
    }
    pub fn create_checked(config: &Value) -> io::Result<Self> {
        Self::create_checked_inner(config).map_err(|e| {
            if config.pointer("/credentials/source").is_some()
                || config.pointer("/network/tlsTerminate/caKeyDir").is_some()
            {
                io::Error::new(e.kind(), format!("credentials.ca: {e}"))
            } else {
                e
            }
        })
    }
    fn create_checked_inner(config: &Value) -> io::Result<Self> {
        let options = &config["network"]["tlsTerminate"];
        let source = config.pointer("/credentials/source").is_some();
        if options.get("caKeyDir").is_some()
            && (options.get("caKeyPath").is_some() || options.get("caCertPath").is_some())
        {
            return Err(error(
                "credentials.caKeyDir cannot be combined with explicit CA paths",
            ));
        }
        let checked = options["caKeyDir"]
            .as_str()
            .map(|p| (Path::new(p), true))
            .or_else(|| {
                source
                    .then(|| {
                        options["caKeyPath"]
                            .as_str()
                            .and_then(|p| Path::new(p).parent())
                    })
                    .flatten()
                    .map(|p| (p, false))
            });
        let Some((directory, create)) = checked else {
            if source {
                return Err(error("credentials.source requires a private CA directory"));
            }
            return Self::create(options);
        };
        if config["filesystem"]["disabled"] == true {
            return Err(error("credentials.source requires filesystem isolation"));
        }
        let directory = checked_key_directory(directory, config, create)?;
        if !create {
            let key = fs::symlink_metadata(options["caKeyPath"].as_str().unwrap_or(""))?;
            use std::os::unix::fs::MetadataExt;
            if !key.is_file()
                || key.uid() != nix::unistd::geteuid().as_raw()
                || ![0o600, 0o400].contains(&(key.mode() & 0o777))
            {
                return Err(error(
                    "credentials.source caKeyPath must be owned by euid and mode 0600 or 0400",
                ));
            }
        }
        let mut ca = Self::create_inner(options, None)?;
        ca.key_directory = Some(directory);
        Ok(ca)
    }
    pub fn create(options: &Value) -> io::Result<Self> {
        Self::create_inner(options, None)
    }
    fn create_inner(options: &Value, pem: Option<&str>) -> io::Result<Self> {
        let key_run = options["caKeyDir"]
            .as_str()
            .map(|p| {
                let run = tempfile::Builder::new()
                    .prefix("srt-ca-run-")
                    .tempdir_in(p)?;
                fs::set_permissions(run.path(), fs::Permissions::from_mode(0o700))?;
                Ok::<_, io::Error>(run)
            })
            .transpose()?;
        let directory = tempfile::Builder::new()
            .prefix("srt-ca-")
            .tempdir_in(std::env::var_os("TMPDIR").unwrap_or_else(|| "/tmp".into()))?;
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))?;
        // proxy-only 的继承 PEM 仅在内存中解析；不落盘私钥。
        let cert_path = pem.map(|_| "").or_else(|| options["caCertPath"].as_str());
        let key_path = pem.map(|_| "").or_else(|| options["caKeyPath"].as_str());
        let (params, key, cert_der, cert_path, key_path) = match (cert_path, key_path) {
            (None, None) => {
                let key = rsa_key()?;
                let mut params = CertificateParams::default();
                params.distinguished_name = DistinguishedName::new();
                params
                    .distinguished_name
                    .push(DnType::CommonName, "sandbox-runtime ephemeral CA");
                params
                    .distinguished_name
                    .push(DnType::OrganizationName, "sandbox-runtime");
                let now = OffsetDateTime::now_utc();
                params.not_before = now - Duration::days(1);
                params.not_after = now + Duration::days(825);
                params.serial_number = Some(serial());
                params.key_identifier_method =
                    KeyIdMethod::PreSpecified(Sha1::digest(key.public_key_raw()).to_vec());
                params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
                params.key_usages = vec![
                    KeyUsagePurpose::KeyCertSign,
                    KeyUsagePurpose::CrlSign,
                    KeyUsagePurpose::DigitalSignature,
                ];
                let cert = params.clone().self_signed(&key).map_err(crypto_error)?;
                let cert_path = directory.path().join("ca.crt");
                let key_path = key_run
                    .as_ref()
                    .map_or(directory.path(), TempDir::path)
                    .join("ca.key");
                write_file(&cert_path, cert.pem().as_bytes(), 0o644)?;
                let serialized = zeroize::Zeroizing::new(key.serialize_pem());
                write_file(&key_path, serialized.as_bytes(), 0o600)?;
                fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600))?;
                (params, key, cert.der().clone(), cert_path, key_path)
            }
            (Some(cert_path), Some(key_path)) => {
                let raw = match pem {
                    Some(pem) => pem.as_bytes().to_vec(),
                    None => fs::read(cert_path)
                        .map_err(|e| error(&format!("cannot read caCertPath: {e}")))?,
                };
                let cert_der = certs(&raw)?
                    .into_iter()
                    .next()
                    .ok_or_else(|| error("caCertPath has no PEM CERTIFICATE"))?;
                let raw_key = match pem {
                    Some(pem) => pem.to_owned(),
                    None => fs::read_to_string(key_path)
                        .map_err(|e| error(&format!("cannot read caKeyPath: {e}")))?,
                };
                let key_pem = raw_key
                    .find("-----BEGIN PRIVATE KEY-----")
                    .and_then(|at| {
                        raw_key[at..]
                            .find("-----END PRIVATE KEY-----")
                            .map(|end| &raw_key[at..at + end + "-----END PRIVATE KEY-----".len()])
                    })
                    .or_else(|| {
                        raw_key
                            .find("-----BEGIN RSA PRIVATE KEY-----")
                            .and_then(|at| {
                                raw_key[at..]
                                    .find("-----END RSA PRIVATE KEY-----")
                                    .map(|end| {
                                        &raw_key
                                            [at..at + end + "-----END RSA PRIVATE KEY-----".len()]
                                    })
                            })
                    })
                    .ok_or_else(|| error("invalid CA PEM or key is not RSA"))?;
                let rsa = RsaPrivateKey::from_pkcs8_pem(key_pem)
                    .or_else(|_| RsaPrivateKey::from_pkcs1_pem(key_pem))
                    .map_err(|_| error("invalid CA PEM or key is not RSA"))?;
                if rsa.n().bits() < 2048 {
                    return Err(error("CA RSA private key must be at least 2048 bits"));
                }
                let der = rsa.to_pkcs8_der().map_err(crypto_error)?;
                let key =
                    KeyPair::from_pkcs8_der_and_sign_algo(&der.as_bytes().into(), &PKCS_RSA_SHA256)
                        .map_err(crypto_error)?;
                let (_, parsed) =
                    x509_parser::parse_x509_certificate(&cert_der).map_err(crypto_error)?;
                if parsed.public_key().raw != key.public_key_der() {
                    return Err(error("key does not match certificate public key"));
                }
                let mut params =
                    CertificateParams::from_ca_cert_der(&cert_der).map_err(crypto_error)?;
                if !parsed.extensions().iter().any(|extension| {
                    matches!(
                        extension.parsed_extension(),
                        x509_parser::extensions::ParsedExtension::SubjectKeyIdentifier(_)
                    )
                }) {
                    params.key_identifier_method =
                        KeyIdMethod::PreSpecified(Sha1::digest(key.public_key_raw()).to_vec());
                };
                if !params.key_usages.is_empty()
                    && !params.key_usages.contains(&KeyUsagePurpose::CrlSign)
                {
                    return Err(error("CA keyUsage must include cRLSign"));
                }
                if params.not_before > OffsetDateTime::now_utc() {
                    return Err(error("CA notBefore is in the future (clock skew?)"));
                }
                (
                    params,
                    key,
                    cert_der,
                    PathBuf::from(cert_path),
                    PathBuf::from(key_path),
                )
            }
            _ => return Err(error("caCertPath and caKeyPath must be provided together")),
        };
        let now = OffsetDateTime::now_utc();
        let next_update = if params.not_after > now {
            params.not_after
        } else {
            now + Duration::days(1)
        };
        let key_identifier_method = params.key_identifier_method.clone();
        let issuer = params.self_signed(&key).map_err(crypto_error)?;
        let crl_der = CertificateRevocationListParams {
            this_update: now,
            next_update,
            crl_number: 1u64.into(),
            issuing_distribution_point: None,
            revoked_certs: vec![],
            key_identifier_method,
        }
        .signed_by(&issuer, &key)
        .map_err(crypto_error)?
        .der()
        .to_vec();
        let (upstream, roots) = trust(options);
        let mut bundle = encode_pem(&cert_der);
        let mut seen = HashSet::from([cert_der.as_ref().to_vec()]);
        for root in roots {
            if seen.insert(root.as_ref().to_vec()) {
                bundle.push_str(&encode_pem(&root));
            }
        }
        let trust_bundle_path = directory.path().join("trust-bundle.crt");
        write_file(&trust_bundle_path, bundle.as_bytes(), 0o644)?;
        let thumbprint = Sha1::digest(&cert_der)
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect();
        Ok(Self {
            _directory: directory,
            _key_run: key_run,
            key_directory: None,
            cert_path,
            key_path,
            trust_bundle_path,
            cert_der,
            thumbprint,
            crl_der,
            issuer,
            key,
            leaf_key: rsa_key()?,
            cache: Mutex::new(VecDeque::new()),
            upstream,
            tunnels: Arc::new(tokio::sync::Semaphore::new(
                options["maxTunnels"].as_u64().unwrap_or(256) as usize,
            )),
            handshake_timeout: std::time::Duration::from_millis(
                options["handshakeTimeoutMs"].as_u64().unwrap_or(10_000),
            ),
            exclude_domains: options["excludeDomains"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect(),
        })
    }
    pub fn server_config(&self, host: &str) -> io::Result<Arc<ServerConfig>> {
        let mut cache = self.cache.lock().expect("叶证书缓存锁");
        if let Some(index) = cache.iter().position(|(name, _)| name == host) {
            let entry = cache.remove(index).expect("缓存项存在");
            let config = Arc::clone(&entry.1);
            cache.push_back(entry);
            return Ok(config);
        }
        let mut params = CertificateParams::new(vec![host.to_owned()]).map_err(crypto_error)?;
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, host);
        params.not_before = OffsetDateTime::now_utc() - Duration::days(1);
        params.not_after =
            (params.not_before + Duration::days(99)).min(self.issuer.params().not_after);
        params.serial_number = Some(serial());
        params.key_identifier_method =
            KeyIdMethod::PreSpecified(Sha1::digest(self.leaf_key.public_key_raw()).to_vec());
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        let leaf = params
            .signed_by(&self.leaf_key, &self.issuer, &self.key)
            .map_err(crypto_error)?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(crypto_error)?
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone(), self.cert_der.clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(self.leaf_key.serialize_der()).into(),
            )
            .map_err(crypto_error)?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let config = Arc::new(config);
        cache.push_back((host.to_owned(), Arc::clone(&config)));
        if cache.len() > 256 {
            cache.pop_front();
        }
        Ok(config)
    }
}
fn trust(options: &Value) -> (Arc<ClientConfig>, Vec<CertificateDer<'static>>) {
    let mut store = RootCertStore::empty();
    store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut roots = webpki_root_certs::TLS_SERVER_ROOT_CERTS.to_vec();
    roots.extend(rustls_native_certs::load_native_certs().certs);
    if let Some(path) = std::env::var_os("NODE_EXTRA_CA_CERTS") {
        roots.extend(read_extra_certs(Path::new(&path)));
    }
    for root in &roots {
        let _ = store.add(root.clone());
    }
    // 配置中的 extra CA 仅供子进程信任束使用，不扩大代理的上游信任面。
    for path in options["extraCaCertPaths"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        roots.extend(read_extra_certs(Path::new(path)));
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("TLS 版本")
        .with_root_certificates(store)
        .with_no_client_auth();
    (Arc::new(config), roots)
}

fn read_extra_certs(path: &Path) -> Vec<CertificateDer<'static>> {
    fs::read(path)
        .and_then(|bytes| certs(&bytes))
        .unwrap_or_default()
}
