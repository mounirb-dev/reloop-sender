//! reloop-sender: an HTTPS API and an SMTP submission port that deliver mail
//! straight from this machine. systemd starts it when a connection arrives, and
//! it leaves when there is nothing to do.

mod api;
mod deliver;
mod dkim;
mod message;
mod smtp;
mod store;

use deliver::Outbound;
use hickory_resolver::TokioResolver;
use rustls::ServerConfig;
use rustls_acme::{AcmeConfig, caches::DirCache, is_tls_alpn_challenge};
use std::{
    net::{IpAddr, Ipv4Addr},
    os::fd::FromRawFd,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicI64, AtomicUsize, Ordering::Relaxed},
    },
    time::Duration,
};
use store::{Domain, Store};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{Notify, Semaphore, SemaphorePermit},
};
use tokio_stream::StreamExt;

/// Without work for this long, the service stops until the next connection.
const LEAVE_AFTER_SECS: i64 = 10;
/// certificate.sh makes it while port 443 is open for Let's Encrypt.
const RENEWING: &str = "/run/reloop-sender-renewing";
const MEMORY_KB: usize = 128 * 1024;

type Error = Box<dyn std::error::Error + Send + Sync>;

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

pub struct App {
    host: String,
    store: Arc<Store>,
    wake: Arc<Notify>,
    tls: Arc<ServerConfig>,
    memory: Semaphore,
    /// Who may use the service. Empty: anyone with a key.
    allow: Vec<IpAddr>,
    open: AtomicUsize,
    active: AtomicI64,
}

impl App {
    fn allows(&self, peer: IpAddr) -> bool {
        self.allow.is_empty() || peer.is_loopback() || self.allow.contains(&peer)
    }

    /// Waits until `bytes` fit in what messages may use together.
    async fn room(&self, bytes: usize) -> Option<SemaphorePermit<'_>> {
        let kb = (bytes / 1024 + 1).min(MEMORY_KB) as u32;
        self.memory.acquire_many(kb).await.ok()
    }
}

/// Counts as work for as long as it lives.
struct Busy(Arc<App>);

impl Busy {
    fn new(app: &Arc<App>) -> Self {
        app.open.fetch_add(1, Relaxed);
        Self(app.clone())
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        self.0.active.store(now(), Relaxed);
        self.0.open.fetch_sub(1, Relaxed);
    }
}

struct Settings {
    host: String,
    state: PathBuf,
}

fn settings() -> Result<Settings, Error> {
    let host = std::env::var("SENDER_HOST").map_err(|_| "set SENDER_HOST, for example send.example.com")?;
    let state = std::env::var("SENDER_STATE").unwrap_or_else(|_| "/var/lib/reloop-sender".into());
    Ok(Settings { host: host.to_ascii_lowercase(), state: state.into() })
}

fn outbound(host: &str) -> Result<Outbound, Error> {
    let route = match std::env::var("SENDER_ROUTE") {
        Ok(route) => {
            let (host, port) = route.rsplit_once(':').ok_or("SENDER_ROUTE is host:port")?;
            Some((host.to_owned(), port.parse()?))
        }
        Err(_) => None,
    };
    Ok(Outbound {
        host: host.to_owned(),
        resolver: TokioResolver::builder_tokio()?.build(),
        route,
    })
}

/// Sockets systemd opened for us, in the order of reloop-sender.socket.
fn inherited() -> Option<(TcpListener, TcpListener)> {
    let mine = std::env::var("LISTEN_PID").ok()?.parse::<u32>().ok()? == std::process::id();
    if !mine || std::env::var("LISTEN_FDS").ok()?.trim() != "2" {
        return None;
    }
    let listener = |fd| {
        // SAFETY: systemd hands over descriptors 3 and 4, and only this uses them.
        let listener = unsafe { std::net::TcpListener::from_raw_fd(fd) };
        listener.set_nonblocking(true).ok()?;
        TcpListener::from_std(listener).ok()
    };
    Some((listener(3)?, listener(4)?))
}

fn certificate_from_files(cert: &str, key: &str) -> Result<ServerConfig, Error> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    let chain = CertificateDer::pem_file_iter(cert)?.collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(key)?;
    Ok(ServerConfig::builder().with_no_client_auth().with_single_cert(chain, key)?)
}

/// The newest certificate Let's Encrypt gave us: a file with its key too.
fn kept_certificate(cache: &Path) -> Option<PathBuf> {
    std::fs::read_dir(cache)
        .ok()?
        .flatten()
        .filter(|f| f.file_name().to_string_lossy().starts_with("cached_cert"))
        .max_by_key(|f| f.metadata().and_then(|m| m.modified()).ok())
        .map(|f| f.path())
}

/// Whether two thirds of its life have passed, which is when it is renewed.
fn certificate_due(file: &Path) -> Result<bool, Error> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let der = CertificateDer::from_pem_file(file)?;
    let (_, certificate) = x509_parser::parse_x509_certificate(&der).map_err(|e| e.to_string())?;
    let life = certificate.validity();
    let (start, end) = (life.not_before.timestamp(), life.not_after.timestamp());
    Ok(now() >= end - (end - start) / 3)
}

/// Trust for an ACME server other than Let's Encrypt.
fn acme_client(root: &str) -> Result<rustls::ClientConfig, Error> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_file(root)?)?;
    Ok(rustls::ClientConfig::builder().with_root_certificates(roots).with_no_client_auth())
}

async fn serve() -> Result<(), Error> {
    let Settings { host, state } = settings()?;
    let store = Arc::new(Store::open(&state)?);
    let activated = inherited();
    let may_leave = activated.is_some();
    let (https, submission) = match activated {
        Some(sockets) => sockets,
        None => {
            let port = |name: &str, default: u16| {
                std::env::var(name).ok().and_then(|p| p.parse().ok()).unwrap_or(default)
            };
            (
                TcpListener::bind((Ipv4Addr::UNSPECIFIED, port("SENDER_HTTPS_PORT", 443))).await?,
                TcpListener::bind((Ipv4Addr::UNSPECIFIED, port("SENDER_SMTP_PORT", 587))).await?,
            )
        }
    };

    let mut stay_until = 0;
    let mut challenge = None;
    let mut tls = 'tls: { match (std::env::var("SENDER_TLS_CERT"), std::env::var("SENDER_TLS_KEY")) {
        (Ok(cert), Ok(key)) => certificate_from_files(&cert, &key)?,
        _ => {
            let cache = state.join("certificates");
            let kept = kept_certificate(&cache);
            let renewing = Path::new(RENEWING).exists();
            if let Some(file) = kept.filter(|_| !renewing).as_ref().and_then(|f| f.to_str()) {
                // Asking now would fail: the port is closed to Let's Encrypt.
                break 'tls certificate_from_files(file, file)?;
            }
            stay_until = now() + if renewing { 300 } else { 60 };
            let mut acme = AcmeConfig::new([host.clone()])
                .cache(DirCache::new(cache))
                .directory_lets_encrypt(true);
            if let Ok(url) = std::env::var("SENDER_ACME_DIRECTORY") {
                acme = acme.directory(url);
            }
            if let Ok(root) = std::env::var("SENDER_ACME_ROOT") {
                acme = acme.client_tls_config(Arc::new(acme_client(&root)?));
            }
            let mut acme = acme.state();
            challenge = Some(acme.challenge_rustls_config());
            let config = acme.default_rustls_config();
            tokio::spawn(async move {
                while let Some(event) = acme.next().await {
                    match event {
                        Ok(event) => eprintln!("certificate: {event:?}"),
                        Err(e) => eprintln!("certificate: {e}"),
                    }
                }
            });
            (*config).clone()
        }
    }};
    let submission_tls = Arc::new(tls.clone());
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let https_tls = Arc::new(tls);

    let allow = std::env::var("SENDER_ALLOW").unwrap_or_default();
    let allow = allow.split(',').map(str::trim).filter(|ip| !ip.is_empty());
    let app = Arc::new(App {
        allow: allow.map(str::parse).collect::<Result<_, _>>()?,
        host: host.clone(),
        store: store.clone(),
        wake: Arc::new(Notify::new()),
        tls: submission_tls,
        memory: Semaphore::new(MEMORY_KB),
        open: AtomicUsize::new(0),
        active: AtomicI64::new(now()),
    });
    store.clean()?;
    tokio::spawn(deliver::run(Arc::new(outbound(&host)?), store.clone(), app.wake.clone(), false));

    let router = api::router(app.clone());
    let mut tick = tokio::time::interval(Duration::from_secs(2));
    let mut stop = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    loop {
        tokio::select! {
            Ok((stream, peer)) = https.accept() => {
                let busy = Busy::new(&app);
                let (router, challenge) = (router.clone(), challenge.clone());
                let tls = app.allows(peer.ip()).then(|| https_tls.clone());
                tokio::spawn(async move {
                    let _busy = busy;
                    let _ = tokio::time::timeout(
                        Duration::from_secs(300),
                        http(stream, router, tls, challenge),
                    ).await;
                });
            }
            Ok((stream, peer)) = submission.accept() => {
                if !app.allows(peer.ip()) {
                    continue;
                }
                let busy = Busy::new(&app);
                let app = app.clone();
                tokio::spawn(async move {
                    let _busy = busy;
                    let _ = smtp::serve(app, stream).await;
                });
            }
            _ = tick.tick() => {
                // Later retries belong to reloop-sender-retry.timer.
                let quiet = now() - app.active.load(Relaxed) > LEAVE_AFTER_SECS;
                let working = store.working()?;
                if may_leave && quiet && !working && app.open.load(Relaxed) == 0 && now() > stay_until {
                    return Ok(());
                }
            }
            _ = stop.recv() => return Ok(()),
        }
    }
}

async fn http(
    stream: TcpStream,
    router: axum::Router,
    tls: Option<Arc<ServerConfig>>,
    challenge: Option<Arc<ServerConfig>>,
) -> Result<(), Error> {
    let start = tokio_rustls::LazyConfigAcceptor::new(Default::default(), stream).await?;
    if let Some(challenge) = challenge
        && is_tls_alpn_challenge(&start.client_hello())
    {
        let mut stream = start.into_stream(challenge).await?;
        tokio::io::AsyncWriteExt::shutdown(&mut stream).await?;
        return Ok(());
    }
    // Everyone else is hung up on before seeing even the certificate.
    let Some(tls) = tls else { return Ok(()) };
    let stream = start.into_stream(tls).await?;
    hyper::server::conn::http1::Builder::new()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(Duration::from_secs(15))
        .serve_connection(
            hyper_util::rt::TokioIo::new(stream),
            hyper_util::service::TowerToHyperService::new(router),
        )
        .await?;
    Ok(())
}

/// Checks from the outside what decides whether mail reaches the inbox.
async fn check(settings: &Settings, store: &Store) -> Result<(), Error> {
    let dns = outbound(&settings.host)?.resolver;
    let line = |ok: bool, text: String| println!("{} {text}", if ok { "[ok]" } else { "[!!]" });

    let port25 = tokio::time::timeout(
        Duration::from_secs(10),
        TcpStream::connect(("gmail-smtp-in.l.google.com", 25)),
    )
    .await
    .is_ok_and(|r| r.is_ok());
    line(port25, format!("outgoing port 25 {}", if port25 { "is open" } else { "is blocked: ask your provider to open it" }));

    let ip = dns
        .ipv4_lookup(format!("{}.", settings.host))
        .await
        .ok()
        .and_then(|found| found.iter().next().map(|a| a.0));
    let Some(ip) = ip.filter(|ip| deliver::is_public((*ip).into())) else {
        line(false, format!("{} has no A record with this server's public address", settings.host));
        return Ok(());
    };
    line(true, format!("{} is {ip}", settings.host));
    let names: Vec<_> = dns
        .reverse_lookup(ip.into())
        .await
        .map(|found| found.iter().map(|n| n.to_string().trim_end_matches('.').to_ascii_lowercase()).collect())
        .unwrap_or_default();
    let reverse = names.contains(&settings.host);
    line(reverse, format!(
        "reverse DNS of {ip} is {}{}",
        if names.is_empty() { "missing".into() } else { names.join(", ") },
        if reverse { "" } else { ": set it to this name at your provider" },
    ));

    let txt = async |name: String| -> Vec<String> {
        dns.txt_lookup(format!("{name}."))
            .await
            .map(|found| found.iter().map(|t| t.to_string()).collect())
            .unwrap_or_default()
    };
    for domain in store.domains()? {
        let spf = txt(domain.name.clone()).await.into_iter().filter(|t| t.starts_with("v=spf1")).collect::<Vec<_>>();
        let good = spf.len() == 1 && (spf[0].contains(&format!("ip4:{ip}")) || spf[0].contains(&format!("a:{}", settings.host)));
        line(good, format!("{}: SPF {}", domain.name, if good { "allows this server" } else { "must be one record that has a:<this host>" }));
        let want = dkim::record(&domain.pem)?;
        let good = txt(format!("{}._domainkey.{}", domain.selector, domain.name)).await.iter().any(|t| t.replace(' ', "") == want.replace(' ', ""));
        line(good, format!("{}: DKIM {}", domain.name, if good { "is published" } else { "is missing or different" }));
    }
    Ok(())
}

fn records(settings: &Settings, domain: &Domain) -> Result<(), Error> {
    println!("Add these records to {}:\n", domain.name);
    println!("TXT  {}._domainkey.{}\n{}\n", domain.selector, domain.name, dkim::record(&domain.pem)?);
    println!("TXT  {}\nAdd  a:{}  to the SPF record it has, before \"all\". Without one, create:", domain.name, settings.host);
    println!("v=spf1 a:{} ~all", settings.host);
    Ok(())
}

const HELP: &str = "reloop-sender serve                 answer the API and SMTP
reloop-sender retry                 send what is due, then stop
reloop-sender domain add <domain>   allow a domain and show its DNS records
reloop-sender domain remove <domain>
reloop-sender domain list
reloop-sender key add <name>        create a key; it is shown once
reloop-sender key remove <name>
reloop-sender firewall on <address> let in only your Reloop; also off, status
reloop-sender certificate            get or renew the certificate, if it is due
reloop-sender check                 test port 25, reverse DNS, SPF and DKIM";

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Error> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let arguments: Vec<_> = std::env::args().skip(1).collect();
    let arguments: Vec<_> = arguments.iter().map(String::as_str).collect();
    if matches!(arguments[..], [] | ["help" | "--help"]) {
        println!("{HELP}");
        return Ok(());
    }
    if arguments == ["serve"] {
        return serve().await;
    }
    let settings = settings()?;
    if arguments == ["certificate-due"] {
        // The exit status is the answer, for certificate.sh.
        let own = std::env::var("SENDER_TLS_CERT").is_ok();
        let due = match kept_certificate(&settings.state.join("certificates")) {
            Some(file) => certificate_due(&file)?,
            None => true,
        };
        std::process::exit(if due && !own { 0 } else { 1 });
    }
    let store = Store::open(&settings.state)?;
    match arguments[..] {
        ["retry"] => {
            let outbound = Arc::new(outbound(&settings.host)?);
            deliver::run(outbound, Arc::new(store), Arc::new(Notify::new()), true).await;
        }
        ["domain", "add", name] => {
            let (_, address) = message::parse_address(&format!("x@{name}"))?;
            let name = message::domain_of(&address).to_owned();
            store.add_domain(&Domain { name: name.clone(), selector: "sender".into(), pem: dkim::new_key()? })?;
            if let Some(domain) = store.domains()?.iter().find(|d| d.name == name) {
                records(&settings, domain)?;
            }
        }
        ["domain", "remove", name] => println!("{}", if store.remove_domain(name)? { "removed" } else { "not found" }),
        ["domain", "list"] => store.domains()?.iter().for_each(|d| println!("{}", d.name)),
        ["key", "add", name] => println!("{}", store.add_key(name)?),
        ["key", "remove", name] => println!("{}", if store.remove_key(name)? { "removed" } else { "not found" }),
        ["check"] => check(&settings, &store).await?,
        _ => return Err(HELP.into()),
    }
    Ok(())
}
