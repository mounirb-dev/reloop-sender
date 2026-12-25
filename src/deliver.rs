//! Sends what is queued to each recipient's own mail server.

use crate::{
    message::{bounce, domain_of},
    now,
    store::{Job, Store},
};
use hickory_resolver::{TokioResolver, proto::rr::RecordType};
use lettre::{
    AsyncSmtpTransport, AsyncTransport, Tokio1Executor,
    address::Envelope,
    transport::smtp::{
        client::{Tls, TlsParameters},
        extension::ClientId,
    },
};
use std::{
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
    time::Duration,
};
use tokio::{sync::Notify, task::JoinSet};

/// Few at a time: large providers distrust a new address that opens many.
const AT_ONCE: usize = 8;
const PER_DOMAIN: usize = 2;
const GIVE_UP_SECS: i64 = 48 * 60 * 60;
const RETRY_MINUTES: [i64; 8] = [1, 5, 15, 30, 60, 120, 240, 360];

pub struct Outbound {
    pub host: String,
    pub resolver: TokioResolver,
    /// `host:port` that takes everything, instead of each recipient's server.
    pub route: Option<(String, u16)>,
}

enum Failure {
    /// Trying again may work.
    Later(String),
    Never(String),
}

fn public(ip: Ipv4Addr) -> bool {
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || ip.octets()[0] == 100 && (64..128).contains(&ip.octets()[1]))
}

impl Outbound {
    /// Mail servers of a domain, best first.
    async fn servers(&self, domain: &str) -> Result<Vec<String>, Failure> {
        match self.resolver.mx_lookup(format!("{domain}.")).await {
            Ok(found) => {
                let mut servers: Vec<_> = found
                    .iter()
                    .map(|mx| (mx.preference(), mx.exchange().to_ascii().trim_end_matches('.').to_owned()))
                    .collect();
                servers.sort();
                if servers.iter().all(|(_, name)| name.is_empty()) {
                    return Err(Failure::Never(format!("{domain} does not accept mail")));
                }
                Ok(servers.into_iter().map(|(_, name)| name).filter(|n| !n.is_empty()).collect())
            }
            // No MX record: the domain itself takes its mail (RFC 5321, 5.1).
            Err(e) if e.is_nx_domain() => Err(Failure::Never(format!("{domain} does not exist"))),
            Err(e) if e.is_no_records_found() => Ok(vec![domain.to_owned()]),
            Err(e) => Err(Failure::Later(format!("DNS: {e}"))),
        }
    }

    async fn attempt(&self, job: &Job, raw: &[u8]) -> Result<String, Failure> {
        let address = |value: &str| value.parse().map_err(|_| Failure::Never(format!("bad address {value}")));
        let from = if job.sender.is_empty() { None } else { Some(address(&job.sender)?) };
        let envelope = Envelope::new(from, vec![address(&job.to)?])
            .map_err(|e| Failure::Never(e.to_string()))?;

        if let Some((host, port)) = &self.route {
            return self.send(host, host, *port, &envelope, raw).await;
        }
        let mut last = Failure::Later("no mail server answered".into());
        for server in self.servers(domain_of(&job.to)).await?.iter().take(4) {
            // IPv4 only: hosts rarely set the reverse name of their IPv6, and
            // Gmail and Outlook refuse mail from an address without one.
            let ips = match self.resolver.lookup(format!("{server}."), RecordType::A).await {
                Ok(found) => found.iter().filter_map(|r| r.as_a().map(|a| a.0)).collect::<Vec<_>>(),
                Err(e) => {
                    last = Failure::Later(format!("DNS of {server}: {e}"));
                    continue;
                }
            };
            for ip in ips.into_iter().filter(|ip| public(*ip)).take(2) {
                match self.send(server, &ip.to_string(), 25, &envelope, raw).await {
                    Err(Failure::Later(why)) => last = Failure::Later(why),
                    done => return done,
                }
            }
        }
        Err(last)
    }

    async fn send(
        &self,
        name: &str,
        connect_to: &str,
        port: u16,
        envelope: &Envelope,
        raw: &[u8],
    ) -> Result<String, Failure> {
        // Between mail servers encryption is opportunistic: certificates often
        // do not match, and the alternative is sending in the clear.
        let tls = TlsParameters::builder(name.to_owned())
            .dangerous_accept_invalid_certs(true)
            .dangerous_accept_invalid_hostnames(true)
            .build_rustls()
            .map_err(|e| Failure::Later(e.to_string()))?;
        let transport = |tls| {
            AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(connect_to)
                .port(port)
                .hello_name(ClientId::Domain(self.host.clone()))
                .timeout(Some(Duration::from_secs(120)))
                .tls(tls)
                .build()
        };
        let mut result = transport(Tls::Opportunistic(tls)).send_raw(envelope, raw).await;
        if result.as_ref().is_err_and(|e| e.is_tls()) {
            result = transport(Tls::None).send_raw(envelope, raw).await;
        }
        match result {
            Ok(answer) => Ok(format!("{name}: {}", answer.message().collect::<Vec<_>>().join(" "))),
            Err(e) => {
                let mut why = format!("{name}: {e}");
                let mut source = std::error::Error::source(&e);
                while let Some(inner) = source {
                    why = format!("{why}: {inner}");
                    source = inner.source();
                }
                Err(if e.is_permanent() { Failure::Never(why) } else { Failure::Later(why) })
            }
        }
    }

    async fn deliver(&self, store: &Store, job: Job) -> rusqlite::Result<()> {
        let Some(raw) = store.raw(&job.message)? else {
            return store.finish(&job, "failed", "the message is gone", now());
        };
        let short = |why: &str| why.chars().take(500).collect::<String>();
        let failed = match self.attempt(&job, &raw).await {
            Ok(answer) => {
                eprintln!("sent {} to {}", job.message, domain_of(&job.to));
                return store.finish(&job, "sent", &short(&answer), now());
            }
            Err(Failure::Later(why)) if now() - job.created < GIVE_UP_SECS => {
                let step = (job.attempts as usize).min(RETRY_MINUTES.len() - 1);
                eprintln!("will retry {}: {why}", job.message);
                return store.finish(&job, "queued", &short(&why), now() + RETRY_MINUTES[step] * 60);
            }
            Err(Failure::Later(why) | Failure::Never(why)) => why,
        };
        eprintln!("could not send {}: {failed}", job.message);
        if !job.sender.is_empty()
            && let Some(notice) = bounce(store, &job.sender, &job.to, &short(&failed), &raw)
        {
            store.enqueue("bounces", None, &notice.sender, &notice.to, &notice.raw)?;
        }
        store.finish(&job, "failed", &short(&failed), now())
    }
}

/// Runs the queue. With `once` it returns when nothing is due any more.
pub async fn run(outbound: Arc<Outbound>, store: Arc<Store>, wake: Arc<Notify>, once: bool) {
    let mut sending: JoinSet<String> = JoinSet::new();
    let mut domains: Vec<String> = Vec::new();
    loop {
        while sending.len() < AT_ONCE {
            let busy: Vec<_> = domains
                .iter()
                .filter(|d| domains.iter().filter(|o| o == d).count() >= PER_DOMAIN)
                .cloned()
                .collect();
            let job = match store.claim(&busy) {
                Ok(Some(job)) => job,
                Ok(None) => break,
                Err(e) => {
                    eprintln!("queue: {e}");
                    break;
                }
            };
            let domain = domain_of(&job.to).to_owned();
            domains.push(domain.clone());
            let (outbound, store) = (outbound.clone(), store.clone());
            sending.spawn(async move {
                if let Err(e) = outbound.deliver(&store, job).await {
                    eprintln!("queue: {e}");
                }
                domain
            });
        }
        if once && sending.is_empty() {
            return;
        }
        let pause = match store.next_due() {
            Ok(Some(next)) => (next - now()).clamp(1, 60) as u64,
            _ => 60,
        };
        tokio::select! {
            Some(done) = sending.join_next(), if !sending.is_empty() => {
                if let Ok(domain) = done
                    && let Some(at) = domains.iter().position(|d| *d == domain)
                {
                    domains.swap_remove(at);
                }
            }
            () = wake.notified() => {}
            () = tokio::time::sleep(Duration::from_secs(pause)) => {}
        }
    }
}

pub fn is_public(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(ip) if public(ip))
}
