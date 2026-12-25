//! Turns what clients hand in into the exact bytes that are sent.

use crate::{
    dkim,
    store::{Domain, Store, random},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use mail_builder::{
    MessageBuilder,
    headers::{address::Address, raw::Raw},
};
use serde::Deserialize;

pub const MAX_BYTES: usize = 25 * 1024 * 1024;
pub const MAX_RECIPIENTS: usize = 100;

#[derive(Deserialize)]
#[serde(untagged)]
pub enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

impl OneOrMany {
    fn list(self) -> Vec<String> {
        match self {
            Self::One(one) => vec![one],
            Self::Many(many) => many,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attachment {
    pub filename: String,
    /// Base64.
    pub content: String,
    pub content_type: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Send {
    pub from: String,
    pub to: OneOrMany,
    pub cc: Option<OneOrMany>,
    pub bcc: Option<OneOrMany>,
    pub reply_to: Option<OneOrMany>,
    #[serde(default)]
    pub subject: String,
    pub text: Option<String>,
    pub html: Option<String>,
    #[serde(default)]
    pub headers: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub attachments: Vec<Attachment>,
}

/// `Name <a@b.c>` or `a@b.c`, as name and lowercase-domain address.
pub fn parse_address(value: &str) -> Result<(Option<String>, String), String> {
    let bad = || format!("not an e-mail address: {value}");
    if value.contains(['\r', '\n']) {
        return Err(bad());
    }
    let (name, address) = match value.rsplit_once('<') {
        Some((name, rest)) => (
            Some(name.trim().trim_matches('"').to_owned()).filter(|n| !n.is_empty()),
            rest.trim().strip_suffix('>').ok_or_else(bad)?.trim(),
        ),
        None => (None, value.trim()),
    };
    let (local, domain) = address.rsplit_once('@').ok_or_else(bad)?;
    let domain_ok = domain.contains('.')
        && domain.split('.').all(|label| {
            !label.is_empty() && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        });
    let local_ok = !local.is_empty()
        && local.len() <= 64
        && local.chars().all(|c| c.is_ascii_graphic() && !"<>()[],;:\\\"@".contains(c));
    if !domain_ok || !local_ok {
        return Err(bad());
    }
    Ok((name, format!("{local}@{}", domain.to_ascii_lowercase())))
}

pub fn domain_of(address: &str) -> &str {
    address.rsplit_once('@').map_or("", |(_, domain)| domain)
}

fn list(values: Vec<String>) -> Result<Vec<(Option<String>, String)>, String> {
    values.iter().map(|v| parse_address(v)).collect()
}

fn addresses(values: &[(Option<String>, String)]) -> Address<'static> {
    Address::new_list(
        values.iter().map(|(name, address)| Address::new_address(name.clone(), address.clone())).collect(),
    )
}

/// Headers the service writes itself, or that would change who gets the mail.
const RESERVED: [&str; 15] = [
    "from", "to", "cc", "bcc", "reply-to", "subject", "date", "message-id", "mime-version",
    "content-type", "content-transfer-encoding", "dkim-signature", "sender", "return-path", "received",
];

pub struct Ready {
    pub sender: String,
    pub to: Vec<String>,
    pub raw: Vec<u8>,
}

/// Builds and signs a message given as JSON.
pub fn compose(store: &Store, input: Send) -> Result<Ready, String> {
    let from = parse_address(&input.from)?;
    let to = list(input.to.list())?;
    let cc = list(input.cc.map(OneOrMany::list).unwrap_or_default())?;
    let bcc = list(input.bcc.map(OneOrMany::list).unwrap_or_default())?;
    let reply_to = list(input.reply_to.map(OneOrMany::list).unwrap_or_default())?;
    if input.text.is_none() && input.html.is_none() {
        return Err("give text, html or both".into());
    }

    let domain = allowed(store, domain_of(&from.1))?;
    let mut message = MessageBuilder::new()
        .from(Address::new_address(from.0.clone(), from.1.clone()))
        .to(addresses(&to))
        .subject(input.subject.replace(['\r', '\n'], " "))
        .message_id(format!("{}@{}", random(16), domain_of(&from.1)));
    if !cc.is_empty() {
        message = message.cc(addresses(&cc));
    }
    if !reply_to.is_empty() {
        message = message.reply_to(addresses(&reply_to));
    }
    for (name, value) in input.headers {
        let valid = !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
        if !valid || RESERVED.contains(&name.to_ascii_lowercase().as_str()) {
            return Err(format!("this header cannot be set: {name}"));
        }
        if !value.chars().all(|c| c.is_ascii_graphic() || c == ' ') {
            return Err(format!("the header {name} has characters that cannot be sent"));
        }
        message = message.header(name, Raw::new(value));
    }
    if let Some(text) = input.text {
        message = message.text_body(text);
    }
    if let Some(html) = input.html {
        message = message.html_body(html);
    }
    for file in input.attachments {
        let content = STANDARD
            .decode(file.content.as_bytes())
            .map_err(|_| format!("{} is not valid base64", file.filename))?;
        let kind = file.content_type.unwrap_or_else(|| "application/octet-stream".into());
        if kind.contains(['\r', '\n']) || file.filename.contains(['\r', '\n']) {
            return Err("an attachment has an invalid name or type".into());
        }
        message = message.attachment(kind, file.filename, content);
    }
    let raw = message.write_to_vec().map_err(|e| e.to_string())?;
    let recipients = to.into_iter().chain(cc).chain(bcc).map(|(_, address)| address).collect();
    finish(&domain, from.1, recipients, raw)
}

/// Checks and signs a message that arrived over SMTP.
pub fn accept(store: &Store, sender: String, to: Vec<String>, raw: Vec<u8>) -> Result<Ready, String> {
    let raw = clean(&raw);
    let fields = dkim::headers(&raw);
    let has = |name: &str| fields.iter().any(|(n, _)| n == name);
    let mut from = fields.iter().filter(|(n, _)| n == "from");
    let (Some((_, value)), None) = (from.next(), from.next()) else {
        return Err("the message needs exactly one From".into());
    };
    let value = value.replace(['\r', '\n'], "");
    let address = parse_address(&value)?.1;
    let domain = allowed(store, domain_of(&address))?;
    if !sender.is_empty() {
        allowed(store, domain_of(&sender))?;
    }

    let mut extra = String::new();
    if !has("date") {
        extra.push_str(&format!("Date: {}\r\n", mail_builder::headers::date::Date::now().to_rfc822()));
    }
    if !has("message-id") {
        extra.push_str(&format!("Message-ID: <{}@{}>\r\n", random(16), domain_of(&address)));
    }
    let raw = [extra.as_bytes(), &raw].concat();
    finish(&domain, sender, to, raw)
}

/// Whole lines end in CRLF, and nobody sees who was in Bcc.
fn clean(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 64);
    let mut in_head = true;
    let mut dropping = false;
    for line in raw.split_inclusive(|b| *b == b'\n') {
        let text = line.strip_suffix(b"\n").unwrap_or(line);
        let text = text.strip_suffix(b"\r").unwrap_or(text);
        if in_head {
            if text.is_empty() {
                in_head = false;
                dropping = false;
            } else if !text.starts_with(b" ") && !text.starts_with(b"\t") {
                dropping = text.len() >= 4 && text[..4].eq_ignore_ascii_case(b"bcc:");
            }
        }
        if !dropping {
            out.extend_from_slice(text);
            out.extend_from_slice(b"\r\n");
        }
    }
    out
}

fn allowed(store: &Store, name: &str) -> Result<Domain, String> {
    store
        .domain_for(name)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("{name} is not one of this server's domains"))
}

fn finish(domain: &Domain, sender: String, mut to: Vec<String>, raw: Vec<u8>) -> Result<Ready, String> {
    to.sort();
    to.dedup();
    if to.is_empty() || to.len() > MAX_RECIPIENTS {
        return Err(format!("a message takes 1 to {MAX_RECIPIENTS} recipients"));
    }
    if raw.len() > MAX_BYTES {
        return Err("the message is larger than 25 MB".into());
    }
    let signature = dkim::sign(&raw, &domain.name, &domain.selector, &domain.pem)?;
    Ok(Ready { sender, to, raw: [signature.as_bytes(), &raw].concat() })
}

/// Tells the sender that one recipient did not get the message.
pub fn bounce(store: &Store, sender: &str, to: &str, detail: &str, original: &[u8]) -> Option<Ready> {
    let domain = store.domain_for(domain_of(sender)).ok()??;
    let subject = dkim::headers(original)
        .into_iter()
        .find(|(name, _)| name == "subject")
        .map(|(_, value)| value.replace(['\r', '\n'], ""))
        .unwrap_or_default();
    let from = format!("mailer-daemon@{}", domain.name);
    let raw = MessageBuilder::new()
        .from(Address::new_address(Some("Mail Delivery System"), from.clone()))
        .to(sender.to_owned())
        .subject("Undelivered mail")
        .message_id(format!("{}@{}", random(16), domain.name))
        .header("Auto-Submitted", Raw::new("auto-replied"))
        .text_body(format!(
            "Your message could not be delivered.\n\nTo: {to}\nSubject:{subject}\nReason: {detail}\n"
        ))
        .write_to_vec()
        .ok()?;
    // An empty sender: a bounce never causes another one.
    finish(&domain, String::new(), vec![sender.to_owned()], raw).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_addresses() {
        assert_eq!(parse_address("a@B.com").unwrap(), (None, "a@b.com".into()));
        assert_eq!(
            parse_address("\"Ana P\" <ana@b.com>").unwrap(),
            (Some("Ana P".into()), "ana@b.com".into())
        );
        for bad in ["", "a", "a@b", "a@b.com\r\nBcc: x@y.z", "<a@b.com", "a b@c.com", "a@-.c om"] {
            assert!(parse_address(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn hides_bcc_and_fixes_line_ends() {
        let out = clean(b"To: a\nBcc: b,\n c\nSubject: x\n\nBcc: stays\nend");
        assert_eq!(out, b"To: a\r\nSubject: x\r\n\r\nBcc: stays\r\nend\r\n");
    }
}
