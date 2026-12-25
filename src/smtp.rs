//! SMTP submission (port 587), for Reloop and anything else that speaks it.
//! Nothing is accepted before STARTTLS and a key.

use crate::{
    App,
    message::{MAX_BYTES, MAX_RECIPIENTS, accept, parse_address},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{io, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpStream,
    time::timeout,
};

/// Short, because an open connection keeps the service awake.
const IDLE: Duration = Duration::from_secs(20);
const DATA: Duration = Duration::from_secs(300);
const MAX_LINE: u64 = 8 * 1024;

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

type Conn = BufReader<Box<dyn Stream>>;

async fn line(conn: &mut Conn) -> io::Result<Option<String>> {
    let mut buffer = Vec::new();
    let read = timeout(IDLE, conn.take(MAX_LINE).read_until(b'\n', &mut buffer))
        .await
        .map_err(|_| io::ErrorKind::TimedOut)??;
    if read == 0 {
        return Ok(None);
    }
    if !buffer.ends_with(b"\n") {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(Some(String::from_utf8_lossy(&buffer).trim_end_matches(['\r', '\n']).to_owned()))
}

async fn say(conn: &mut Conn, text: &str) -> io::Result<()> {
    conn.write_all(format!("{text}\r\n").as_bytes()).await?;
    conn.flush().await
}

/// Reads up to the lone dot. `None` when the message is too large.
async fn data(conn: &mut Conn) -> io::Result<Option<Vec<u8>>> {
    let mut message = Vec::new();
    let mut large = false;
    let mut start = true;
    loop {
        // Counted in pieces, so that an endless line cannot fill the memory.
        let mut piece = Vec::new();
        conn.take(64 * 1024).read_until(b'\n', &mut piece).await?;
        if piece.is_empty() {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if start && (piece == b".\r\n" || piece == b".\n") {
            return Ok((!large).then_some(message));
        }
        let content = if start && piece.starts_with(b".") { &piece[1..] } else { &piece[..] };
        start = piece.ends_with(b"\n");
        if message.len() + content.len() > MAX_BYTES {
            large = true;
            message = Vec::new();
        }
        if !large {
            message.extend_from_slice(content);
        }
    }
}

fn path(argument: &str, keyword: &str) -> Option<String> {
    let rest = argument.get(..keyword.len()).filter(|k| k.eq_ignore_ascii_case(keyword))?;
    let value = argument[rest.len()..].trim_start();
    let (address, _) = value.strip_prefix('<')?.split_once('>')?;
    Some(address.to_owned())
}

pub async fn serve(app: Arc<App>, stream: TcpStream) -> io::Result<()> {
    let mut conn: Conn = BufReader::new(Box::new(stream));
    say(&mut conn, &format!("220 {} ESMTP", app.host)).await?;
    // Before TLS there is nothing to do but ask for it.
    loop {
        let Some(input) = line(&mut conn).await? else { return Ok(()) };
        let verb = input.split(' ').next().unwrap_or_default().to_ascii_uppercase();
        match verb.as_str() {
            "EHLO" => say(&mut conn, &format!("250-{}\r\n250 STARTTLS", app.host)).await?,
            "HELO" => say(&mut conn, &format!("250 {}", app.host)).await?,
            "NOOP" | "RSET" => say(&mut conn, "250 2.0.0 OK").await?,
            "QUIT" => return say(&mut conn, "221 2.0.0 Bye").await,
            "STARTTLS" => {
                // What came along in the clear must not count as encrypted.
                if !conn.buffer().is_empty() {
                    return Ok(());
                }
                say(&mut conn, "220 2.0.0 Go ahead").await?;
                let acceptor = tokio_rustls::TlsAcceptor::from(app.tls.clone());
                let secure = timeout(IDLE, acceptor.accept(conn.into_inner()))
                    .await
                    .map_err(|_| io::ErrorKind::TimedOut)??;
                return session(&app, BufReader::new(Box::new(secure))).await;
            }
            _ => say(&mut conn, "530 5.7.0 Must issue a STARTTLS command first").await?,
        }
    }
}

async fn session(app: &App, mut conn: Conn) -> io::Result<()> {
    let mut key: Option<String> = None;
    let mut mail: Option<(String, Vec<String>)> = None;
    let mut wrong = 0;
    loop {
        let input = match line(&mut conn).await {
            Ok(Some(input)) => input,
            Ok(None) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                return say(&mut conn, "421 4.4.2 Idle for too long").await;
            }
            Err(e) => return Err(e),
        };
        let (verb, argument) = input.split_once(' ').unwrap_or((&input, ""));
        match verb.to_ascii_uppercase().as_str() {
            "EHLO" => {
                mail = None;
                let text = format!(
                    "250-{}\r\n250-PIPELINING\r\n250-8BITMIME\r\n250-ENHANCEDSTATUSCODES\r\n250-SIZE {MAX_BYTES}\r\n250 AUTH PLAIN LOGIN",
                    app.host
                );
                say(&mut conn, &text).await?;
            }
            "HELO" => say(&mut conn, &format!("250 {}", app.host)).await?,
            "NOOP" => say(&mut conn, "250 2.0.0 OK").await?,
            "RSET" => {
                mail = None;
                say(&mut conn, "250 2.0.0 OK").await?;
            }
            "QUIT" => return say(&mut conn, "221 2.0.0 Bye").await,
            "AUTH" => {
                let Some(secret) = credentials(&mut conn, argument).await? else {
                    say(&mut conn, "501 5.5.2 Cannot read those credentials").await?;
                    continue;
                };
                key = app.store.key_name(&secret).unwrap_or_default();
                if key.is_some() {
                    say(&mut conn, "235 2.7.0 Accepted").await?;
                } else {
                    wrong += 1;
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    say(&mut conn, "535 5.7.8 Wrong key").await?;
                    if wrong == 3 {
                        return Ok(());
                    }
                }
            }
            "MAIL" | "RCPT" | "DATA" if key.is_none() => {
                say(&mut conn, "530 5.7.0 Authentication required").await?;
            }
            "MAIL" => match path(argument, "FROM:") {
                Some(sender) if sender.is_empty() => {
                    mail = Some((sender, Vec::new()));
                    say(&mut conn, "250 2.1.0 OK").await?;
                }
                Some(sender) => match parse_address(&sender) {
                    Ok((_, sender)) => {
                        mail = Some((sender, Vec::new()));
                        say(&mut conn, "250 2.1.0 OK").await?;
                    }
                    Err(_) => say(&mut conn, "553 5.1.7 Bad sender").await?,
                },
                None => say(&mut conn, "501 5.5.4 MAIL FROM:<address>").await?,
            },
            "RCPT" => {
                let address = path(argument, "TO:").and_then(|a| parse_address(&a).ok());
                let answer = match (&mut mail, address) {
                    (None, _) => "503 5.5.1 MAIL first",
                    (Some((_, to)), _) if to.len() >= MAX_RECIPIENTS => "452 4.5.3 Too many recipients",
                    (Some((_, to)), Some((_, address))) => {
                        to.push(address);
                        "250 2.1.5 OK"
                    }
                    (_, None) => "553 5.1.3 Bad recipient",
                };
                say(&mut conn, answer).await?;
            }
            "DATA" => {
                let Some((sender, to)) = mail.take().filter(|(_, to)| !to.is_empty()) else {
                    say(&mut conn, "503 5.5.1 RCPT first").await?;
                    continue;
                };
                let _room = app.room(MAX_BYTES).await;
                say(&mut conn, "354 End with a dot").await?;
                let raw = timeout(DATA, data(&mut conn)).await.map_err(|_| io::ErrorKind::TimedOut)??;
                let Some(raw) = raw else {
                    say(&mut conn, "552 5.3.4 Larger than 25 MB").await?;
                    continue;
                };
                let answer = match accept(&app.store, sender, to, raw) {
                    Err(why) => format!("550 5.7.1 {why}"),
                    Ok(ready) => {
                        let name = key.as_deref().unwrap_or_default();
                        match app.store.enqueue(name, None, &ready.sender, &ready.to, &ready.raw) {
                            Ok(id) => {
                                app.wake.notify_one();
                                format!("250 2.0.0 Queued as {id}")
                            }
                            Err(e) => {
                                eprintln!("queue: {e}");
                                "451 4.3.0 Try again later".into()
                            }
                        }
                    }
                };
                say(&mut conn, &answer).await?;
            }
            _ => say(&mut conn, "502 5.5.1 Not implemented").await?,
        }
    }
}

/// The password is the key; the user name is ignored.
async fn credentials(conn: &mut Conn, argument: &str) -> io::Result<Option<String>> {
    let decode = |text: &str| {
        STANDARD.decode(text.trim()).ok().and_then(|bytes| String::from_utf8(bytes).ok())
    };
    let (method, initial) = argument.split_once(' ').unwrap_or((argument, ""));
    if method.eq_ignore_ascii_case("PLAIN") {
        let encoded = if initial.is_empty() {
            say(conn, "334 ").await?;
            line(conn).await?.unwrap_or_default()
        } else {
            initial.to_owned()
        };
        return Ok(decode(&encoded).and_then(|v| v.rsplit('\0').next().map(str::to_owned)));
    }
    if method.eq_ignore_ascii_case("LOGIN") {
        if initial.is_empty() {
            say(conn, "334 VXNlcm5hbWU6").await?;
            line(conn).await?;
        }
        say(conn, "334 UGFzc3dvcmQ6").await?;
        return Ok(decode(&line(conn).await?.unwrap_or_default()));
    }
    Ok(None)
}
