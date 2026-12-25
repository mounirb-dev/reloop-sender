"""Runs the real program against a mail server made for the test.

    pip install aiosmtpd dkimpy && cargo build --release && python3 tests/e2e.py
"""
import base64, email, email.policy, json, os, pathlib, smtplib, socket, ssl, subprocess, sys, tempfile, time, urllib.request
import dkim
from aiosmtpd.controller import Controller

BINARY = str(pathlib.Path(__file__).parent.parent / "target/release/reloop-sender")
received, tries = [], {}


class Mailbox:
    async def handle_RCPT(self, server, session, envelope, address, options):
        tries[address] = tries.get(address, 0) + 1
        if address.startswith("nobody"):
            return "550 5.1.1 No such user"
        if address.startswith("later"):
            return "451 4.7.1 Greylisted"
        envelope.rcpt_tos.append(address)
        return "250 OK"

    async def handle_DATA(self, server, session, envelope):
        received.append((envelope.mail_from, envelope.rcpt_tos, envelope.original_content))
        return "250 Accepted"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def until(what, check, seconds=10):
    end = time.time() + seconds
    while time.time() < end:
        if result := check():
            return result
        time.sleep(0.1)
    raise SystemExit(f"FAILED: {what}")


def ok(what, value):
    if not value:
        raise SystemExit(f"FAILED: {what}")
    print("ok:", what)


mx, https, smtp = free_port(), free_port(), free_port()
server = Controller(Mailbox(), hostname="127.0.0.1", port=mx)
server.start()
state = tempfile.mkdtemp()
cert, key = f"{state}/cert.pem", f"{state}/key.pem"
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=localhost",
                "-addext", "subjectAltName=DNS:localhost", "-keyout", key, "-out", cert], check=True, capture_output=True)
env = {**os.environ, "SENDER_HOST": "send.example.test", "SENDER_STATE": state, "SENDER_ROUTE": f"127.0.0.1:{mx}",
       "SENDER_TLS_CERT": cert, "SENDER_TLS_KEY": key}


def run(*arguments):
    return subprocess.run([BINARY, *arguments], env=env, check=True, capture_output=True, text=True).stdout


records = run("domain", "add", "Example.test")
public = next(line for line in records.splitlines() if line.startswith("v=DKIM1"))
secret = run("key", "add", "reloop").strip()
other = run("key", "add", "other").strip()

started = tempfile.TemporaryFile("w+")
service = subprocess.Popen(["systemd-socket-activate", "-l", f"127.0.0.1:{https}", "-l", f"127.0.0.1:{smtp}",
                            *sum((["-E", k] for k in env if k.startswith("SENDER_")), []), BINARY, "serve"],
                           env=env, stderr=started)
trust = ssl.create_default_context(cafile=cert)


def call(path, body=None, token=secret, **headers):
    request = urllib.request.Request(f"https://localhost:{https}{path}", data=body and json.dumps(body).encode(),
                                     headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json", **headers})
    try:
        with urllib.request.urlopen(request, context=trust, timeout=15) as answer:
            return answer.status, answer.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def child():
    """The socket activator turns into the service, keeping its pid."""
    return open(f"/proc/{service.pid}/cmdline").read().split("\0")[0] if service.poll() is None else None


def signed(raw):
    return dkim.verify(raw, dnsfunc=lambda name, timeout=5: public.encode() if name == b"sender._domainkey.example.test." else None)


try:
    time.sleep(0.5)
    ok("not running before the first connection", child() == "systemd-socket-activate")
    begun = time.time()
    ok("starts by itself and answers", call("/health") == (200, "ok"))
    print(f"    in {(time.time() - begun) * 1000:.0f} ms")
    ok("refuses a wrong key", call("/v1/send", {}, token="rs_no")[0] == 401)

    message = {"from": "Ana Peña <ana@example.test>", "to": ["one@there.test", "two@there.test"], "bcc": "hidden@there.test",
               "subject": "¡Hola, qué tal!", "text": "línea\n.punto\n", "html": "<p>línea</p>", "headers": {"X-Campaign": "7"},
               "attachments": [{"filename": "a.txt", "content": base64.b64encode(b"file").decode(), "content_type": "text/plain"}]}
    code, body = call("/v1/send", message, **{"Idempotency-Key": "k1"})
    ok("takes a message", code == 202)
    first = json.loads(body)["id"]
    ok("does not send twice", json.loads(call("/v1/send", message, **{"Idempotency-Key": "k1"})[1])["id"] == first)
    until("three deliveries", lambda: len(received) == 3)
    raw = received[0][2]
    parsed = email.message_from_bytes(raw, policy=email.policy.default)
    ok("one delivery each", sorted(r[1][0] for r in received) == ["hidden@there.test", "one@there.test", "two@there.test"])
    ok("DKIM verifies", all(signed(r[2]) for r in received))
    ok("a changed message does not", not signed(raw.replace(b"one@there.test", b"own@there.test")))
    ok("Bcc stays hidden", b"hidden" not in raw)
    ok("text survives", parsed["subject"] == message["subject"] and "línea" in parsed.get_body(("plain",)).get_content()
       and ".punto" in parsed.get_body(("plain",)).get_content())
    ok("attachment survives", [a.get_content().strip() for a in parsed.iter_attachments()] == ["file"])
    status = until("status", lambda: (s := json.loads(call(f"/v1/messages/{first}")[1])) and all(r["status"] == "sent" for r in s["recipients"]) and s)
    ok("reports the status", len(status["recipients"]) == 3)
    ok("other keys cannot see it", call(f"/v1/messages/{first}", token=other)[0] == 404)

    for bad, why in [({**message, "from": "x@evil.test"}, "a domain that is not ours"),
                     ({**message, "from": "x@notexample.test"}, "a domain that only looks like ours"),
                     ({**message, "headers": {"Bcc": "x@y.zz"}}, "reserved headers"),
                     ({**message, "headers": {"X-A": "b\r\nBcc: x@y.zz"}}, "injected headers"),
                     ({**message, "to": "a@b.cc\r\nBcc: x@y.zz"}, "injected recipients")]:
        ok(f"refuses {why}", call("/v1/send", bad)[0] == 422)

    received.clear()
    call("/v1/send", {**message, "to": "nobody@there.test", "bcc": "later@there.test"})
    until("bounce", lambda: any(r[1] == ["ana@example.test"] for r in received))
    bounce = received[-1]
    ok("tells the sender about a rejection", bounce[0] in ("", None, "<>") and b"No such user" in bounce[2] and signed(bounce[2]))
    ok("a rejection is final, a delay is not", tries["nobody@there.test"] == 1 and tries["later@there.test"] == 1)

    received.clear()
    client = smtplib.SMTP("localhost", smtp, timeout=15)
    client.ehlo()
    ok("no login in the clear", "auth" not in client.esmtp_features)
    ok("no mail in the clear", client.docmd("MAIL FROM:<a@example.test>")[0] == 530)
    client.starttls(context=trust)
    client.ehlo()
    ok("no mail without a key", client.docmd("MAIL FROM:<a@example.test>")[0] == 530)
    try:
        client.login("user", "wrong")
        raise SystemExit("FAILED: wrong key accepted")
    except smtplib.SMTPAuthenticationError:
        print("ok: SMTP refuses a wrong key")
    client.login("reloop", secret)
    client.sendmail("ana@example.test", ["smtp@there.test"],
                    "From: Ana <ana@example.test>\nTo: smtp@there.test\nBcc: secret@there.test\nSubject: Por SMTP\n\nuno\n.dos\n")
    until("SMTP delivery", lambda: received)
    ok("SMTP message arrives signed", signed(received[0][2]) and b"\r\n.dos\r\n" in received[0][2] and b"secret" not in received[0][2])
    ok("adds what is missing", b"Message-ID:" in received[0][2] and b"Date:" in received[0][2])
    try:
        client.sendmail("ana@example.test", ["smtp@there.test"], "From: a@evil.test\n\nx")
        raise SystemExit("FAILED: foreign From accepted")
    except smtplib.SMTPDataError as e:
        ok("SMTP refuses a foreign From", e.smtp_code == 550)
    client.quit()

    big = base64.b64encode(os.urandom(15 * 1024 * 1024)).decode()
    call("/v1/send", {**message, "to": "big@there.test", "bcc": [], "attachments": [{"filename": "b", "content": big}]})
    until("large message", lambda: any(r[1] == ["big@there.test"] for r in received), 30)
    peak = {k: int(v.split()[0]) // 1024 for k, v in (l.split(":", 1) for l in open(f"/proc/{service.pid}/status")) if k in ("VmHWM", "VmRSS")}
    print(f"    memory with a 20 MB message: {peak['VmHWM']} MB at most")
    begun = time.time()
    service.wait(30)
    ok(f"stops by itself, {time.time() - begun:.0f} s after the last work", service.returncode == 0)
    print("ALL PASSED")
finally:
    service.kill()
    server.stop()
    started.seek(0)
    if "-v" in sys.argv:
        print(started.read())
