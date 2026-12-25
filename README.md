# Reloop sender

Sends mail straight from your own small server. It offers an HTTPS API and an
SMTP port that Reloop can use, signs every message with DKIM, and retries for
two days.

It behaves like a serverless function: systemd holds the ports, starts the
program when somebody connects (about 20 ms) and the program leaves after 10
seconds without work. **While idle it uses no memory at all.** Messages may use
128 MB together, and systemd stops it at 300 MB, so 1 GB is plenty.

## What the server needs

- Linux with systemd, x86-64 or ARM, and a public IPv4 address of its own.
- **Outgoing port 25 open.** Many providers block it; ask before paying.
- Reverse DNS (PTR) you can set. Gmail and Outlook refuse mail without it.
- Ports 443 and 587 free.

## Install

1. Point a name at the server, for example an A record `send.example.com`. In
   Cloudflare, leave it as **DNS only**.
2. At the provider, set the reverse DNS of the address to that same name.
3. On the server:

   ```sh
   curl -fsSL https://raw.githubusercontent.com/mounirb-dev/reloop-sender/main/install.sh |
     sudo sh -s -- send.example.com example.com 203.0.113.7
   ```

   The last address is your Reloop's. Run `curl -4 ifconfig.me` on that server to
   see it.

4. Add the DNS records it prints, then run `reloop-sender check`.

Running it again without arguments updates the program.

## Firewall

Given the address of your Reloop, the installer closes everything that comes in
except mail from that address and SSH (six new connections a minute from each
address). Other mail servers never need to connect here, because this one
connects to them.

Port 443 opens to everyone only while the certificate is obtained or renewed,
about every two months, because Let's Encrypt does not publish the addresses it
checks from. `sudo reloop-sender certificate` does it by hand.

```sh
sudo reloop-sender firewall on 203.0.113.7   # change who may use it
sudo reloop-sender firewall status
sudo reloop-sender firewall off
```

## Use it from Reloop

SMTP → add your own server: host `send.example.com`, port `587`, STARTTLS, user
`reloop`, and the key as the password.

## API

```sh
curl https://send.example.com/v1/send \
  -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"from":"Ana <ana@example.com>","to":"bob@example.org","subject":"Hi","text":"Hello"}'
```

Answers `202` with an `id`. `to`, `cc`, `bcc` and `reply_to` take one address or a
list, 100 recipients at most. Also `html`, `headers` and
`attachments: [{filename, content, content_type}]` with the content in base64, up
to 25 MB in all. An `Idempotency-Key` header makes a repeated request safe.

`GET /v1/messages/<id>` tells, for each recipient, `queued`, `sending`, `sent` or
`failed`, and what the other server said. A failure is also mailed to the sender.

## Good to know

- Only domains added with `reloop-sender domain add` can send.
- The content of a message is deleted once it is delivered or has failed; its
  status is kept for 30 days.
- A new address has no reputation. Start with a few dozen messages a day to
  people who expect them, and grow slowly.

`reloop-sender help` lists every command, and `journalctl -u reloop-sender` shows
what it did.
