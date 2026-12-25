#!/bin/sh
# Installs reloop-sender on a Linux server with systemd, or updates it.
#
#   curl -fsSL <this file> | sudo sh -s -- send.example.com example.com 203.0.113.7
#
# This server's name, the domain mail is sent from, and the address of the Reloop
# that uses it. With the address, a firewall closes everything else.
set -eu

REPO=${SENDER_REPO:-mounirb-dev/reloop-sender}
HOST=${1:-}
DOMAIN=${2:-}
RELOOP_IP=${3:-}
APP=/usr/local/lib/reloop-sender/reloop-sender
STATE=/var/lib/reloop-sender
ENV_FILE=/etc/reloop-sender.env

fail() { echo "$1" >&2; exit 1; }
[ "$(id -u)" = 0 ] || fail "Run this as root, with sudo."
[ -d /run/systemd/system ] || fail "This needs a Linux server with systemd."
if [ -z "$HOST" ]; then
	[ -f "$ENV_FILE" ] || fail "Usage: install.sh <server name> [domain], for example send.example.com example.com"
	HOST=$(sed -n 's/^SENDER_HOST=//p' "$ENV_FILE")
fi
case $HOST in *[!A-Za-z0-9.-]* | "") fail "Not a server name: $HOST" ;; esac

case $(uname -m) in
x86_64) ARCH=x86_64 ;;
aarch64 | arm64) ARCH=aarch64 ;;
*) fail "There is no build for $(uname -m)." ;;
esac

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
url="${SENDER_FILES:-https://github.com/$REPO/releases/download/sender}/reloop-sender-$ARCH"
curl -fsSL "$url" -o "$work/reloop-sender-$ARCH"
curl -fsSL "$url.sha256" -o "$work/sum"
for script in firewall certificate; do
	curl -fsSL "${url%/*}/$script.sh" -o "$work/$script.sh"
done
(cd "$work" && sha256sum -c --quiet sum) || fail "The download is damaged."

id reloop-sender >/dev/null 2>&1 ||
	useradd --system --home-dir "$STATE" --shell /usr/sbin/nologin reloop-sender
install -d -o reloop-sender -g reloop-sender -m 700 "$STATE"
install -d -m 755 "$(dirname "$APP")"
install -m 755 "$work/reloop-sender-$ARCH" "$APP"
install -m 755 "$work/firewall.sh" "$work/certificate.sh" "$(dirname "$APP")/"
# Other settings in the file stay as they are.
touch "$ENV_FILE"
sed -i '/^SENDER_HOST=/d; /^SENDER_STATE=/d' "$ENV_FILE"
printf 'SENDER_HOST=%s\nSENDER_STATE=%s\n' "$HOST" "$STATE" >>"$ENV_FILE"

# The command people type: the same program, as its own user.
cat >/usr/local/bin/reloop-sender <<EOF
#!/bin/sh
[ "\$(id -u)" = 0 ] || exec sudo "\$0" "\$@"
case "\${1:-}" in
firewall | certificate) script=\$1; shift; exec "$(dirname "$APP")/\$script.sh" "\$@" ;;
esac
set -a; . $ENV_FILE; set +a
cd $STATE && exec runuser -u reloop-sender -- $APP "\$@"
EOF
chmod 755 /usr/local/bin/reloop-sender

hardening='User=reloop-sender
EnvironmentFile=/etc/reloop-sender.env
StateDirectory=reloop-sender
StateDirectoryMode=0700
MemoryMax=300M
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
CapabilityBoundingSet='

# systemd holds the ports; nothing of ours runs until somebody connects. The
# order of the two ports is the one the program expects.
cat >/etc/systemd/system/reloop-sender.socket <<EOF
[Unit]
Description=Reloop sender ports

[Socket]
ListenStream=0.0.0.0:443
ListenStream=0.0.0.0:587
TriggerLimitIntervalSec=0

[Install]
WantedBy=sockets.target
EOF
cat >/etc/systemd/system/reloop-sender.service <<EOF
[Unit]
Description=Reloop sender
Requires=reloop-sender.socket
After=network-online.target reloop-sender.socket
StartLimitIntervalSec=0

[Service]
ExecStart=$APP serve
$hardening
EOF
cat >/etc/systemd/system/reloop-sender-retry.service <<EOF
[Unit]
Description=Reloop sender: try delayed mail again
After=network-online.target

[Service]
Type=oneshot
TimeoutStartSec=30min
ExecStart=$APP retry
$hardening
EOF
cat >/etc/systemd/system/reloop-sender-retry.timer <<EOF
[Unit]
Description=Reloop sender: try delayed mail again

[Timer]
OnBootSec=2min
OnUnitInactiveSec=5min

[Install]
WantedBy=timers.target
EOF
cat >/etc/systemd/system/reloop-sender-certificate.service <<EOF
[Unit]
Description=Reloop sender: renew the certificate if it is due
After=network-online.target

[Service]
Type=oneshot
TimeoutStartSec=10min
ExecStart=$(dirname "$APP")/certificate.sh
EOF
cat >/etc/systemd/system/reloop-sender-daily.timer <<EOF
[Unit]
Description=Reloop sender: certificate check

[Timer]
OnCalendar=daily
RandomizedDelaySec=6h
Persistent=yes
Unit=reloop-sender-certificate.service

[Install]
WantedBy=timers.target
EOF

systemctl daemon-reload
systemctl stop reloop-sender.service 2>/dev/null || true
systemctl enable --now reloop-sender.socket reloop-sender-retry.timer reloop-sender-daily.timer ||
	fail "Ports 443 and 587 must be free. See: ss -ltnp"
# enable --now can report success although the socket could not listen.
systemctl is-active --quiet reloop-sender.socket || fail "Ports 443 and 587 must be free. See: ss -ltnp"
if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
	ufw allow 443/tcp >/dev/null && ufw allow 587/tcp >/dev/null
fi

echo "Installed on $HOST."
if [ -n "$DOMAIN" ]; then
	echo
	reloop-sender domain add "$DOMAIN"
	if key=$(reloop-sender key add reloop 2>/dev/null); then
		printf '\nKey for Reloop, shown only now:\n%s\n' "$key"
	fi
fi
# An update refreshes the rules and keeps the addresses.
RELOOP_IP=${RELOOP_IP:-$(sed -n 's/^SENDER_ALLOW=//p' "$ENV_FILE")}
if [ -n "$RELOOP_IP" ]; then
	command -v nft >/dev/null 2>&1 || { apt-get update -q && apt-get install -yq nftables; } >/dev/null 2>&1 || true
	echo
	reloop-sender firewall on "$RELOOP_IP" || echo "The firewall is NOT on." >&2
fi
echo
echo "Certificate for $HOST:"
reloop-sender certificate || echo "Try again later with: sudo reloop-sender certificate" >&2
echo
echo "When the DNS records are in place, run: reloop-sender check"
