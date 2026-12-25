#!/bin/sh
# Gets or renews the certificate when it is due, and only then opens port 443.
# A timer runs it once a day; by hand: reloop-sender certificate
set -eu

COMMAND=${SENDER_COMMAND:-/usr/local/bin/reloop-sender}
RENEWING=/run/reloop-sender-renewing
WAIT=${SENDER_WAIT:-300}
[ "$(id -u)" = 0 ] || { echo "Run this as root, with sudo." >&2; exit 1; }

due() { "$COMMAND" certificate-due; }
due || { echo "The certificate is fine."; exit 0; }

close() {
	rm -f "$RENEWING"
	nft flush chain inet reloop_sender certificate 2>/dev/null || true
}
trap close EXIT
trap 'exit 1' INT TERM HUP

touch "$RENEWING"
# Without our firewall there is nothing to open.
nft add rule inet reloop_sender certificate tcp dport 443 limit rate 60/minute burst 60 packets accept 2>/dev/null || true
systemctl restart reloop-sender.service

waited=0
while due; do
	if [ "$waited" -ge "$WAIT" ]; then
		echo "No certificate yet. Check that the server's name points to it, without a proxy, and see: journalctl -u reloop-sender" >&2
		exit 1
	fi
	sleep 2
	waited=$((waited + 2))
done
close
# The next connection starts it with the new certificate.
systemctl stop reloop-sender.service 2>/dev/null || true
echo "The certificate is ready."
