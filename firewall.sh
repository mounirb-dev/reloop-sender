#!/bin/sh
# Lets in what sending mail needs, and nothing else:
#
#   reloop-sender firewall on 203.0.113.7   only that address may hand in mail
#   reloop-sender firewall off | status
#
# Other mail servers never have to connect here: this machine connects to them.
set -eu

ENV_FILE=${SENDER_ENV_FILE:-/etc/reloop-sender.env}
RULES=${SENDER_RULES:-/etc/reloop-sender.nft}
fail() { echo "$1" >&2; exit 1; }
[ "$(id -u)" = 0 ] || fail "Run this as root, with sudo."

setting() { sed -n "s/^$1=//p" "$ENV_FILE" 2>/dev/null | tail -1; }

# Where SSH listens, from every place that knows: closing it would lock people out.
ssh_ports() {
	{
		# Each one may be missing or fail; the others still count.
		sshd -T 2>/dev/null | sed -n 's/^port //p' || true
		ss -Hltnp 2>/dev/null | grep -E '"(sshd|systemd)"' | awk '{print $4}' | sed 's/.*://' |
			while read -r port; do
				if ss -Hltnp "sport = :$port" | grep -q '"sshd"'; then echo "$port"; fi
			done || true
		systemctl show ssh.socket sshd.socket -p Listen 2>/dev/null |
			sed -n 's/.*:\([0-9][0-9]*\) (Stream).*/\1/p' || true
		echo "${SSH_CONNECTION:-}" | awk '{print $4}'
		echo "${SENDER_SSH_PORT:-}"
	} | grep -E '^[0-9]+$' | sort -un || true
}

case ${1:-status} in
ssh-ports) ssh_ports ;; # For the tests.
on)
	shift
	command -v nft >/dev/null || fail "Install nftables first: apt install nftables"
	allow=$(echo "$*" | tr ', ' '\n\n' | sed '/^$/d' | sort -u)
	for ip in $allow; do
		echo "$ip" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$' || fail "Not an IPv4 address: $ip"
	done
	[ -n "$allow" ] || fail "Say who may hand in mail: reloop-sender firewall on <address of your Reloop>"
	ssh=$(ssh_ports | paste -sd, -)
	[ -n "$ssh" ] || fail "Cannot tell which port SSH uses, so nothing was changed. Try: SENDER_SSH_PORT=22 reloop-sender firewall on ..."
	list=$(echo "$allow" | paste -sd, -)

	cat >"$RULES.new" <<EOF
table inet reloop_sender
delete table inet reloop_sender
table inet reloop_sender {
	set ssh_seen { type ipv4_addr; flags dynamic, timeout; timeout 10m; size 65535; }
	set ssh_seen6 { type ipv6_addr; flags dynamic, timeout; timeout 10m; size 65535; }
	# Open only while certificate.sh asks Let's Encrypt for one.
	chain certificate { }
	chain input {
		type filter hook input priority 0; policy drop;
		iif "lo" accept
		ct state established,related accept
		ct state invalid drop
		# Addresses, path sizes and ping, which the network itself needs.
		meta l4proto icmpv6 accept
		ip protocol icmp limit rate 20/second accept
		udp sport 67 udp dport 68 accept
		udp sport 547 udp dport 546 accept
		# The Reloop that hands in the mail.
		ip saddr { $list } tcp dport { 443, 587 } accept
		# Administration: six tries a minute from each address.
		tcp dport { $ssh } ct state new add @ssh_seen { ip saddr limit rate over 6/minute burst 6 packets } drop
		tcp dport { $ssh } ct state new add @ssh_seen6 { ip6 saddr limit rate over 6/minute burst 6 packets } drop
		tcp dport { $ssh } accept
		jump certificate
	}
}
EOF
	nft -c -f "$RULES.new" || { rm -f "$RULES.new"; fail "nftables refused the rules, so nothing was changed."; }
	mv "$RULES.new" "$RULES"
	nft -f "$RULES"
	touch "$ENV_FILE"
	sed -i '/^SENDER_ALLOW=/d' "$ENV_FILE"
	echo "SENDER_ALLOW=$list" >>"$ENV_FILE"
	if [ -d /run/systemd/system ]; then
		cat >/etc/systemd/system/reloop-sender-firewall.service <<EOF
[Unit]
Description=Reloop sender: firewall
Wants=network-pre.target
Before=network-pre.target
DefaultDependencies=no
After=local-fs.target nftables.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$(command -v nft) -f $RULES

[Install]
WantedBy=sysinit.target
EOF
		systemctl daemon-reload
		systemctl -q enable reloop-sender-firewall.service
		systemctl stop reloop-sender.service 2>/dev/null || true
	fi
	echo "Firewall on. Mail from: $list. SSH stays open on: $ssh. Everything else is closed."
	echo "Before you close this window, open another one and check that SSH still lets you in."
	;;
off)
	nft delete table inet reloop_sender 2>/dev/null || true
	rm -f "$RULES"
	sed -i '/^SENDER_ALLOW=/d' "$ENV_FILE" 2>/dev/null || true
	if [ -d /run/systemd/system ]; then
		systemctl -q disable reloop-sender-firewall.service 2>/dev/null || true
		systemctl stop reloop-sender.service 2>/dev/null || true
	fi
	echo "Firewall off."
	;;
status)
	if nft list table inet reloop_sender >/dev/null 2>&1; then
		echo "Firewall on. Mail from: $(setting SENDER_ALLOW)"
	else
		echo "Firewall off."
	fi
	;;
*) fail "Usage: reloop-sender firewall on <address>... | off | status" ;;
esac
