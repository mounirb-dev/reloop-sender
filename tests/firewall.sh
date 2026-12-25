#!/bin/bash
# Two neighbours on a virtual network: the Reloop (10.99.0.7) and a bot (10.99.0.8).
# Run as root:  bash tests/firewall.sh
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
export SENDER_ENV_FILE=$work/env SENDER_RULES=$work/rules SENDER_SSH_PORT=2222
server="ip netns exec rs-server" client="ip netns exec rs-client"
trap 'kill $(jobs -p) 2>/dev/null; ip netns del rs-server 2>/dev/null; ip netns del rs-client 2>/dev/null; rm -rf "$work"' EXIT
ip netns add rs-server; ip netns add rs-client
ip link add rs0 netns rs-server type veth peer name rs1 netns rs-client
$server ip addr add 10.99.0.1/24 dev rs0; $server ip link set rs0 up; $server ip link set lo up
for ip in 7 8 9; do $client ip addr add 10.99.0.$ip/24 dev rs1; done
$client ip link set rs1 up; $client ip link set lo up
cat > "$work/listen.py" <<'P'
import selectors, socket, sys
s = selectors.DefaultSelector()
for port in map(int, sys.argv[1:]):
    l = socket.create_server(("0.0.0.0", port)); s.register(l, 1)
while True:
    for key, _ in s.select(): c, _ = key.fileobj.accept(); c.sendall(b"hi\n"); c.close()
P
$server python3 "$work/listen.py" 443 587 2222 8080 25 & $client python3 "$work/listen.py" 25 &
sleep 1
reach() { # from, port
	$client python3 -c "
import socket,sys
try: print('open' if socket.create_connection(('10.99.0.1',$2),1,('10.99.0.$1',0)).recv(9) else 'closed')
except OSError: print('closed')"
}
expect() { [ "$2" = "$3" ] && echo "ok: $1" || { echo "FAILED: $1 ($3)"; exit 1; }; }

# Finding the SSH port, with each of the commands that may know it, alone.
found() { env -i PATH="$work/$1:/usr/bin:/bin" "${2:-A=}" sh "$here/firewall.sh" ssh-ports 2>/dev/null | paste -sd, -; }
for tool in none sshd ss socket; do mkdir "$work/$tool"; for c in sshd ss systemctl; do printf '#!/bin/sh\nexit 1\n' > "$work/$tool/$c"; done; done
printf '#!/bin/sh\necho "port 2201"\n' > "$work/sshd/sshd"
cat > "$work/ss/ss" <<'P'
#!/bin/sh
# A system where the last port in the list is not SSH.
a='LISTEN 0 128 0.0.0.0:2202 0.0.0.0:* users:(("sshd",pid=1,fd=3))' b='LISTEN 0 128 0.0.0.0:443 0.0.0.0:* users:(("systemd",pid=1,fd=4))'
case $* in *2202) echo "$a" ;; *443) echo "$b" ;; *) echo "$a"; echo "$b" ;; esac
P
printf '#!/bin/sh\necho "Listen=[::]:2203 (Stream)"\n' > "$work/socket/systemctl"
chmod +x "$work"/*/*
expect "SSH port from its settings" 2201 "$(found sshd)"
expect "SSH port from who listens" 2202 "$(found ss)"
expect "SSH port from its systemd socket" 2203 "$(found socket)"
expect "SSH port from the open session" 2204 "$(found none 'SSH_CONNECTION=1.2.3.4 5 6.7.8.9 2204')"
expect "SSH port given by hand" 2205 "$(found none SENDER_SSH_PORT=2205)"

expect "open before the firewall" open "$(reach 8 8080)"
$server sh "$here/firewall.sh" on 10.99.0.7
expect "Reloop hands in mail" open "$(reach 7 587)"
expect "Reloop uses the API" open "$(reach 7 443)"
expect "a bot cannot reach the mail port" closed "$(reach 8 587)"
expect "a bot cannot reach 443" closed "$(reach 8 443)"
# While certificate.sh waits for the certificate, and only then, 443 is open.
printf '#!/bin/sh\n[ ! -e %s ]\n' "$work/done" > "$work/due"; chmod +x "$work/due"
printf '#!/bin/sh\nexit 0\n' > "$work/sshd/systemctl"; chmod +x "$work/sshd/systemctl"
$server env PATH="$work/sshd:$PATH" SENDER_COMMAND="$work/due" sh "$here/certificate.sh" > "$work/cert.log" & renewal=$!
sleep 1
expect "443 opens to renew the certificate" open "$(reach 8 443)"
expect "the mail port stays closed meanwhile" closed "$(reach 8 587)"
touch "$work/done"; wait $renewal
expect "and closes again" closed "$(reach 8 443)"
rm "$work/done"
$server env PATH="$work/sshd:$PATH" SENDER_COMMAND="$work/due" SENDER_WAIT=2 sh "$here/certificate.sh" > /dev/null 2>&1 || true
expect "also closes when no certificate comes" closed "$(reach 8 443)"
expect "a bot cannot reach port 25" closed "$(reach 8 25)"
expect "nor anything else" closed "$(reach 8 8080)"
expect "SSH still works" open "$(reach 8 2222)"
for _ in 1 2 3 4 5 6 7 8; do last=$(reach 9 2222); done
expect "guessing SSH passwords is slowed down" closed "$last"
expect "others can still use SSH" open "$(reach 8 2222)"
expect "mail goes out" hi "$($server python3 -c "import socket;print(socket.create_connection(('10.99.0.8',25),2).recv(9).decode().strip())")"
expect "bad addresses are refused" 1 "$($server sh "$here/firewall.sh" on 'x; reboot' >/dev/null 2>&1; echo $?)"
expect "it can be changed" "Firewall on. Mail from: 10.99.0.7,10.99.0.9" "$($server sh "$here/firewall.sh" on 10.99.0.9 10.99.0.7 >/dev/null; $server sh "$here/firewall.sh" status)"
$server sh "$here/firewall.sh" off
expect "and turned off" open "$(reach 8 8080)"
echo "ALL PASSED"
