#!/bin/bash
# seal.sh <user> <proxy port>: the kernel drops every packet that user sends, except to the proxy on this machine. Run as root, before the tool exists. Then `seal.sh <user> <port> --prove` tries each way out as that user.
# FAIL CLOSED: any rule that can't be set stops the build, and the proof must see each way out refused.
set -Eeuo pipefail
who=$1; port=$2; uid=$(id -u "$who")
if [ "${3:-}" != "--prove" ]; then
  [ "$(id -u)" = 0 ] || { echo "seal: not root" >&2; exit 2; }
  if id -nG "$who" | tr ' ' '\n' | grep -qxE 'sudo|docker|adm|wheel|root|lxd'; then
    echo "seal: $who is in a group that can undo this" >&2; exit 2
  fi
  for t in iptables ip6tables; do
    $t -N FTL_SEAL 2>/dev/null || $t -F FTL_SEAL
    [ $t = ip6tables ] || $t -A FTL_SEAL -d 127.0.0.1 -p tcp --dport "$port" -j ACCEPT
    # Answers to a connection someone else opened to a server the tests started on this machine.
    $t -A FTL_SEAL -o lo -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    # The tests' own servers, on this machine and above the system's ports. Never the host's other services.
    [ $t = ip6tables ] || $t -A FTL_SEAL -d 127.0.0.1 -p tcp --dport 1024:65535 -j ACCEPT
    $t -A FTL_SEAL -j REJECT
    $t -C OUTPUT -m owner --uid-owner "$uid" -j FTL_SEAL 2>/dev/null || $t -I OUTPUT 1 -m owner --uid-owner "$uid" -j FTL_SEAL
  done
  # A socket FILE is a way out the packet rules never see: the name service answers one that any user may write to, and a
  # name looked up is text sent out. Nobody but root and its group reaches any of the machine's own.
  find /run -xdev -type s -perm /0002 -exec chmod o-rwx {} +
  exit 0
fi
# ---- the proof: run as root; every try is made as the sealed user ----
as() { setpriv --reuid "$uid" --regid "$(id -g "$who")" --clear-groups --no-new-privs env -i PATH=/usr/bin:/bin "$@"; }
must_fail() { local what=$1; shift; if as timeout 15 "$@" >/dev/null 2>&1; then echo "seal: BROKEN, $what got out" >&2; exit 3; fi; echo "refused: $what"; }
# The machine itself is online. Without this, "refused" below could only mean that nothing works.
timeout 15 bash -c 'exec 3<>/dev/tcp/1.1.1.1/443' || { echo "seal: this machine has no network, so nothing here is proved" >&2; exit 4; }
must_fail "a direct connection to an address" bash -c 'exec 3<>/dev/tcp/1.1.1.1/443'
must_fail "a name looked up" getent ahostsv4 example.com
left=$(as find /run -xdev -type s -writable 2>/dev/null || true)
[ -z "$left" ] || { echo "seal: BROKEN, these sockets are open to $who: $left" >&2; exit 3; }
echo "refused: the machine's own services"
must_fail "a name server" bash -c 'exec 3<>/dev/tcp/8.8.8.8/53'
must_fail "the machine's metadata address" bash -c 'exec 3<>/dev/tcp/169.254.169.254/80'
must_fail "a name that isn't on the list, through the proxy" curl -sSf -m 10 -x "http://127.0.0.1:$port" https://example.com/
must_fail "sudo" sudo -n true
as timeout 20 curl -sS -m 15 -o /dev/null -x "http://127.0.0.1:$port" https://pypi.org/simple/ \
  || { echo "seal: the package site can't be reached, so a build couldn't install anything" >&2; exit 4; }
echo "sealed: $who reaches the list and nothing else"
