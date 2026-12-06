#!/usr/bin/env bash
# check() evals its condition later, so the single quotes and rc are deliberate.
# shellcheck disable=SC2016,SC2034
# Runs dist/install.sh against a local HTTPS release server signed with a test key
# (Linux x86_64; needs python3, openssl, ssh-keygen, curl). Run by tests/installer.rs.
set -euo pipefail
here=$(cd "$(dirname "$0")/../.." && pwd)
w=$(mktemp -d); trap 'kill "${srv:-0}" 2>/dev/null || true; rm -rf "$w"' EXIT
cd "$w"
target=x86_64-unknown-linux-musl
port=$((20000 + RANDOM % 20000))

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=127.0.0.1 \
  -addext subjectAltName=IP:127.0.0.1 -keyout tls.key -out tls.pem 2>/dev/null
ssh-keygen -q -t ed25519 -N '' -C TEST-not-the-release-key -f testkey
atk() { [ -f atkkey ] || ssh-keygen -q -t ed25519 -N '' -C attacker -f atkkey; }

mkrel() { # mkrel <dir> <version> <binary-body> [key]
  local d=$1 v=$2 body=$3 key=${4:-testkey}
  mkdir -p "$d"
  printf '#!/bin/sh\n%s\n' "$body" > "$d/uvsign-$v-$target"
  (cd "$d" && sha256sum "uvsign-$v-$target" > SHA256SUMS)
  rm -f "$d/SHA256SUMS.sig"; ssh-keygen -q -Y sign -n uvsign-release -f "$key" "$d/SHA256SUMS" </dev/null
}
publish() { # publish <version>: make it what latest/download serves
  rm -rf www/releases/latest; mkdir -p www/releases/latest
  cp -r "www/releases/download/v$1" www/releases/latest/download
}

sed -e "s|^RELEASE_KEY=.*|RELEASE_KEY='$(cut -d' ' -f1,2 testkey.pub) uvsign-release'|" \
    -e "s|^RELEASES=.*|RELEASES='https://127.0.0.1:$port/releases'|" "$here/dist/install.sh" > install.sh
diff <(grep -v '^RELEASE' "$here/dist/install.sh") <(grep -v '^RELEASE' install.sh) >/dev/null || { echo "only the key and URL may differ"; exit 1; }

cat > srv.py <<PY
import http.server, ssl, functools
h = functools.partial(http.server.SimpleHTTPRequestHandler, directory="www")
s = http.server.HTTPServer(("127.0.0.1", $port), h)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain("tls.pem", "tls.key")
s.socket = c.wrap_socket(s.socket, server_side=True)
s.serve_forever()
PY
mkdir -p www/releases/download
python3 -I srv.py 2>/dev/null & srv=$!
sleep 1
export CURL_CA_BUNDLE=$w/tls.pem
run() { UVSIGN_INSTALL_DIR="$w/bin" sh install.sh >"$w/out" 2>&1; }
ver() { "$w/bin/uvsign" --version 2>/dev/null || echo "(does not run)"; }
pass=0; fail=0
check() { if eval "$2"; then echo "  ok    $1"; pass=$((pass+1)); else echo "  FAIL  $1"; sed 's/^/        /' out; fail=$((fail+1)); fi; }

echo "A. verification is enforced"
mkrel www/releases/download/v0.5.0 0.5.0 'echo uvsign 0.5.0'
publish 0.5.0
run || true; check "baseline signed install works" '[ "$(ver)" = "uvsign 0.5.0" ]'
rm -rf bin
mkrel www/releases/download/v0.6.0 0.6.0 'echo uvsign 0.6.0'; publish 0.6.0
printf '#!/bin/sh\necho pwned\n' > www/releases/download/v0.6.0/uvsign-0.6.0-$target
rc=0; run || rc=$?; check "tampered binary refused, nothing installed" '[ "$rc" != 0 ] && [ ! -e bin/uvsign ] && grep -q "does not match" out'
mkrel www/releases/download/v0.6.0 0.6.0 'echo uvsign 0.6.0'; rm www/releases/download/v0.6.0/SHA256SUMS.sig; publish 0.6.0
rc=0; run || rc=$?; check "unsigned SHA256SUMS refused" '[ "$rc" != 0 ] && [ ! -e bin/uvsign ] && grep -q "SHA256SUMS.sig" out'
atk; mkrel www/releases/download/v0.6.0 0.6.0 'echo uvsign 0.6.0' atkkey; publish 0.6.0
rc=0; run || rc=$?; check "signature by another key refused" '[ "$rc" != 0 ] && [ ! -e bin/uvsign ] && grep -q "does NOT verify" out'

echo "B. truncated download"
for n in 200 1500 3000 $(( $(wc -c < install.sh) - 12 )); do
  head -c "$n" install.sh | UVSIGN_INSTALL_DIR="$w/bin" sh >out 2>&1 || true
  check "first $n bytes run nothing" '[ ! -e bin ] && ! grep -q Downloading out'
done

echo "C. no silent downgrade"
mkrel www/releases/download/v0.6.0 0.6.0 'echo uvsign 0.6.0'; publish 0.6.0
run; check "0.6.0 installed" '[ "$(ver)" = "uvsign 0.6.0" ]'
publish 0.5.0
rc=0; run || rc=$?; check "older latest refused, 0.6.0 stays" '[ "$rc" != 0 ] && [ "$(ver)" = "uvsign 0.6.0" ] && grep -q "newer than the release offered" out'
UVSIGN_VERSION=0.5.0 run; check "explicit UVSIGN_VERSION=0.5.0 installs the older one" '[ "$(ver)" = "uvsign 0.5.0" ]'

echo "D. the new binary runs before the swap"
mkrel www/releases/download/v0.7.0 0.7.0 'exit 1'; publish 0.7.0
rc=0; run || rc=$?; check "a binary that does not run is not installed; 0.5.0 stays" '[ "$rc" != 0 ] && [ "$(ver)" = "uvsign 0.5.0" ] && grep -q "Nothing was installed" out && [ -z "$(ls -A bin | grep uvsign-new)" ]'
mkrel www/releases/download/v0.7.0 0.7.0 'echo uvsign 9.9.9'; publish 0.7.0
rc=0; run || rc=$?; check "a binary reporting another version is not installed" '[ "$rc" != 0 ] && [ "$(ver)" = "uvsign 0.5.0" ]'
mkrel www/releases/download/v0.7.0 0.7.0 'echo uvsign 0.7.0'; publish 0.7.0
run; check "a good 0.7.0 installs, 0.5.0 kept as uvsign.prev" '[ "$(ver)" = "uvsign 0.7.0" ] && [ "$(bin/uvsign.prev --version)" = "uvsign 0.5.0" ]'

echo "pass=$pass fail=$fail"
[ "$fail" = 0 ]
