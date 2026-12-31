#!/bin/sh
# Uji ujung ke ujung di mesin lab: nginx + daemon + umpan + aplikasi contoh.
# Butuh port 18080, 18081, 18429, 17700 kosong. Tidak menyentuh nginx sistem.
set -u
root=$(cd "$(dirname "$0")/.." && pwd)
t=$(mktemp -d); chmod 755 "$t"; mkdir "$t/www"; echo "APLIKASI ASLI" > "$t/www/index.html"
fail=0
check() { if eval "$2"; then echo "LULUS  $1"; else echo "GAGAL  $1"; fail=1; fi; }

sed -e "s#127.0.0.1:8080#127.0.0.1:18081#" -e "s#127.0.0.1:8429#127.0.0.1:18429#g" \
    -e "s#127.0.0.1:8430#127.0.0.1:18430#g" -e "s#127.0.0.1:8431#127.0.0.1:18431#g" \
    -e "s#127.0.0.1:7700#127.0.0.1:17700#" -e "s#/run/d2/#$t/#" -e "s#/var/log/d2/#$t/#" \
    -e "s#listen 80 default_server#listen 127.0.0.1:18080#" "$root/deploy/nginx-d2.conf" > "$t/d2.conf"
cat > "$t/nginx.conf" <<E
user root;
pid $t/nginx.pid;
error_log $t/error.log;
events {}
http { include $t/d2.conf; server { listen 127.0.0.1:18081; access_log off; root $t/www; location = /me { add_header X-D2-Auth 1; return 200 "ANGGOTA"; } } }
E

D2_SEED=0123456789abcdef0123456789abcdef D2_DECOY_SOCKET="$t/decoy.sock" D2_DECOY_LOG="$t/decoy.jsonl" \
    "$root/target/release/d2-decoy" & decoy=$!
start_daemon() {
    D2_MODE=enforce D2_ALLOW=10.255.255.1 D2_LOGS="$t/access.jsonl,$t/decoy.jsonl" D2_PARAMS="$t/params.json" \
        D2_SOCKET="$t/admin.sock" D2_DB="$t/d2.db" D2_BLOCKFILE="$t/block.json" D2_LISTEN=127.0.0.1:17700 "$root/target/release/d2-daemon" >"$t/daemon.out" & daemon=$!
}
start_daemon
nginx -c "$t/nginx.conf" -p "$t" || exit 1
trap 'nginx -c "$t/nginx.conf" -p "$t" -s stop; kill $decoy $daemon 2>/dev/null; rm -rf "$t"' EXIT
sleep 1
u=http://127.0.0.1:18080
get() { curl -s -m 10 -A "$1" "$u$2"; }
code() { curl -s -m 10 -o /dev/null -w '%{http_code}' -A "$1" "$u$2"; }

check "pengguna biasa ke aplikasi asli" 'get Firefox / | grep -q "APLIKASI ASLI"'
check "path umpan memberi .env palsu" 'get bot /.env | grep -q API_KEY'
key=$(get bot /.env | sed -n "s/^API_KEY=//p")
check "pemindai saja tetap di aplikasi asli (perlambat)" 'get sqlmap / | grep -q "APLIKASI ASLI"'
get sqlmap /.env >/dev/null
check "pemindai + umpan dialihkan" 'get sqlmap / | grep -q "/internal/"'
check "umpan konsisten" '[ "$(get sqlmap /internal/a)" = "$(get sqlmap /internal/a)" ]'
curl -s -m 10 -A sqlmap -H "Authorization: Bearer $key" "$u/internal/api" >/dev/null
sleep 3
check "canary memicu peringatan" 'grep -q "\"kind\":\"canary\"" "$t/daemon.out"'
check "canary + pemindai diblokir 429" '[ "$(code sqlmap /)" = 429 ]'
check "blokir memberi Retry-After" 'curl -sI -A sqlmap $u/ | grep -qi "retry-after: 120"'
n=0; while [ $n -lt 22 ]; do code sqlmap / >/dev/null; n=$((n+1)); done; sleep 3
check "tetap ngotot saat diblokir masuk daftar buang IP" 'grep -q "\"ip\":\"127.0.0.1\"" "$t/block.json"'
check "pengguna lain tidak ikut terblokir" 'get Firefox / | grep -q "APLIKASI ASLI"'
check "X-Forwarded-For palsu tidak berpengaruh" 'curl -s -H "X-Real-IP: 10.255.255.1" -A sqlmap -o /dev/null -w "%{http_code}" $u/ | grep -q 429'
check "socket admin hanya pemilik" '[ "$(stat -c %a "$t/admin.sock")" = 600 ]'
check "status lewat socket admin" 'curl -s --unix-socket "$t/admin.sock" http://d2/status | grep -q enforce'
export D2_SOCKET="$t/admin.sock" D2_DB="$t/d2.db"
printf '{"eventid":"cowrie.login.failed","src_ip":"203.0.113.7"}\n' >> "$t/access.jsonl"
sleep 11
check "log Cowrie memberi sinyal SSH" 'python3 "$root/ops/d2ctl.py" sessions | grep -q ssh_login'
check "laporan memuat canary" 'python3 "$root/ops/d2ctl.py" report | grep -q "\"canary\": [1-9]"'
kill $daemon; wait $daemon 2>/dev/null; start_daemon; sleep 1
check "sesi bertahan setelah restart" '[ "$(code sqlmap /)" = 429 ]'
id=$(python3 "$root/ops/d2ctl.py" sessions | sed -n 's/.*"id": "\(127[^"]*\)".*/\1/p' | head -1)
check "unblock membuka blokir" 'python3 "$root/ops/d2ctl.py" unblock "$id" | grep -q true'
export D2_BLOCKFILE="$t/block.json"
ctl() { python3 "$root/ops/d2ctl.py" "$@"; }
# perlambatan
start=$(date +%s); n=0; while [ $n -lt 8 ]; do get nmap / >/dev/null; n=$((n+1)); done
check "sesi mencurigakan dilambatkan" '[ $(($(date +%s) - start)) -ge 3 ]'
# pengecualian login
check "header X-D2-Auth tidak bocor ke klien" '! curl -si -A Member $u/me | grep -qi x-d2-auth'
get "Kontrol sqlmap" /.env >/dev/null
check "pembanding: tanpa login dialihkan" 'get "Kontrol sqlmap" / | grep -q "/internal/"'
get "Member sqlmap" /me >/dev/null; sleep 2; get "Member sqlmap" /.env >/dev/null
check "pengguna login tidak dialihkan" 'get "Member sqlmap" / | grep -q "APLIKASI ASLI"'
curl -s -m 10 -A "Palsu sqlmap" -H "X-D2-Auth: 1" $u/ >/dev/null; sleep 2; get "Palsu sqlmap" /.env >/dev/null
check "klien tidak bisa mengaku sudah login" 'get "Palsu sqlmap" / | grep -q "/internal/"'
check "label normal tersedia" 'sleep 9; ctl labels | grep -q "\"normal\""'
# tombol darurat
get sqlmap /.env >/dev/null
check "mode observe berhenti menindak" 'ctl mode observe | grep -q true && get sqlmap / | grep -q "APLIKASI ASLI"'
check "daftar blokir kosong setelah observe" '[ "$(ctl drops)" = "[]" ]'
check "kembali enforce" 'ctl mode enforce | grep -q true'
kill $daemon; wait $daemon 2>/dev/null
check "R7: daemon mati, aplikasi tetap melayani" 'get sqlmap / | grep -q "APLIKASI ASLI"'
exit $fail
