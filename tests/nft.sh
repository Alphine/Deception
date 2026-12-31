#!/bin/sh
# Uji pembantu nftables dengan kernel asli di network namespace sendiri (butuh root).
set -u
root=$(cd "$(dirname "$0")/.." && pwd)
[ "${1:-}" = inside ] || exec unshare -n sh "$0" inside
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
export D2_BLOCKFILE="$t/block.json"
fail=0
check() { if eval "$2"; then echo "LULUS  $1"; else echo "GAGAL  $1"; fail=1; fi; }
sync() { python3 "$root/ops/d2nft.py" --once; }
until=$(($(date +%s) + 600))

printf '[{"ip":"1.1.1.1","until":%s},{"ip":"127.0.0.1","until":%s},{"ip":"2606:4700::1111","until":%s}]' \
    "$until" "$until" "$until" > "$D2_BLOCKFILE"
sync
check "IPv4 publik masuk set" 'nft list set inet d2 blocked4 | grep -q 1.1.1.1'
check "IPv6 publik masuk set" 'nft list set inet d2 blocked6 | grep -q 2606:4700::1111'
check "loopback ditolak" '! nft list set inet d2 blocked4 | grep -q 127.0.0.1'
sync
check "sinkron ulang tidak menggandakan aturan" '[ "$(nft list chain inet d2 input | grep -c drop)" = 2 ]'
echo '[]' > "$D2_BLOCKFILE"; sync
check "buka blokir menghapus elemen" '! nft list set inet d2 blocked4 | grep -q 1.1.1.1'
exit $fail
