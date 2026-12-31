#!/bin/sh
# Siapkan user, folder, dan seed unik untuk pemasangan ini (R17). Jalankan sebagai root.
set -eu
id d2 >/dev/null 2>&1 || useradd --system --no-create-home d2
install -d -m 0755 /etc/d2
install -d -o 65534 -g d2 -m 2755 /var/log/d2
# Cowrie di image resmi berjalan sebagai uid 999 dan harus bisa menulis log.
install -d -o 999 -g d2 -m 2750 /var/log/d2/cowrie
# /run dikosongkan saat reboot, jadi dibuat lewat tmpfiles.
echo 'd /run/d2 0755 65534 65534 -' > /etc/tmpfiles.d/d2.conf
systemd-tmpfiles --create /etc/tmpfiles.d/d2.conf
env_file="$(dirname "$0")/.env"
if [ ! -f "$env_file" ]; then
    (umask 077; printf 'D2_SEED=%s\n' "$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')" > "$env_file")
fi
echo "Selesai. Seed ada di $env_file (jangan di-commit)."
