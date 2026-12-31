# D2: Deception & Defence

Pertahanan berbasis pengecohan untuk VPS sendiri. Hanya bertahan: tidak ada serangan balik.

**Status: fase 2 teruji di lab saja. Pasang dengan mode amati dulu.**

## Sudah ada

- Keputusan rute lewat Nginx `auth_request`; jika daemon mati, aplikasi asli tetap melayani.
- Skor per sesi: canary, path umpan, pemindai, HeadlessChrome, lonjakan 404.
- Umpan web dan labirin (Rust), seed unik per pemasangan, tanpa akses jaringan.
- Kalibrasi bobot harian (Python) dengan batas ketat.

- Keadaan sesi dan riwayat keputusan di SQLite (30 hari).
- CLI `ops/d2ctl.py`, notifikasi Telegram, detak jantung ke pemantau luar.
- Konfigurasi Cowrie (belum diuji dengan Cowrie asli).

- Mode tegakkan: perlambat, labirin, 429, lalu buang IP lewat nftables (15 menit, 1 jam, 24 jam).
- Pengguna login dikecualikan; tombol darurat `d2ctl mode observe`.

## Belum ada

Suricata, ERL, identitas sesi berbasis cookie, penutupan koneksi yang sudah terbuka saat IP dibuang.

## Penanda login

Agar pengguna login dikecualikan, aplikasi asli harus mengirim header `X-D2-Auth: 1` **hanya** pada respons
untuk sesi yang sah. Nginx membuang header itu sebelum sampai ke klien. Tanpa header ini, tidak ada yang
dikecualikan.

## Menegakkan

Hanya setelah minimal 2 minggu mode amati dan salah deteksi ditinjau:

    sudo install -D -m 0755 -t /usr/local/lib/d2 ops/d2nft.py
    # isi /etc/d2/nft.env dengan D2_NEVER_BLOCK=<ip admin>,<ip pemantau>
    sudo cp deploy/d2-nft.service /etc/systemd/system/ && sudo systemctl enable --now d2-nft
    sudo python3 /usr/local/lib/d2/d2ctl.py mode enforce

Agar bertahan setelah restart, ubah juga `D2_MODE=enforce` di service daemon.

## Uji di lab

    cargo test && cargo build --release
    python3 -m unittest discover -s adapt
    python3 -m unittest discover -s ops
    sh tests/e2e.sh        # butuh nginx dan curl
    sudo sh tests/nft.sh   # butuh nftables

## Pasang (mode amati)

1. `sudo sh deploy/init.sh`
2. `cargo build --release && sudo install target/release/d2-daemon /usr/local/bin/`
3. `sudo cp deploy/d2-daemon.service /etc/systemd/system/ && sudo systemctl enable --now d2-daemon`
4. `sudo docker compose -f deploy/decoy.compose.yml --env-file deploy/.env up -d --build`
5. Ubah port aplikasi di `deploy/nginx-d2.conf`, tambahkan TLS, salin ke `/etc/nginx/conf.d/`,
   matikan server `default` bawaan, lalu `nginx -t && systemctl reload nginx`.
6. `sudo cp deploy/logrotate-d2 /etc/logrotate.d/d2`

Mode amati tetap mengarahkan path umpan ke umpan, tetapi tidak mengalihkan atau memblokir apa pun.
7. CLI dan notifikasi:
   `sudo install -D -t /usr/local/lib/d2 ops/d2ctl.py ops/notify.py`, isi `/etc/d2/notify.env`,
   salin `deploy/d2-notify.service`, lalu `sudo systemctl enable --now d2-notify`.

Periksa: `sudo python3 /usr/local/lib/d2/d2ctl.py report 24`

Pemantau luar (misalnya layanan cek detak) harus diset memberi peringatan bila 5 menit tanpa detak.

Di belakang CDN atau proxy lain, atur `set_real_ip_from` dulu. Kalau tidak, semua pengunjung tampak satu IP.
