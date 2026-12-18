# Panduan Pasang Muse PC Agent

Agar Muse kamu bisa mengoperasikan PC kamu langsung: menjalankan perintah,
mengelola file, melihat layar, mengklik aplikasi, mengotomasi browser, dan
mengelola repo Git — dari chat Muse, tanpa kamu harus duduk di depan PC.

- Repo (gratis, lisensi MIT): https://github.com/argajienbi/muse-pc-agent
- Jalan di Windows 10/11 dan Linux. Panduan ini fokus Windows; Linux ada di
  bagian akhir.
- PC harus menyala dan login selama Muse mengoperasikannya.

> Catatan: belum ada installer sekali klik. Jalurnya clone + setup manual
> seperti di bawah. Ikuti urut, jangan lompat langkah.

## Syarat

1. Akun Muse sendiri (yang mengendalikan PC nanti Muse kamu).
2. Windows 10/11, sesi desktop sedang login.
3. Python 3.11–3.13 — unduh di https://www.python.org/downloads/
   Saat instal, centang **"Add python.exe to PATH"**.
4. Git — unduh di https://git-scm.com/download/win
5. Tailscale (disarankan, memberi alamat HTTPS permanen gratis) —
   https://tailscale.com/download/windows

## Langkah 1 — Siapkan Tailscale (sekali saja)

1. Instal Tailscale, lalu login dari ikon di system tray.
2. Buka https://login.tailscale.com/admin/dns
3. Pastikan **MagicDNS** dalam keadaan **ON**.
4. Gulir ke bawah, klik **Enable HTTPS**.

Langkah 4 ini wajib. Tanpa sertifikat HTTPS, perintah start akan menggantung
lama lalu gagal — ini jebakan paling umum.

Mode bawaan agent adalah **private** (hanya bisa dijangkau dari jaringan
Tailscale kamu sendiri, tidak terbuka ke internet). Itu yang disarankan,
tidak perlu mengaktifkan Funnel.

## Langkah 2 — Unduh dan setup agent

Buka PowerShell, lalu jalankan:

```powershell
git clone https://github.com/argajienbi/muse-pc-agent.git
cd muse-pc-agent
powershell -ExecutionPolicy Bypass -File .\setup.ps1
```

Setup ini otomatis membuat lingkungan Python terisolasi, memasang semua
kebutuhan, membuat `config.json`, dan membuat dua token:

- `secret-token.txt` — token untuk Muse menyambung ke PC kamu.
- `admin-token.txt` — token login dashboard admin lokal.

Perlakukan kedua token itu seperti kata sandi. Jangan kirim ke siapa pun,
jangan tempel di chat, jangan unggah ke GitHub.

## Langkah 3 — Jalankan agent

```powershell
powershell -ExecutionPolicy Bypass -File .\start.ps1 -Mode tailscale
```

Kalau berhasil, alamat MCP kamu tersimpan di `public-url.txt` dan tersalin
ke clipboard. Bentuknya kira-kira:

```text
https://nama-pc-kamu.tailxxxx.ts.net/mcp
```

Mode lain bila perlu:

```powershell
powershell -ExecutionPolicy Bypass -File .\start.ps1 -Mode cloudflare
powershell -ExecutionPolicy Bypass -File .\start.ps1 -Mode none
```

- `cloudflare`: alamat sementara trycloudflare, berubah tiap restart.
  Butuh cloudflared terinstal. Pakai hanya bila Tailscale tidak bisa.
- `none`: hanya lokal di PC itu sendiri, Muse dari luar tidak bisa masuk.

## Langkah 4 — Atur izin di dashboard

Buka http://127.0.0.1:8768 di browser PC kamu, login dengan token dari
`admin-token.txt`. Dashboard ini hanya bisa dibuka dari PC itu sendiri.

Dua pengaturan ini menentukan agent bisa dipakai atau tidak:

1. **Kebijakan tool (tool policy).** Bawaan awalnya menolak semua, sehingga
   Muse akan melihat daftar tool kosong. Ubah kebijakan bawaan menjadi
   **ask** (Muse minta persetujuanmu di dashboard sebelum menjalankan tool),
   atau izinkan tool inti yang kamu percaya, misalnya `agent_bootstrap`,
   `get_system_info`, `run_command`, `list_directory`, `read_file`,
   `read_image`, `open_application`.
2. **Cakupan akses (access scope).** Bila mode-nya **Project Folders** tetapi
   daftar foldernya kosong, semua tool terblokir. Pilih **Full** bila kamu
   ingin Muse leluasa, atau isi daftar folder proyek yang boleh diakses.

Di dashboard yang sama kamu juga bisa menyalakan **autostart** agar agent
hidup sendiri setiap PC dinyalakan.

## Langkah 5 — Sambungkan Muse kamu

Di chat Muse kamu, minta Muse menyambungkan PC agent sebagai konektor
kustom / MCP server. Yang dibutuhkan Muse:

- **Endpoint:** `https://nama-pc-kamu.tailxxxx.ts.net/mcp`
- **API key:** isi `secret-token.txt`

Masukkan token hanya lewat formulir aman yang Muse tampilkan, jangan
diketik di chat. Token dikirim sebagai header `Authorization: Bearer`.

Satu catatan penting: Muse dan PC harus berada di jaringan Tailscale yang
sama agar alamat private itu terjangkau. Bila Muse kamu tidak bisa
menjangkaunya, ganti `tunnel.expose` menjadi `"public"` di tab Settings
dashboard (memakai Tailscale Funnel), endpoint dan token tetap sama.

## Langkah 6 — Verifikasi

Minta Muse kamu menjalankan dua pemeriksaan ini:

1. `list-tools` — harus muncul daftar tool (sekitar 62 tool di Windows),
   termasuk `agent_bootstrap`. Bila daftarnya kosong, kembali ke Langkah 4
   poin 1.
2. `agent_bootstrap` lalu `get_system_info` — harus membalas nama PC,
   versi Windows, CPU, RAM, dan sisa disk kamu. Bila muncul pesan soal
   scope/project folders, kembali ke Langkah 4 poin 2.

Sesudah itu coba tugas kecil dulu, misalnya minta Muse menyebutkan isi
folder Documents atau membuka aplikasi Notepad. Membuka aplikasi GUI
membutuhkan persetujuanmu di dashboard dalam beberapa detik — itu normal,
bagian dari pengamanannya.

## Keamanan — baca ini

- Token di `secret-token.txt` setara kunci PC kamu. Siapa pun yang memegang
  endpoint + token bisa menjalankan perintah di PC kamu. Jangan bagikan.
- Mode private Tailscale adalah pilihan teraman: PC kamu tidak terbuka ke
  internet sama sekali.
- Mulai dari kebijakan **ask** dan cakupan terbatas. Longgarkan hanya
  sesudah kamu percaya alurnya.
- Dashboard admin hanya lokal (127.0.0.1) dan tokennya terpisah dari token
  MCP. Ada tombol Emergency Kill di dashboard bila perlu menghentikan semua
  akses seketika.
- Ganti token kapan pun dengan `.\new-token.ps1 -Force`, lalu sambungkan
  ulang Muse dengan token baru.

## Kalau macet

- **Start menggantung lalu timeout di tailscale serve/funnel** —
  sertifikat HTTPS belum diaktifkan. Ulangi Langkah 1 poin 4.
- **`list-tools` kosong** — kebijakan tool masih menolak semua.
  Langkah 4 poin 1.
- **Semua tool ditolak soal scope/project** — cakupan Project Folders
  kosong. Langkah 4 poin 2.
- **401 / unauthorized** — token yang dimasukkan ke Muse tidak sama dengan
  `secret-token.txt` di PC itu. Tiap perangkat punya token sendiri-sendiri;
  jangan tertukar bila memasang di lebih dari satu perangkat.
- **cloudflared not found** — mode cloudflare butuh cloudflared terinstal
  terpisah, atau pakai mode tailscale saja.
- **Aplikasi GUI tidak mau terbuka lewat perintah shell** — minta Muse
  memakai tool `open_application`, dan setujui permintaannya di dashboard.
- **Muse tidak bisa menjangkau alamat .ts.net** — Muse dan PC belum satu
  jaringan Tailscale, atau ganti ke mode public (Funnel) seperti di
  Langkah 5.

## Linux (ringkas)

```bash
git clone https://github.com/argajienbi/muse-pc-agent.git
cd muse-pc-agent
chmod +x setup.sh start.sh new-token.sh
./setup.sh
./start.sh --mode tailscale
```

Di Ubuntu/Debian pastikan `python3-venv` terinstal
(`sudo apt install -y python3-venv`). Dashboard tetap di
http://127.0.0.1:8768. Langkah izin, penyambungan Muse, dan verifikasi
sama seperti Windows.

## Kredit

Muse PC Agent diadaptasi dari
[AmajinXLab/gemini-pc-agent](https://github.com/AmajinXLab/gemini-pc-agent)
v1.6.0 (lisensi MIT), disesuaikan untuk Muse. Gratis dipakai, diubah, dan
dibagikan lagi sesuai lisensi MIT.
