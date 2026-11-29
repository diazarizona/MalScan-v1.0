# MalScan v1.0 (GUI portabel)
Pemeriksa keamanan **PC Windows (7/8/10/11)** dan **smartphone Android**, dibuat untuk peserta seminar.
Dibuat oleh **Nanda Diaz Arizona** - Praktisi & Dosen Digital Forensik, UBSI Kampus Pontianak.
Instagram [@nanda_diaz_arizona](https://www.instagram.com/nanda_diaz_arizona/) | https://arizona.my.id

MalScan adalah pemeriksa **heuristik** (mencari tanda mencurigakan), bukan pengganti antivirus. Status AMAN bukan jaminan 100% bebas malware.
Semua pemeriksaan berjalan **lokal**; tidak ada data yang dikirim ke internet.

## Menjalankan
- **Dobel-klik `Jalankan-GUI.bat`.** Ini menjalankan skrip `MalScan-GUI.ps1` dan meminta hak Administrator. Tidak perlu instalasi.
- Jika Windows menampilkan SmartScreen: pilih **More info**, lalu **Run anyway**.
- MalScan sengaja **tidak memakai exe**: exe hasil pembungkus sering diberi tanda palsu oleh antivirus. Semua kode berupa skrip `.ps1` yang bisa dibaca isinya.
- Seluruh folder bisa disalin ke flashdisk dan dijalankan di PC mana pun. Folder harus utuh: `Jalankan-GUI.bat`, `MalScan-GUI.ps1`, `MalScan.ps1`, `MalScan-HP.ps1`, `HP\`, `iocs\`, `tools\` (berisi ADB).

## Tema
Aplikasi dibuka dengan **tema gelap** (default). Tombol **Tema** di pojok kanan bawah beralih ke tema terang dan sebaliknya; pilihan diingat untuk pembukaan berikutnya (disimpan di `%APPDATA%\MalScan\tema.txt`). Laporan HTML/PDF tetap bertema terang agar nyaman dicetak.

## Menu utama
### Scan PC
- Mode **Cepat** (1-3 menit) dan **Kompleks** (5-15 menit); opsional Windows Defender Quick Scan.
- Bisa memindai **drive lain dan USB** (centang pada daftar drive).
- Pemeriksaan: antivirus/firewall, proses, autostart/task/service, jaringan, konfigurasi keamanan, file di lokasi berisiko,
  tanda tangan digital, ekstensi browser, Event Log, folder share, USB (autorun/shortcut berbahaya), tool bajakan (keygen/crack/activator = Tinggi).
- Hasil: skor 0-100, vonis, rincian temuan di aplikasi, dan laporan HTML (kartu bisa diklik untuk menyaring). Temuan meragukan diberi tautan **VirusTotal** (hash saja; tanpa internet tetap bisa, salin hash lalu cek dari perangkat lain).
- Laporan terbuka otomatis setelah selesai (bisa dimatikan). Tombol **Simpan PDF** membuat PDF langsung.

### Scan Smartphone (Android)
- **ADB sudah disertakan** di `tools\platform-tools`. Pengguna cukup mengaktifkan **Opsi pengembang > USB debugging** (ada panduan animasi di aplikasi), colok HP, centang pernyataan izin, klik **MULAI SCAN HP**.
- Aplikasi menjalankan satu perintah **baca-saja**, menyimpan data mentah `Laporan\hasil_HP_*.txt`, menganalisisnya, lalu membuat `Laporan\Laporan_HP_*.html` (+ `.csv`): skor, vonis, temuan + langkah penanganan, daftar aplikasi, hash SHA-256 barang bukti.
- **VirusTotal untuk HP:** aplikasi yang bertingkat Sedang ke atas dihitung hash SHA-256 APK-nya langsung di HP (baca-saja), lalu laporan memuat hash dan tautan VirusTotal per temuan serta tabel hash. Tanpa internet/API key, semuanya tetap jalan: tautan dibuka belakangan atau hash disalin dan dicek dari perangkat lain. Dengan internet + API key (kolom di tampilan HP), maksimal 12 aplikasi teratas dicek otomatis (hanya hash dikirim; kuota gratis 4 permintaan/menit); 3 mesin atau lebih mendeteksi = temuan KRITIS.
- Daftar nama paket berbahaya (opsional): isi `iocs\hp_packages.txt`.
- iPhone: tombol **Panduan Manual / iPhone** membuka `HP\cek-malware-hp.html`.
- Aplikasi memberi tahu bila ada versi ADB baru (tombol **Perbarui ADB**). ADB dimatikan otomatis saat aplikasi ditutup.

## Laporan dan PDF
Semua laporan (PC dan HP) punya tombol **Simpan PDF** di aplikasi dan tombol **Cetak / Simpan PDF** di dalam halaman laporan. Simpan PDF memakai Microsoft Edge/Chrome yang sudah ada di PC; bila tidak ada, dialog cetak browser dibuka.

## Pembaruan aplikasi
Tombol **Cek Pembaruan** (footer kanan bawah) mengunduh `version.json` dari server pembuat dan membandingkan nomor versinya. Jika ada versi baru, tekan **Perbarui sekarang**: MalScan mengunduh paket, memverifikasi hash SHA-256 (dan tanda tangan digital bila diaktifkan), memasangnya, lalu menutup dan membuka dirinya sendiri. Pengguna tidak perlu mengunduh atau mengekstrak apa pun.
- Folder `Laporan` dan `tools` (ADB) tidak diubah. Daftar IOC milik pengguna tidak ditimpa. Versi lama dicadangkan otomatis di folder `backup\` dan dipulihkan sendiri jika pemasangan gagal.
- Pemasangan ditolak jika pemindaian sedang berjalan, folder aplikasi tidak bisa ditulis, hash tidak cocok, atau versi di dalam paket tidak sama dengan yang diumumkan server. Tombol **Unduh manual** tetap tersedia sebagai jalur cadangan.
- Tidak ada data pengguna yang dikirim; pengecekan hanya berjalan saat tombol ditekan.
Untuk pembuat: lihat `update-server\BACA-SAYA.txt`. Alamat server bisa diganti lewat `update-url.txt` (satu baris URL https) di samping aplikasi.

## Tanpa internet
Pemindaian PC dan HP bisa offline asalkan folder `tools` sudah berisi ADB. Yang butuh internet: unduh/perbarui ADB, tautan VirusTotal, dan driver USB tertentu dari Windows Update.

## Membuat paket (untuk panitia)
`powershell -ExecutionPolicy Bypass -File .\Buat-Rilis.ps1` (butuh internet hanya jika ADB di `tools\platform-tools` belum ada).
Hasil: folder `.\dist` dan `MalScan-v<versi>.zip`. Bagikan zip beserta hash SHA-256-nya (dicetak di akhir proses).
- adb.exe kadang ditandai "RiskTool/HackTool" oleh antivirus; periksa syarat redistribusi Android platform-tools sebelum membagikannya.

## Catatan
- Gunakan hanya pada PC/HP milik sendiri atau dengan izin tertulis pemiliknya.
- Beberapa HP (Samsung, Xiaomi) butuh driver USB pabrikan bila Windows tidak mengenalinya.
