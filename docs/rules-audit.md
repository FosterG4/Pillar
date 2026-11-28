# Audit — bagaimana Pillar (client) memuat aturan YARA hari ini

**Status:** audit selesai, **tanpa perubahan kode produksi**. Dokumen ini adalah Step 1 dari
`AGENT-2-PILLAR.md`; koreksi dari `H0-CONTRACT.md` sudah diterapkan dan setiap klaim di bawah
punya rujukan `file:line`.

**Lingkup:** repo `D:\project\Pillar`, branch `feat/tiered-rules`, HEAD `5964b49`.

**Basis gerbang pada saat audit** (angka nyata, bukan warisan spec):

```text
924 passed, 17 skipped   (pytest -o addopts= --ignore=tests/integration)
All checks passed!       (ruff check .)
Success: no issues found in 37 source files (mypy pillar)
```

Angka di atas menggantikan klaim spec "460 tes" (362 unit + 98 integrasi) — lihat §7.1.

---

## 0. Ringkasan eksekutif

| # | Pertanyaan | Jawaban singkat | Rujukan kunci |
|---|---|---|---|
| 1 | Bagaimana rule dimuat & bagaimana built-in digabung? | `_compile_dir()` menyalin `BUILTIN_RULES` ke `sources["pillar_builtin"]`, lalu **glob non-rekursif** `*.yar`/`*.yara` di **top level saja**, namespace = `p.stem` | `pillar/scanner/yara_engine.py:150-179` |
| 2 | Apakah `_extract_yara()` mem-flatten path? | **Ya.** `os.path.basename(member.name)` → dua sumber dengan basename sama saling menimpa. `INDEX.json` dan `NOTICE.txt` **dibuang diam-diam** | `pillar/intel/hub.py:713`, `:721` |
| 3 | Bagaimana compile gagal ditangani? | Bisection rekursif `_largest_compilable()`; satu file rusak tidak mematikan YARA. **Dipertahankan.** | `pillar/scanner/yara_engine.py:181-214` |
| 4 | Apakah ada gating tipe file sebelum YARA? | **Tidak.** `scan_file()` menjalankan YARA pada file apa pun yang lolos batas ukuran. Hanya `scan_tree()` yang menyaring ekstensi | `pillar/scanner/pipeline.py:230-235`, `:254-261` |
| 5 | Setting feed apa yang aktif di "standalone mode"? | **Tidak ada — mode standalone sudah dihapus (Phase 10).** Step 5 spec **void** | `pillar/config.py:91-105`, §5 di bawah |
| 6 | Item Phase 2 | Checksum core WordPress **sudah ada** (via wp-cli) tapi bukan verifikasi mandiri; format hash LMD (`md5:HEX`) belum didukung | §6 |

**Dua defect yang memblokir fitur per-source (H0 §5b.4):** #1 glob non-rekursif + namespace
`p.stem`, dan #2 flatten saat ekstraksi. Keduanya dibuktikan secara empiris di §8.

---

## 1. Bagaimana scanner memuat `<state_dir>/yara-rules/` hari ini

### 1.1 Titik masuk dan direktori

Direktori rule diresolusi dari satu setting, dengan default di bawah state dir:

- `pillar/config.py:58` — `yara_rules_dir: Path | None = None`
- `pillar/config.py:163-164` — `resolved_yara_rules_dir` → `self.yara_rules_dir or (self.state_dir / "yara-rules")`
- `pillar/config.py:44` — `state_dir: Path = Path.home() / ".pillar"` (di server: `/var/lib/pillar`)
- `pillar/config.py:209-210` — `load_settings()` memilih `/etc/pillar/pillar.env` bila ada

`YaraEngine` dibangun di tiga tempat, semuanya melewati `resolved_yara_rules_dir`:

| Lokasi | Konteks |
|---|---|
| `pillar/cli.py:284` | `pillar watch` (real-time watcher) |
| `pillar/cli.py:395` | `pillar scan` (satu kali) |
| `pillar/api/deps.py:182` | proses `pillar-api` |

### 1.2 `_compile_dir()` — inti pemuatan

`pillar/scanner/yara_engine.py:150-179`. Langkahnya, persis:

```python
# pillar/scanner/yara_engine.py:157-165
sources: dict[str, str] = {"pillar_builtin": BUILTIN_RULES}
for pattern in ("*.yar", "*.yara"):
    for p in sorted(rules_dir.glob(pattern)):
        try:
            sources[p.stem] = p.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            self._skipped += 1
            log.debug("YARA: cannot read %s (%s)", p.name, exc)
```

Empat sifat yang penting untuk desain berikutnya:

1. **Built-in selalu ikut.** `BUILTIN_RULES` dimasukkan sebagai entri pertama dict, jadi ia
   dikompilasi bersama pack eksternal dalam satu panggilan `yara.compile(sources=good)`
   (`yara_engine.py:172`). Komentar di `yara_engine.py:153-155` menjelaskan alasannya: pack YARAify
   adalah malware Windows-PE, sehingga tanpa built-in rule yang paling relevan di server hosting
   akan hilang. **Sifat ini wajib dipertahankan.**
2. **Glob non-rekursif.** `Path.glob("*.yar")` hanya mencocokkan **top level** direktori; tidak ada
   `rglob` maupun `**`. Jadi `<state_dir>/yara-rules/<source_id>/x.yar` **tidak terlihat sama sekali**
   (dibuktikan di §8.2). Ini defect #1 dari H0 §5b.4.
3. **Namespace = `p.stem`.** Kunci dict adalah nama file tanpa ekstensi, **bukan** source-qualified.
   Dua sumber yang punya `php.yar` akan menghasilkan kunci `php` yang sama; entri kedua menimpa yang
   pertama (`dict` assignment), sehingga **rule sumber pertama hilang tanpa log apa pun**. Setelah
   kompilasi, `YaraMatch.namespace` akan berisi stem itu (dibuktikan di §8.4).
4. **Satu panggilan compile.** `yara.Rules` tidak bisa digabung, jadi seluruh himpunan harus
   dikompilasi sekaligus — komentar eksplisit di `yara_engine.py:171`.

### 1.3 `BUILTIN_RULES` — 3 rule PHP/webshell

`pillar/scanner/yara_engine.py:29-65`:

| Rule | Baris | Isi |
|---|---|---|
| `Webshell_PHP_Obfuscated_Eval` | `:30` | rantai decode bersarang + superglobal |
| `Webshell_PHP_Simple_Cmd` | `:42` | `system`/`exec`/… + superglobal |
| `PHP_Obfuscated_Payload` | `:54` | payload hex panjang + primitif decode |

Ketiganya PHP-oriented, konsisten dengan peran client (bukan pemindai malware Windows-PE).

### 1.4 Fallback dan arti `rule_count`

- `yara_engine.py:78-82` — bila `rules_dir` ada, `_compile_dir()`; bila `self._rules` masih `None`
  (direktori kosong, atau semua file gagal), compile `BUILTIN_RULES` saja dan set `_rule_count = 3`.
- `yara_engine.py:83-86` — exception apa pun → `_rules = None`, YARA nonaktif, log exception.
- `yara_engine.py:173` — jalur normal: `_rule_count = len(good)`, yaitu **jumlah file sumber** (plus
  entri built-in), **bukan** jumlah rule YARA di dalamnya. Satu file dengan 50 rule dihitung `1`.

**Inkonsistensi yang perlu diketahui:** karena `_rule_count = 3` adalah jumlah *rule* di jalur
fallback (`:82`, `:126`) sedangkan `len(good)` adalah jumlah *file* di jalur normal (`:173`), angka
`rule_count` berpindah satuan tergantung direktori kosong atau tidak. Terbukti di §8.5:
`rules_dir=None` → `3`, direktori ada tapi kosong → `1` (hanya entri `pillar_builtin`).
Di lapangan ini nyaris tidak terlihat karena `/health` hanya melaporkan boolean
`state.yara_available` (`pillar/api/app.py:195`, `:224`).

### 1.5 Reload (hot reload) — mengapa perubahan rule tidak butuh restart

- `yara_engine.py:92-148` — `reload()` menyimpan rule set lama lebih dulu, mencoba compile yang baru,
  dan **mengembalikan yang lama bila gagal** (`:127-133`, `:135-140`). Fail-open yang disengaja.
- `pillar/scanner/pipeline.py:157-175` — `Scanner.reload()` meneruskan ke engine **dan** membuang
  hash-lookup agar rebuild.
- `pillar/cli.py:344-356` — watcher memeriksa ulang tiap `RULES_RELOAD_SECONDS` (`cli.py:44` = 60 s).
- `pillar/intel/hub.py:360-366` — `_on_activate` dipanggil setelah snapshot aktif, sehingga rule baru
  berlaku tanpa restart. `on_activate` adalah parameter konstruktor (`hub.py:121`, disimpan di `:135`)
  yang default-nya `None`; `_build_hub()` di `pillar/intel/scheduler.py:58-96` **tidak** meneruskannya,
  jadi callback ini hanya aktif bila pemanggil memberikannya. `hub.py` sengaja tidak mengimpor scanner
  (`hub.py:54-57` hanya mengimpor `IntelCache` di bawah `TYPE_CHECKING`).

Konsekuensi untuk desain per-source: **setiap** perubahan pemuatan harus tetap menghasilkan
`_rules` yang valid atau mempertahankan yang lama. `reload()` sudah melakukan itu; jangan diubah
menjadi "kosongkan lalu isi".

---

## 2. Bug flatten pada ekstraksi `yara-rules.tar.zst` (defect #2)

### 2.1 Kode yang menyebabkan

`pillar/intel/hub.py:695-726`, dengan dua baris yang menentukan:

```python
# pillar/intel/hub.py:708  — hanya file .yar/.yara, symlink otomatis gugur (m.isfile())
rules = [m for m in members if m.isfile() and m.name.endswith((".yar", ".yara"))]
...
# pillar/intel/hub.py:713  — PATH DIBUANG DI SINI
name = os.path.basename(member.name)
...
# pillar/intel/hub.py:721  — ditulis ke destination/<basename>
(destination / name).write_bytes(extracted.read())
```

- **`hub.py:713`** — `os.path.basename(member.name)` membuang seluruh komponen direktori. Inilah bug
  yang diprediksi spec, dan **satu-satunya** penyebab.
- **`hub.py:721`** — penulisan memakai `name` hasil flatten; tidak ada pembentukan subdirektori.

Dampak berantai, semuanya diam-diam:

1. **Tabrakan nama antar sumber.** `yara-rules/sourceA/php.yar` dan `yara-rules/sourceB/php.yar`
   keduanya menjadi `destination/php.yar`; yang terakhir menang, yang pertama **hilang tanpa log**.
   Ini bukan hipotetis: `signature-base`, `php-malware-finder`, dan `pressidium` semuanya dapat
   menghasilkan nama file yang sama (dan `php.yar` memang nama file nyata di `php-malware-finder`).
2. **Metadata dibuang.** `INDEX.json` dan `NOTICE.txt` tidak berakhiran `.yar`/`.yara`, jadi gugur di
   filter `hub.py:708` dan **tidak pernah sampai ke client** (dibuktikan §8.3). Padahal H0 §2 HC-3
   menaruh tier/license/attribution justru di `INDEX.json` — tanpa file itu tidak ada sinyal tier
   sama sekali di sisi client.
3. **`written` over-report.** Penghitung `hub.py:722` menambah `1` per member yang ditulis, bukan per
   file unik di disk. Pada tabrakan, ia melaporkan 3 padahal hanya 2 file ada (§8.1). Angka ini masuk
   ke `record_feed_file(..., items=written)` (`hub.py:622`) dan tampil di `/intel` serta halaman WHM,
   jadi operator melihat jumlah rule yang tidak sesuai isi direktori.

### 2.2 Yang harus dipertahankan (jangan dirusak saat memperbaiki)

Ekstraksi ini **sudah** punya pertahanan yang benar, dan semuanya harus tetap ada:

| Pertahanan | Rujukan | Catatan |
|---|---|---|
| Cap uncompressed | `hub.py:68` `MAX_UNCOMPRESSED_BYTES = 512 MB`, dipakai `:698` dan `:775` | `max_output_size` pada dekompresi zstd — melindungi dari zip bomb |
| Cap jumlah member | `hub.py:70` `MAX_ARCHIVE_MEMBERS = 50_000`, dicek `:706-707` | menolak arsip dengan terlalu banyak entri |
| Cap jumlah rule | `hub.py:69` `MAX_RULES = 20_000`, dicek `:709-710` | membatasi skala pack |
| Hanya regular file | `hub.py:708` `m.isfile()` | **symlink gugur**; juga mencegah member direktori |
| Ukuran per member | `hub.py:716-717` | skip member yang kebesaran |
| Nama tersembunyi | `hub.py:714-715` | `name.startswith(".")` di-skip |
| Ekstrak bertahap + swap atomik | `hub.py:624-674` | lihat di bawah |

**Swap atomik** (`_install_yara_atomically`, `hub.py:624-674`) adalah kontrak yang mengikat:

1. ekstrak ke `<destination>.staging-<pid>` (`:648`, `:655`);
2. rename direktori lama → `<destination>.previous` (`:661-662`);
3. rename staging → `destination` (`:663`);
4. hapus `previous` (`:671`).

Pada kegagalan, staging dihapus dan rule lama tetap utuh (`:656-658`, `:664-669`). Ini yang membuat
"direktori = snapshot" dan mencegah akumulasi rule yang ditarik (lihat `tests/test_hub_yara_swap.py:1-15`
dan `:154-165`). **Jangan** mengubahnya menjadi ekstrak langsung ke direktori hidup; tes
`test_the_directory_is_never_mixed_during_an_install` (`tests/test_hub_yara_swap.py:121-151`) secara
eksplisit gagal bila target ekstraksi adalah direktori live.

### 2.3 Catatan penting: flatten saat ini adalah pertahanan traversal yang tidak sengaja

`_extract_yara()` **tidak** punya pemeriksaan `..`/absolut eksplisit. Yang mencegah penulisan keluar
direktori adalah justru `basename()` di `hub.py:713`. Dibuktikan di §8.3: member `../../etc/passwd.yar`
dan `/abs/path/absolute.yar` sama-sama mendarat sebagai `passwd.yar` / `absolute.yar` **di dalam**
direktori tujuan, tidak ada file yang lolos keluar.

Kesimpulan untuk implementasi: **mempertahankan path relatif berarti harus menambahkan validasi path
secara eksplisit** (tolak komponen kosong/`.`/`..`, tolak path absolut, tolak drive letter, tolak
backslash, dan verifikasi hasil resolve masih di dalam root) — kalau tidak, memperbaiki bug flatten
sekaligus membuka celah path traversal. H0 §2 HC-2 sudah menetapkan persis aturan normalisasi ini.
Cara aman: bangun path relatif yang sudah dinormalisasi, lalu `os.path.normpath` + cek
`os.path.commonpath` sebelum menulis, dan tetap ekstrak ke staging.

### 2.4 Konteks: di server client nyata direktori rule kosong

H0 §5b mencatat `/var/lib/pillar/yara-rules/` **kosong (0 file)**, tidak ada snapshot hub, dan
`PILLAR_HUB_URL=` kosong. Jadi jalur "tidak ada rule sama sekali" adalah **keadaan produksi saat
ini**, bukan kasus teoretis. Dua bentuknya, keduanya sudah benar hari ini:

- **Direktori ada tetapi kosong** — `rules_dir.is_dir()` true, jadi `_compile_dir()` **dipanggil**
  (`yara_engine.py:78-79`), tetapi loop glob tidak menemukan file sehingga `sources` hanya berisi
  `pillar_builtin`; `_largest_compilable` mengembalikan dict itu apa adanya dan `rule_count = 1`
  (§8.5). Built-in tetap aktif, `available == True`.
- **Direktori tidak ada** — `_compile_dir()` tidak dipanggil, `self._rules` masih `None`, lalu
  fallback mengompilasi `BUILTIN_RULES` dan set `rule_count = 3` (`yara_engine.py:80-82`).

Keduanya harus tetap jalan dan tetap murah.

---

## 3. Penanganan compile gagal — bisection (dipertahankan)

`pillar/scanner/yara_engine.py:181-214`. Algoritma:

1. Coba compile seluruh himpunan; bila berhasil, kembalikan apa adanya — **jalur normal hanya satu
   panggilan compile** (`:188-190`).
2. Bila gagal dan tinggal satu sumber, tandai `_skipped += 1`, log, kembalikan `{}` (`:194-198`).
3. Bagi dua, rekursi kiri dan kanan, gabungkan (`:200-204`).
4. **Konflik lintas file:** bila gabungan lebih kecil dari aslinya, coba compile gabungan; bila masih
   gagal (biasanya nama rule duplikat antar file), **pertahankan paruh kiri saja** dan log
   (`:206-213`). Ini yang membuat pack besar tidak bisa mematikan YARA gara-gara satu file rusak.

Konsekuensi yang harus dijaga: karena `:212-213` membuang paruh kanan secara utuh ketika ada konflik,
**duplikasi nama rule lintas sumber berbiaya besar** — satu duplikat dapat menghapus ratusan rule yang
sebenarnya valid. Ini argumen kuat untuk deteksi duplikat di sisi hub (tanggung jawab AGENT-1), bukan
menambah toleransi di engine client.

Perilaku ini terbukti: rule yang memakai external variable gagal compile dan di-skip tanpa mematikan
engine (§8.6), dan rule dengan `include` juga di-skip (§8.6).

---

## 4. Gating tipe file sebelum YARA — **belum ada**

### 4.1 Jalur scan langsung

`pillar/scanner/pipeline.py:188-252`. Urutannya: symlink check (`:191-198`) → `stat` (`:199-204`) →
batas ukuran (`:205-208`) → hash lookup (`:216-227`) → **YARA (`:230-235`)** → heuristics (`:237-248`).

Tidak ada satu pun pemeriksaan ekstensi/tipes di jalur itu: begitu file bukan symlink dan ukurannya
≤ `max_file_size_mb` (`:151`), YARA dijalankan. Yang bisa dibilang gating hanyalah:

- **batas ukuran** `MAX` (`:205`) — murah, tapi bukan gating tipe;
- **hash lookup lebih dulu** (`:216-227`) — menghemat waktu pada file yang sudah dikenal, tapi YARA
  tetap dijalankan bila hash tidak cocok.

### 4.2 Jalur scan tree

`pipeline.py:254-261` menyaring berdasarkan `WEB_EXTENSIONS` (`:75-89`) atau `CONFIG_FILENAMES`
(`:93`) **sebelum** memanggil `scan_file()`. Jadi `pillar scan <dir>` dan `pillar watch` (yang
melewati watcher → `handle()` → `scan_file()`, `cli.py:293-295`) **tidak** mendapat saringan itu
untuk file tunggal; dan `POST /scan` memanggil `scan_file()` langsung untuk file
(`pillar/api/app.py:252-253`), juga tanpa saringan.

`WEB_EXTENSIONS` sendiri sudah tepat sebagai basis "tipe file yang relevan": ia mencakup `.php`,
`.phtml`, `.pht`, `.phar`, `.inc`, `.js`, `.html`, `.htaccess`, `.ini`, `.sh`, `.pl`, `.py`, `.ico`,
dan seterusnya — lihat `pipeline.py:66-89`. H0 tidak mengubah daftar ini; spec Step 2 meminta aturan
pack eksternal hanya dijalankan pada tipe relevan, plus ELF, dan daftar itu **harus bisa
dikonfigurasi lewat env** (bukan hardcode). Untuk audit ini: **konstanta yang ada bisa dipakai ulang,
tetapi belum ada setting-nya** — `Settings` hanya punya `max_file_size_mb` (`config.py:80`) dan
`heuristics_enabled` (`config.py:81`).

### 4.3 Catatan tentang `scan_data()` dan upload-check

`YaraEngine.scan_data()` (`yara_engine.py:230-241`) dan `scan_file()` (`:243-253`) sama-sama tidak
melakukan gating tipe. Satu-satunya pemakai produksi `scan_data()` adalah tes
(`tests/test_scanner.py:135`, `:142`, `:157`, `:161`, `:179`, `tests/test_hot_reload.py:56`) — endpoint
`POST /waf/upload-check` **tidak** memakai YARA, ia hanya melakukan lookup hash
(`pillar/api/app.py:566-597`, khususnya `:584` `cache.lookup_hash`). Jadi menambahkan gating tipe di
`scan_file()` cukup; `scan_data()` sebaiknya tetap apa adanya untuk pemakaian in-memory.

---

## 5. Penyimpangan spec — setting feed & Step 5 yang VOID

### 5.1 Step 5 void (H0-CONTRACT.md §1 **C1**)

Spec `AGENT-2 §5` meminta dua hal: (a) "ubah default `yaraify_rules` menjadi nonaktif di mode
standalone", dan (b) "mode standalone tetap default dan tetap berfungsi".

**Keduanya tidak punya objek untuk dikerjakan.** Mode feed standalone dihapus di Pillar **Phase 10**,
dan penghapusan itu nyata di repo ini:

| Bukti | Rujukan |
|---|---|
| `pillar/intel/` hanya berisi 4 file: `__init__.py`, `cache.py`, `hub.py`, `scheduler.py` | `Get-ChildItem pillar\intel -File` (lihat §8.7) |
| Scheduler hanya punya **satu** job, yaitu hub | `pillar/intel/scheduler.py:98-105` — docstring `"""The single hub job. The hub cadence is the only cadence."""` |
| `Settings` tidak punya field `yaraify_*`, `urlhaus_*`, `malwarebazaar_*`, `otx_*` | `pillar/config.py:35-105` — seluruh blok setting; satu-satunya blok intel adalah `hub_url`..`hub_max_stale_hours` di `:91-105` |
| Tidak ada field bernama `yaraify_rules` di mana pun | grep seluruh `pillar/**/*.py` → hanya komentar/legacy (§8.7) |
| Hub menolak sync tanpa URL, dengan pesan yang menyebut ketiadaan mode standalone | `pillar/config.py:117-122` — `"PILLAR_HUB_URL is required: Pillar has no standalone feed mode, ..."` |
| Nama feed lama hanya tersisa sebagai daftar pembersih | `pillar/intel/hub.py:75-87` — `LEGACY_FEED_NAMES` (`mb_recent`, `otx`, `yaraify_rules`, `urlhaus_urls`, …), dipakai untuk membersihkan baris mati pada sync pertama |

**Keputusan:** Step 5 **void**. Tidak ada default yang diubah, tidak ada setting yang ditambahkan.
`Pillar/AGENTS.md` melarang eksplisit menghadirkan kembali "a mode switch, a `legacy` flag, a
per-server feed key, or a skip option for the hub check", jadi menghadirkan `yaraify_rules` demi
memenuhi spec akan **melanggar aturan repo**. Pembersihan pak YARAify sekarang **hanya** di sisi hub
(AGENT-1 Step 6 / task-3), bukan di client.

### 5.2 C-number lain yang relevan bagi audit ini

| # | Klaim spec | Realitas di repo ini | Rujukan |
|---|---|---|---|
| **C1** | Step 5: default `yaraify_rules` / mode standalone | Mode standalone sudah dihapus; Step 5 void | §5.1 di atas |
| **C2** | Baseline "460 tes (362 unit + 98 integrasi)" | Nyata: **924 passed, 17 skipped** unit; total suite 1049 (941 unit + 108 integrasi). Lantai no-regression = **924 / 17** | gerbang §7.1 |
| **C4** | `PILLAR_HUB_BENIGN_CORPUS` | Tidak ada env var itu. Client **memang** punya korpus benign sendiri — `tests/corpus/benign/` (**42 file**) — tetapi ia dipakai tes kalibrasi heuristik, bukan QA hub, dan **tidak** punya setting: tidak ada field korpus di `pillar/config.py`. Perubahan corpus gate tetap milik hub | `tests/test_heuristics.py:11` (menyebut "40+ real snippets"); `tests/test_hub.py:147` (`"benign_corpus_files": 42`); tanpa field di `pillar/config.py:35-105` |
| **C5** | Lisensi pressidium `GPL-2.0-or-later` | Nyata `GPL-3.0`. **Tidak** ada kode client yang menyentuh ini; nilai lisensi datang dari `INDEX.json` (hub) dan hanya ditampilkan | — |
| **C6** | `php-malware-finder` `include = data/*.yar` | Berdampak **langsung** ke client: file yang memakai `include` gagal compile bila dikompilasi via `sources=` (§8.6). Lihat §3 dan §8.6 — ini alasan teknis mengapa `whitelist*.yar` harus dikecualikan di hub, dan mengapa `filepaths=` lebih tepat di client | `yara_engine.py:161,172` |
| **C7/C8** | Globs/penyaringan sumber di hub | Bukan lingkup client; tetapi **bentuk nama file** yang dihasilkan menentukan risiko tabrakan §2.1 | — |
| **C9** | Feed berjalan di hub | Konsisten dengan temuan: tidak ada feed client | §5.1 |
| **C10** | Signing offline | Tidak tersentuh audit ini | — |

### 5.3 Penyimpangan proses (harus dilaporkan)

- **`AGENT-2-PILLAR.md` tidak ada di `D:\Users\dikky\Downloads\`.** Berkas itu dirujuk sebagai spec
  Steps 0–8, tetapi tidak ditemukan (glob `**/AGENT-2-PILLAR.md` di `D:\project` juga nihil; satu-satunya
  `.md` di `D:\project` adalah `H0-CONTRACT.md`). Audit ini karena itu bersandar pada
  `H0-CONTRACT.md` + deskripsi task-2 di papan Team, yang keduanya menyebut isi Step 1 secara rinci.
  Bila ada persyaratan Step 1 lain di spec yang tidak terwakili di keduanya, **lead perlu
  mengonfirmasi** — saya tidak mengarang isinya.
- `docs/rules-audit.md` adalah **satu-satunya** perubahan pada fase ini (tanpa kode produksi), sesuai
  definisi selesai.

---

## 6. Item Phase 2 — catatan tertulis, **tanpa kode**

### 6.1 Verifikasi checksum core WordPress

**Yang sudah ada hari ini:** `WordPressRemediator.core_verify()` di
`pillar/remediation/wordpress.py:104-132`. Ia **mendelegasikan sepenuhnya** ke wp-cli:

- `:113-115` — bila wp-cli tidak ada, kembalikan `{"integrity": None, "error": "wp-cli not available"}`
  (fail-open, tidak pernah melempar);
- `:116` — menjalankan `wp core verify-checks --json`;
- `:117-118` — exit 0 → `{"integrity": True, "modified_files": []}`;
- `:119-127` — selain itu, parsing JSON best-effort dan ambil kunci `files`;
- `:128-131` — bila tidak ada yang bisa di-parse, sertakan pesan error.

**Celahnya, untuk Phase 2:**

1. **Bukan verifikasi mandiri.** Tanpa wp-cli, tidak ada pemeriksaan integritas sama sekali — padahal
   server cPanel yang terinfeksi sering justru kehilangan/tertukar komponen. Verifikasi checksum
   mandiri berarti client memegang tabel checksum resmi per versi WordPress (mis. dari
   `api.wordpress.org/core/checksums/1.0/?version=<v>&locale=<l>`) dan membandingkan sha256/md5 tiap
   file core. Itu memerlukan sumber data — dan menurut `docs/ECOSYSTEM.md:59-66`, data pihak ketiga
   adalah milik hub ("Fetching from abuse.ch / OTX / YARAify → Hub only"). Jadi **keputusan desain
   yang harus diambil manusia/lead:** apakah tabel checksum didistribusikan sebagai artefak snapshot
   hub (konsisten dengan arsitektur), atau diambil client (bertentangan dengan pembagian tugas).
2. **Tidak ada di jalur scan.** `core_verify()` hanya dipanggil dari perintah remediasi
   (`pillar/cli.py:486-495`, `remediate wordpress`), bukan dari `Scanner`. Jadi temuan "file core
   dimodifikasi" tidak pernah muncul sebagai finding.
3. **Tidak ada jalur offline.** `wp core verify-checks` memerlukan akses ke API WordPress; di server
   yang sedang diserang, itu justru jalur yang sering diblokir.

**Rekomendasi Phase 2 (tanpa kode sekarang):** tentukan dulu pemilik data checksum (hub vs client),
lalu jadikan hasilnya *finding* dengan `rule_source`/`rule_tier` yang sama seperti rule YARA, supaya
satu tabel temuan menampung keduanya.

### 6.2 Format hash LMD (`md5:HEX`)

**Yang sudah ada hari ini:** hanya tiga tipe digest, semuanya hex mentah:

- `pillar/scanner/hashes.py:39-44` — `HashLookup` menyimpan `{"sha256", "sha1", "md5"}`;
- `:52-64` — `file_hashes()` menghitung ketiganya dalam satu lintasan;
- `:66-72` — `check()` mengembalikan tipe yang cocok atau `None`;
- `pillar/intel/hub.py:795` — `sizes = {"sha256": 32, "sha1": 20, "md5": 16}` untuk bin parts;
- `pillar/intel/hub.py:804-806` — `raw[offset:offset+width].hex()`.

**Celahnya:** format signature LMD (Linux Malware Detect) **tidak** berupa hex saja. Signature LMD
memakai bentuk ber-prefix seperti `MD5:HEX`, `SHA256:HEX`, dan untuk pola konten `HEX`/`HEX|offset`,
sebagian bahkan dalam notasi regex/`HEX` dengan wildcard. Konsekuensinya:

1. **Baris LMD tidak bisa dimasukkan apa adanya.** `hub.py:804-806` membaca byte mentah selebar
   tetap, jadi hanya hex tanpa prefix yang bisa dipulihkan. Sebuah baris `md5:abc…` akan salah
   diparse.
2. **Tidak ada dukungan pola konten.** Semua yang ada adalah exact hash of the whole file
   (`hashes.py:66-72`). Signature LMD berbasis `HEX` mencari byte pattern **di dalam** file, yang
   secara semantik adalah pekerjaan YARA, bukan hash lookup.
3. **Tidak ada normalisasi prefix.** Tidak ada kode yang mengupas `md5:`/`sha256:`; grep
   `md5:|sha256:` tidak menemukan pemakai (§8.7 tidak menampilkan satu pun).

**Rekomendasi Phase 2 (tanpa kode sekarang):** (a) bila LMD dipakai, normalisasi prefix
`<ALGO>:<HEX>` di sisi **hub** saat membangun bin parts, sehingga client tetap menerima format hex
mentah yang sudah ada dan `_read_hash_bins` tidak perlu berubah (H0 §2 HC-4 mengunci format ini:
"`hashes.sha256.bin.zst`, the sha1/md5 parts and `iocs.jsonl.zst` keep their exact current format");
(b) untuk signature `HEX`/pola, konversi ke rule YARA di hub — jangan tambahkan mesin pattern-matching
kedua di client.

---

## 7. Gerbang dan lantai no-regression

### 7.1 Angka nyata (dijalankan pada audit ini)

Perintah dan output lengkap ada di §7.3. Ringkasnya:

| Perintah | Hasil |
|---|---|
| `pytest -o addopts= --ignore=tests/integration` | **924 passed, 17 skipped** (1 warning), exit 0 |
| `ruff check .` | **All checks passed!**, exit 0 |
| `mypy pillar` | **Success: no issues found in 37 source files**, exit 0 |

Ini menggantikan klaim spec (H0 §1 **C2**): "460 tes (362 unit + 98 integrasi)" sudah kedaluwarsa.
Lantai no-regression untuk fase ini dan fase berikutnya adalah **924 passed, 17 skipped**.

### 7.2 Implikasi untuk Phase 2 (task-4)

Perubahan yang diminta spec akan **menambah** tes baru tetapi tidak boleh menurunkan angka di atas.
Tiga hal yang harus dijaga menurut audit ini:

1. `BUILTIN_RULES` selalu terkompilasi (`yara_engine.py:157`, `:172`) — termasuk saat pack eksternal
   gagal total.
2. `reload()` tetap mempertahankan rule lama bila yang baru gagal (`yara_engine.py:127-140`) — ini
   sudah diuji oleh tes yang ada dan tidak boleh dilonggarkan.
3. Jalur kosong harus murah: tanpa direktori, tanpa `INDEX.json`, atau direktori kosong semuanya
   harus menghasilkan `available == True` dengan built-in saja, tanpa exception dan tanpa I/O
   berlebih. Saat ini ketiganya benar (§8.5).

### 7.3 Output mentah

```text
$ .\.venv\Scripts\python.exe -m pytest -o addopts= --ignore=tests/integration
...
tests\test_waf_rules.py ................................................ [ 89%]
.......                                                                  [ 90%]
tests\test_waf_rules_pack.py ............                                [ 91%]
tests\test_walk.py ssssss.............                                   [ 93%]
tests\test_watch_registry.py ........................                    [ 96%]
tests\test_watcher.py ..............                                     [ 97%]
tests\test_wordpress.py ...................                              [100%]

============================== warnings summary ===============================
.venv\Lib\site-packages\fastapi\testclient.py:1
  D:\project\Pillar\.venv\Lib\site-packages\fastapi\testclient.py:1: StarletteDeprecationWarning: Using `httpx` with `starlette.testclient` is deprecated; install `httpx2` instead.
    from starlette.testclient import TestClient as TestClient  # noqa

-- Docs: https://docs.pytest.org/en/stable/how-to/capture-warnings.html
============ 924 passed, 17 skipped, 1 warning in 69.58s (0:01:09) ============
```

```text
$ .\.venv\Scripts\python.exe -m ruff check .
All checks passed!
```

```text
$ .\.venv\Scripts\python.exe -m mypy pillar
Success: no issues found in 37 source files
```

---

## 8. Bukti empiris

Semua percobaan dijalankan dengan `.\.venv\Scripts\python.exe` (Python dari `.venv` repo), memakai
`tempfile.mkdtemp()` **di luar repo**, tanpa jaringan, tanpa malware nyata. Penanda: `PILLAR-TEST-MARKER`.
Skrip bukti berada di `%TEMP%\pillar-audit-proof\`, bukan di repo, sehingga tidak ada berkas uji
tambahan yang masuk ke `git status`.

### 8.1 Tabrakan flatten (defect #2)

Arsip berisi `yara-rules/sourceA/php.yar`, `yara-rules/sourceB/php.yar`, `yara-rules/sourceB/other.yar`,
diekstrak lewat `HubClient._install_yara_atomically()`:

```text
PROOF1 written count: 3
PROOF1 files on disk : ['other.yar', 'php.yar']
PROOF1 contents of php.yar: rule B_php { condition: true }
```

Tiga member dilaporkan "ditulis", **dua** file ada di disk, dan `php.yar` milik `sourceA` **hilang**
digantikan `sourceB`. Penyebab: `pillar/intel/hub.py:713` + `:721`.

### 8.2 Subfolder per-source tidak terlihat (defect #1)

Direktori dengan subfolder per-source seperti yang diminta HC-2, plus satu file top-level:

```text
PROOF2 rule_count with per-source subfolders: 2 (top-level only)
```

`rule_count = 2` = entri `pillar_builtin` + `toplevel.yar`. Tiga file di dalam `sourceA/` dan
`sourceB/` **tidak terkompilasi sama sekali**, tanpa log peringatan. Penyebab:
`pillar/scanner/yara_engine.py:158-159` (`rules_dir.glob(pattern)` non-rekursif).

### 8.3 `INDEX.json`/`NOTICE.txt` dibuang, dan flatten menahan traversal

```text
reported written: 3
actual files     : ['absolute.yar', 'gen_webshells.yar', 'passwd.yar']
INDEX.json present: False
NOTICE.txt present: False
any file outside rules_dir: ['pack.tar.zst', 'yara-rules']
```

- `yara-rules/INDEX.json` dan `yara-rules/NOTICE.txt` **tidak sampai** ke client (filter
  `hub.py:708`).
- Member `../../etc/passwd.yar` menjadi `passwd.yar` **di dalam** direktori tujuan; member
  `/abs/path/absolute.yar` menjadi `absolute.yar`. Tidak ada file yang keluar dari direktori tujuan.
  Ini efek samping `basename()` — lihat peringatan §2.3: memperbaiki flatten **wajib** disertai
  validasi path eksplisit.
- `yara-rules/.hidden.yar` di-skip (`hub.py:714-715`), dan member symlink gugur di `m.isfile()`
  (`hub.py:708`).

### 8.4 Namespace hari ini = stem file

Rule `Marker_Hit` (pencocokan string `PILLAR-TEST-MARKER`) ditaruh di `somefile.yar`, lalu
`scan_data(b"<?php // PILLAR-TEST-MARKER ?>")`:

```text
rule: Marker_Hit | namespace: somefile | tags: []
```

Namespace adalah `somefile` (stem), **bukan** sesuatu yang menyebut sumber. Untuk HC-5, bentuk
`"<source_id>/<basename>"` perlu diuji terpisah; verifikasi di §8.8 menunjukkan yara-python 4.5.4
menerima dan mengembalikan namespace bertanda `/` apa adanya.

### 8.5 Biaya/benar untuk direktori kosong dan arti `rule_count`

```text
A) rule_count with rules_dir=None      : 3
A) rule_count with existing empty dir  : 1
A) both available                      : True True
```

- Tanpa direktori → fallback `BUILTIN_RULES`, `rule_count = 3` (jumlah *rule*), sesuai
  `yara_engine.py:80-82`.
- Direktori ada tapi kosong → tidak ada fallback (`_rules` sudah terisi oleh `_compile_dir`), sehingga
  `rule_count = len({"pillar_builtin": ...}) = 1` (jumlah *file*), sesuai `yara_engine.py:173`.
  Meski angkanya berbeda, **kedua kasus tetap `available == True`** dan built-in tetap aktif — inilah
  yang penting untuk server client yang direktori rule-nya kosong.

### 8.6 Compile gagal: external variable dan `include`

```text
B) with ext-var rule -> rule_count: 2 skipped: 1
C) with include rule -> rule_count: 3 skipped: 1
```

- **B:** rule `condition: extension == "php"` gagal compile karena tidak ada external variable
  terdefinisi; engine **tidak mati** — rule valid lain tetap terkompilasi, yang gagal dihitung di
  `skipped` (`yara_engine.py:196-198`). Spec Step 2 meminta external variable dengan nilai default
  (`filepath`, `filename`, `extension`, `filetype`, `owner`) sebagai jaring pengaman; audit ini
  mencatat bahwa **belum ada satu pun** yang didefinisikan hari ini — `grep` `externals` di
  `pillar/scanner/` tidak menemukan apa pun.
- **C:** rule yang memakai `include "dep.yar"` **gagal** lewat jalur `sources=` dan di-skip.
  Penyebab: `_compile_dir()` mengirim **isi teks** via `sources=`
  (`yara_engine.py:161` → `:172`), sehingga `include` tidak punya konteks direktori untuk diresolusi.

### 8.7 Tidak ada setting feed / mode standalone

```text
=== intel dir ===
__init__.py
cache.py
hub.py
scheduler.py
```

Grep untuk `yaraify|urlhaus|malwarebazaar|otx_|feed_|standalone|mode` pada `pillar/config.py`
menghasilkan hanya:

```text
20: Mode = Literal["detect-only", "active"]
84: mode: Mode = "detect-only"
120: "PILLAR_HUB_URL is required: Pillar has no standalone feed mode, "
```

Yaitu: satu tipe `Mode` untuk **policy** (`detect-only`/`active`, bukan mode intel), satu field
`mode`, dan satu pesan error yang menegaskan ketiadaan mode standalone. Grep seluruh `pillar/**/*.py`
untuk nama feed hanya menemukan komentar/legacy: `pillar/api/app.py:733`, `pillar/api/schemas.py:49`,
`:57`, `:70`, `:383`, `pillar/intel/cache.py:18`, `:31`, `:153`, `pillar/intel/hub.py:65`, `:82-84`,
`:398`, `:403`, `:407-408`, `:411`, `:633`, dan `pillar/intel/scheduler.py:4` — **semuanya** prosa,
docstring, contoh, atau `LEGACY_FEED_NAMES`, bukan setting. Tidak ada field `yaraify_rules`.

### 8.8 Verifikasi asumsi HC-5/HC-2 untuk fase berikutnya

Dua asumsi yang menjadi dasar desain per-source diuji langsung pada yara-python **4.5.4** (versi di
`.venv`):

```text
sources=       : FAILED -> line 1: can't open include file: dep.yar
filepaths=     : COMPILED, rules: ['Dep', 'MainInc']
slash namespace round-trip: sourceA/marker | rule: MarkerSlash
```

- **`include` hanya bisa diresolusi lewat `filepaths=`**, tidak lewat `sources=`. Ini menjelaskan C6
  dari sudut pandang client, dan menjadi alasan teknis untuk beralih ke `filepaths=` saat memuat
  pack eksternal (juga diperlukan agar namespace `"<source_id>/<basename>"` bisa dipakai, HC-5).
- **Namespace bertanda `/` diterima dan dikembalikan apa adanya** (`sourceA/marker`), konsisten
  dengan HC-5. Jadi `YaraMatch.namespace` memang bisa menjadi transport `rule_source`.

Kedua temuan ini **memvalidasi** rencana task-4, dan sekaligus menjelaskan mengapa perubahan
`_compile_dir()` bukan sekadar menambahkan `rglob` (namespace dan resolusi `include` ikut berubah).

---

## 9. Kesimpulan audit — yang harus diubah di Phase 2, dan yang tidak boleh

**Harus diubah (defect):**

1. `pillar/scanner/yara_engine.py:158-159` — glob non-rekursif; subfolder per-source tidak terlihat.
2. `pillar/scanner/yara_engine.py:161` — namespace `p.stem`; tidak source-qualified, dan menimpa
   diam-diam bila dua sumber punya basename sama.
3. `pillar/intel/hub.py:713` + `:721` — flatten pada ekstraksi; tabrakan antar sumber, `INDEX.json`
   dan `NOTICE.txt` dibuang, `written` over-report.
4. Tidak ada gating tipe file di `Scanner.scan_file()` (`pillar/scanner/pipeline.py:230-235`), padahal
   spec meminta pack eksternal hanya dijalankan pada tipe relevan — dan daftar itu harus
   konfigurabel (belum ada setting-nya di `pillar/config.py:79-84`).
5. Tidak ada external variable default (`externals=`) saat kompilasi, sehingga rule yang memakainya
   gugur (§8.6).

**Tidak boleh diubah (pertahankan):**

1. `BUILTIN_RULES` selalu ikut terkompilasi (`yara_engine.py:157`, `:172`, fallback `:80-82`).
2. Bisection `_largest_compilable()` beserta penanganan konflik lintas file
   (`yara_engine.py:181-214`).
3. Fail-open `reload()` yang mempertahankan rule lama (`yara_engine.py:127-140`).
4. Ekstrak bertahap + swap atomik (`hub.py:624-674`), termasuk semua cap hostil
   (`hub.py:68-70`, `:706-716`) dan penolakan symlink (`hub.py:708`).
5. Perilaku "direktori rule kosong / `INDEX.json` tidak ada tetap bekerja" — keadaan produksi nyata
   server client (H0 §5b.2, §2.4).
6. Larangan menghadirkan kembali mode switch / `legacy` flag / feed key (AGENTS.md, H0 §1 C1).

**Yang harus diputuskan manusia/lead, bukan ditebak di sini:**

- Pemilik tabel checksum core WordPress (§6.1) — hub atau client.
- Apakah signature pola `HEX` LMD dikonversi ke YARA di hub (§6.2), dan siapa yang menormalisasi
  prefix `<ALGO>:<HEX>`.
- Isi lengkap `AGENT-2-PILLAR.md` yang tidak ditemukan (§5.3).
