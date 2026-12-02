# vulnextract

Tool untuk mengekstrak fitur pada tingkat statement dari dataset kerentanan kode dan menyimpannya sebagai CSV untuk riset deteksi kerentanan.
## Prasyarat

- Python 3.10+
- pip

## Instalasi

Dari root repo:

```bash
python -m venv .venv
```

Aktifkan virtual environment:

```powershell
.venv\Scripts\Activate.ps1
```
## Dataset yang didukung 
1. https://www.kaggle.com/datasets/ziya07/code-vulnerabilities-dataset
2. https://www.kaggle.com/datasets/hasaber8/cve-fix-pairs
3. https://huggingface.co/datasets/hitoshura25/cvefixes/viewer/default/train?row=9

Install dependency:

```bash
pip install -r requirements.txt
```

## Menjalankan ekstraksi features

Menu interaktif:

```bash
python src/main.py
```

Menu hanya menyediakan ekstraksi statement features dan keluar.

CLI:

```bash
python src/main.py -m features
python src/main.py -m features -i data/input/code_vulnerabilities.csv
python src/main.py -m features -i data/input/CVEFixes.csv --max-rows 5000
python src/main.py -m features -i "data/input/Security Vulnerabilities.csv"
python src/main.py -m features -i "data/input/Security Vulnerabilities.csv" --allow-synthetic
```

Opsi yang tersedia:

| Opsi | Deskripsi | Default |
|---|---|---|
| `-i`, `--input` | Path atau URL file input | `input_file` di `global.yaml` |
| `-m`, `--mode` | Mode ekstraksi (satu-satunya nilai: `features`) | `features` |
| `--max-rows` | Batas baris input (`0` = tanpa batas) | `max_rows` di `global.yaml` |
| `--allow-synthetic` | Aktifkan fallback kode AST sintetis untuk advisory tanpa diff commit | `allow_synthetic_fallback` di `global.yaml` (default `false`) |
| `-v`, `--verbose` | Aktifkan log debug | `verbose` di `global.yaml` |

Mode `features` selalu menambahkan hasil ke `data/output/output_statement_features.csv`; CLI tidak menerima opsi output per dataset. Writer menyamakan urutan kolom berdasarkan nama, tidak menulis header berulang, dan menolak schema yang berbeda sebelum mengubah arsip.

## Format input

Pipeline menggunakan adapter/normalizer di [src/dataset_loader.py](src/dataset_loader.py) untuk mendukung beberapa bentuk dataset:

1. **Dataset berpasangan** seperti `data/input/cve_fix_pairs.csv` dan HuggingFace CVEFixes dengan `vulnerable_code` dan `fixed_code` atau aliasnya. Adapter CVEFixes mengenali `repo_url`, `file_paths`, `hash`, `cwe_id`, dan `cwe_name`. Bila `diff_with_context` tersedia, perubahan dipecah per file; jika tidak, daftar path disimpan sebagai satu nilai skalar dipisah `;`.
2. **Dataset snippet tunggal** seperti `Code Snippet`, `Vulnerability Type`, `Location`, dan `Preprocessed Tokens`.
3. **Dataset berlabel safety** seperti `code`, `language`, dan `safety` (`vulnerable` / `safe`).
4. **Dataset advisory/link GitHub** dengan kolom seperti `Title`, `Date`, `Severity`, `Summary`, dan `Link`.

Mode feature extraction memproses Go, Python, JavaScript, TypeScript, dan PHP. Bahasa lain dilewati.

`vulnerability_type` memetakan CWE melalui tabel bersama; CWE numerik yang belum ada di tabel tetap ditulis `CWE-nnn`. `statement_id` diawali CVE, delapan karakter hash commit (atau `nohash00`), dan fingerprint namespace dataset agar indeks baris yang berulang tidak menyebabkan benturan ID lintas sumber.

## Output

File `output_statement_features.csv` saat ini memiliki **49 kolom skalar**. Satu baris merepresentasikan satu node statement yang berhasil diekstrak; statement compound dan child-nya ditautkan melalui `parent_statement_id`. Kolom turunan yang bersifat boolean ditulis `True`/`False`; kolom relasi yang tidak punya parent dan statement tanpa call diserialisasi sebagai string kosong. Tidak ada array/list pada skema.

### Kamus kolom output

| Kelompok | Kolom | Arti dan cara baca |
|---|---|---|
| Traceability | `cve_id` | ID CVE/advisory dari input atau hasil normalisasi. |
| Traceability | `vulnerability_type` | Jenis kerentanan/CWE ternormalisasi. Nilai label 0 adalah `none`; label 1 memakai jenis input, `CWE-nnn`, atau `unknown` bila sumber tidak memberi jenis. |
| Traceability | `commit_hash` | Hash commit yang dipetakan dari kolom hash input. Tidak selalu tersedia pada sumber. |
| Traceability | `repo` | Nama/path repository hasil normalisasi dari input. |
| Traceability | `repo_name` | Saat ini salinan dari `repo`. |
| Origin dan label | `origin` | Sisi sumber statement: `vulnerable`, `fixed`, atau `unchanged`. |
| Origin dan label | `label` | Kelas biner. Pada pasangan vulnerable/fixed, label vulnerable berasal dari diff statement; sisi fixed dan unchanged bernilai 0. Labeler membandingkan struktur/teks statement, bukan ground truth eksternal. |
| Identitas AST | `statement_id` | ID deterministik yang menggabungkan identitas CVE/hash/dataset/lokasi dan counter AST. Harus unik dalam satu output. |
| Identitas AST | `parent_statement_id` | ID parent langsung; kosong untuk statement top-level. |
| Identitas AST | `nesting_depth` | Kedalaman statement, top-level bernilai 0. |
| Taksonomi AST | `statement_type` | Kategori umum hasil pemetaan node parser, misalnya `assign`, `call_expr`, `if`, `return`, `switch_case`, `catch`, `global_decl`, atau `echo`. Lihat [tabel mapping AST](docs/statement-type-mapping.md). |
| Taksonomi AST | `parent_block_type` | Konteks blok statement, misalnya `function_body`, `if_true_branch`, `loop_body`, atau `exception_handler`. |
| Lokasi | `file_path` | Path file yang diberikan sumber atau diekstrak dari diff. Pada sumber yang hanya memberi potongan, path tidak menjamin kode berasal dari file utuh. |
| Lokasi | `function_name` | Nama fungsi dari ancestor AST bila parser menemukannya; untuk kode top-level memakai `<top_level>`, dan fragmen dapat memakai nama fallback. |
| Lokasi | `function_name_source` | Asal nama: `ast`, `metadata`, `top_level`, atau `snippet`. Metadata sumber hanya bermakna bila lolos validasi terhadap fungsi pembungkus. |
| Lokasi | `language` | Bahasa sumber/file yang dipilih loader: Go, Python, JavaScript, TypeScript, atau PHP. |
| Lokasi | `segment_language` | Bahasa segmen yang dipakai ekstraktor. Pada implementasi sekarang nilainya disalin dari `language`; pemisahan otomatis segmen campuran belum tersedia. |
| Kualitas ekstraksi | `parse_status` | `ok` atau `failed` menurut error pada parse tree. Jika `failed`, flag sink tidak dihitung; baris struktural yang masih dapat dibaca parser tetap dapat muncul. |
| Kualitas ekstraksi | `line_numbering` | Penanda `file` atau `snippet`. Dataset berbasis hunk biasanya bernomor relatif terhadap potongan, bukan nomor baris asli repository. |
| Lokasi | `line_start` | Baris awal node AST menurut source yang diparse. |
| Lokasi | `line_end` | Baris akhir node AST menurut source yang diparse (inklusif). Untuk hunk, koordinat dapat relatif pada snippet. |
| Ukuran statement | `num_source_lines` | `line_end - line_start + 1`. |
| Teks | `raw_text` | Potongan teks AST untuk statement; digunakan untuk inspeksi dan turunan fitur. |
| Teks | `text_hash` | SHA-256 dari UTF-8 `raw_text`; identik untuk teks statement yang sama. |
| Teks | `duplicate_group_id` | Fingerprint pengelompokan berdasarkan CVE, commit, file, dan hash teks. Bukan bukti bahwa dua baris berada pada posisi AST yang sama. |
| Ukuran teks | `token_count` | Jumlah leaf token pada node AST. |
| Ukuran teks | `char_length` | Banyak karakter pada `raw_text`. |
| Call | `num_calls` | Jumlah node call yang ditemukan dalam lingkup statement lokal. |
| Call | `top_level_call_name` | Nama callee representatif paling luar; kosong bila tidak ditemukan. Ini string tunggal, bukan daftar semua call. |
| Call | `call_target_kind` | `stdlib`, `third_party`, `user_defined`, `unknown`, atau `none`. `unknown` berarti konteks potongan tidak cukup untuk klasifikasi yakin. |
| Sink D | `is_process_exec` | Heuristik AST untuk pemanggilan eksekusi proses/perintah OS (mis. `exec.Command`, subprocess, `child_process`, atau fungsi PHP terkait). |
| Sink D | `is_db_query` | Heuristik AST untuk query database, termasuk pola driver/ORM yang ada pada kamus bahasa. |
| Sink D | `is_dynamic_eval` | Heuristik untuk evaluasi/eksekusi kode dinamis seperti `eval`; berbeda dari include/require. |
| Sink D | `is_deserialization` | Heuristik untuk pemanggilan deserializer yang dikenal. |
| Sink D | `is_file_io` | Heuristik operasi file; PHP include/require juga ditandai di sini. |
| Sink D | `is_dynamic_include` | PHP include/require yang argumennya mengandung variabel. Path literal tidak dianggap dinamis. |
| Sink D | `is_network_call` | Heuristik operasi jaringan. PHP `file_get_contents` ditandai network bila argumennya tampak URL. |
| Sink D | `is_output_render` | Heuristik output ke response/DOM, seperti echo yang belum dikenali sebagai escaped atau assignment `.innerHTML`. |
| Sink D | `uses_string_concat_or_format` | Indikasi operator/string-formatting yang dikenali di AST lokal; bukan analisis tipe atau aliran data. |
| Ukuran variabel | `num_variables_defined` | Jumlah identifier yang dikenali sebagai definisi/LHS oleh adapter bahasa. |
| Ukuran variabel | `num_variables_used` | Jumlah identifier yang dikenali sebagai referensi, setelah mengecualikan definisi dan target call tertentu. |
| Ukuran ekspresi | `uses_only_literals` | Boolean terbatas: true bila statement termasuk tipe ekspresi yang didukung, tidak memakai variabel yang terhitung, dan memiliki call/assign/literal. Bukan sinonim universal `num_variables_used == 0`; statement tanpa ekspresi serta compound diberi false. Konstanta simbolik bisa dihitung berbeda antar bahasa. |
| Guard dan sanitasi | `guard_count` | Jumlah ancestor statement bertipe `if`; ini tidak membuktikan kondisinya melakukan validasi keamanan. |
| Guard dan sanitasi | `inside_error_handler` | Heuristik konteks exception handler; Go juga memakai pola `if err != nil` sebagai pendekatan. |
| Guard dan sanitasi | `is_error_handling_statement` | Menandai statement langsung dalam catch/except atau cabang error Go yang dikenali. |
| Guard dan sanitasi | `sanitization_call_detected` | Heuristik apakah sanitizer yang dikenal muncul pada statement/ancestor; tidak menjamin sanitizer diterapkan ke nilai yang mencapai sink. |
| Struktur | `is_compound` | True untuk tipe yang terdaftar sebagai compound di extractor, bukan semata-mata karena node kebetulan memiliki child AST. |
| Struktur | `num_direct_children` | Jumlah baris output yang memiliki statement ini sebagai parent langsung. Parser gagal atau hunk terpotong dapat membuat body tidak lengkap. |
| Struktur | `cyclomatic_contribution` | 1 untuk `if`, loop, `switch_case`, dan `catch`; 0 untuk node `switch` dan tipe lain. Go `select` tidak membuat baris terpisah untuk kepala komunikasi case. |

Flag kategori D dan sebagian kategori E adalah **heuristik berbasis AST dan kamus**, bukan analisis taint atau bukti bahwa input pengguna mencapai sink. Kamus saat ini belum lengkap; false negative/positive masih harus diaudit per dataset sebelum fitur dipakai untuk kesimpulan atau pelatihan model. Dataset hasil ekstraksi terakhir memiliki banyak baris `parse_status=failed` dan hasil audit menemukan kandidat false negative; untuk sementara, hasil tersebut harus dianggap **ditahan untuk validasi dosen**, bukan dataset final tervalidasi.

Kolom `origin` membedakan sisi sumber statement:

Pemetaan statement mencakup PHP `global_decl` dan `unset`, Go `receive` untuk receive statement mandiri (kepala `select case <-x:` tetap bagian dari case, bukan baris), serta Python `decorated_def` yang menyertakan baris decorator. `future_import_statement` Python memakai tipe `import`. Node bernama tak dikenal pada posisi statement dilewati, dihitung per bahasa dan jenis node, serta dilaporkan di ringkasan akhir.

Tabel AST ke `statement_type` ada di [docs/statement-type-mapping.md](docs/statement-type-mapping.md). Hasil juga membawa `function_name_source`, `segment_language`, `parse_status`, `line_numbering`, `text_hash`, dan `duplicate_group_id` untuk audit/traceability. Potongan input yang tidak menyediakan konteks file ditandai `line_numbering=snippet`.

Flag PHP `is_dynamic_include` menandai `include`/`require` secara terpisah dari `is_dynamic_eval`; keduanya juga dihitung sebagai `is_file_io`.

| `origin` | Sumber | Label | `vulnerability_type` |
|---|---|---:|---|
| `vulnerable` | `vulnerable_code` | Hasil diff/aturan labeling | `none` untuk label `0`; jenis asli input untuk label `1` (`unknown` bila kosong) |
| `fixed` | `fixed_code` | `0` | `none` |
| `unchanged` | Kode vulnerable dan fixed yang sama | `0` | `none` |

Rincian skema fitur tersedia di [context.md](context.md).

Kolom `call_target_kind` dan deteksi concatenation adalah heuristik syntax-level: import/alias serta fungsi yang didefinisikan di sumber yang sedang diparse dipakai bila terlihat, tanpa indeks simbol lintas repo atau analisis tipe. `cyclomatic_contribution` bernilai 1 untuk `if`, loop, `switch_case`, dan `catch`; node `switch` sendiri bernilai 0 di semua bahasa. Kepala komunikasi Go `select` tetap bagian dari case, bukan baris statement terpisah.

## Konfigurasi

Path input/output, batas baris, dan logging dapat diatur di [global.yaml](global.yaml). Jika file tersebut tidak ada, nilai bawaan tersedia di [src/config.py](src/config.py).
Mode features menyaring ekstensi per bahasa dan path minified/vendor melalui `feature_file_filters`; jumlah file yang dilewati dicetak di ringkasan.

## Menjalankan test

```bash
python -m pytest -q
```

Test juga mencakup modul pipeline internal lain yang tidak diekspos sebagai mode aplikasi.
