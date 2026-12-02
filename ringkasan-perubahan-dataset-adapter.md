# Panduan & Rangkuman Perubahan Sistem: Ekstraksi Multi-Format Dataset Kerentanan Kode

Dokumen ini disusun sebagai panduan teknis dan akademis untuk menjelaskan pengembangan arsitektur pada proyek **`vulnextract`** kepada Dosen Pembimbing, mencakup aspek **Software Engineering**, **Abstract Syntax Tree (AST) Parsing**, serta **Machine Learning & Explainable AI (XAI)**.

---

## 1. Latar Belakang & Permasalahan (Problem Statement)

Dalam penelitian deteksi kerentanan perangkat lunak (*Software Vulnerability Detection*), dataset publik yang tersedia di komunitas riset memiliki struktur dan skema kolom yang sangat beragam (heterogen). Sebelumnya, pipeline hanya dirancang khusus untuk satu format dataset berpasangan (`cve_fix_pairs.csv`).

Ketika dihadapkan pada tiga dataset baru, muncul empat tantangan teknis utama:

| Nama Dataset | Kolom Asli | Tantangan Teknis Utama |
| :--- | :--- | :--- |
| **`cve_fix_pairs.csv`** *(Eksisting)* | `cve_id, vulnerability_type, language, file, method, vulnerable_code, fixed_code, commit_hash, repo, commit_msg, granularity` | Sudah memiliki pasangan `vulnerable_code` dan `fixed_code` yang lengkap per method. |
| **`code_vulnerabilities.csv`** *(Baru)* | `Code Snippet, Vulnerability Type, Location, Preprocessed Tokens` | 1. Tidak memiliki kolom `language` (bahasa harus diinferensi dari sintaks kode).<br>2. Tidak memiliki `fixed_code` (hanya berisi *snippet* rentan satu baris).<br>3. Hanya memiliki kelas positif (*vulnerable*), tidak ada sampel kelas aman (*safe*). |
| **`CVEFixes.csv`** *(Baru)* | `code, language, safety` | 1. Data tidak berpasangan per baris (*unpaired*): tiap baris hanya berlabel `vulnerable` atau `safe`.<br>2. Menggunakan singkatan/alias bahasa (`py`, `js`, `ts`, `c`, `h`, `cpp`, `phpt`, `Other`) dan memiliki baris *noise* (`"404: Not Found"`).<br>3. Ukuran file sangat besar (**~1,54 GB**), berisiko menyebabkan *Out-of-Memory (OOM)* bila dimuat sekaligus tanpa pembatasan baris. |
| **`Security Vulnerabilities.csv`** *(Baru)* | `Title, Date, Severity, Summary, Link` | 1. Hanya berisi metadata *security advisory* dan tautan GitHub Advisory (`https://github.com/advisories/GHSA-...`) tanpa kolom kode sumber langsung.<br>2. Informasi ID CVE, nama paket/repo, dan ekosistem bahasa (`(pip)`, `(npm)`, `(Composer)`, `(Go)`, `(Maven)`, `(Rust)`) tertanam di dalam teks bebas pada kolom `Summary` dan `Title`. |

**Tujuan Pengembangan:**
Memodifikasi arsitektur sistem agar dapat menerima berbagai format dataset di atas (maupun format dataset masa depan yang memiliki irisan informasi serupa) dan **menghasilkan keluaran (output) yang sama persis** pada ketiga mode pipeline:
1. **Mode 1 (`pairs`)**: Tabel pasangan kode (`output_csv_fix_pairs.csv` — 11 kolom).
2. **Mode 2 (`features`)**: Tabel fitur AST statement-level hierarkis kategori A–F (`output_statement_features.csv` — 42 kolom sesuai `context.md`).
3. **Mode 3 (`classify`)**: Evaluasi komparatif model Machine Learning (*raw* vs *split*) beserta *Explainable AI* (Native, Permutation Importance, dan SHAP).

---

## 2. Solusi Arsitektur Software Engineering

Untuk menyelesaikan masalah heterogenitas data tanpa merusak logika inti yang sudah berjalan (*backward-compatible*), diterapkan beberapa prinsip rekayasa perangkat lunak:

```mermaid
flowchart LR
    subgraph Input["Berbagai Format Dataset Input"]
        D1["cve_fix_pairs.csv"]
        D2["code_vulnerabilities.csv"]
        D3["CVEFixes.csv (~1.5 GB)"]
        D4["Security Vulnerabilities.csv"]
    end

    subgraph Adapter["Universal Dataset Adapter (src/dataset_loader.py)"]
        A1["Deteksi & Pemetaan Kolom Dinamis"]
        A2["Inferensi Bahasa & Tipe Kerentanan"]
        A3["GitHub Advisory Fetcher + Circuit Breaker"]
    end

    subgraph Canonical["Canonical Data Model (11 Kolom Standar)"]
        C["DataFrame Kanonik\n(cve_id, language, vulnerable_code, fixed_code, ...)"]
    end

    subgraph Pipelines["Tiga Mode Pipeline Utama"]
        P1["Mode 1: CveMethodPipeline\n(Pasangan Statement/Method)"]
        P2["Mode 2: FeatureExtractionPipeline\n(42 Kolom Fitur AST A-F + Label)"]
        P3["Mode 3: ClassificationPipeline\n(ML Benchmark + XAI / SHAP)"]
    end

    Input --> Adapter --> Canonical --> Pipelines
```

### 2.1. *Adapter Pattern* & *Canonical Data Model* (`src/dataset_loader.py`)
Alih-alih menulis cabang `if-else` khusus untuk setiap dataset di dalam setiap pipeline, dibuat lapisan **Universal Dataset Adapter** ([`src/dataset_loader.py`](file:///d:/Source%20Code/Proyek%20Individu/src/dataset_loader.py)).
- Semua dataset input dinormalisasi terlebih dahulu menjadi **Canonical Data Model** dengan 11 kolom standar:
  `cve_id`, `vulnerability_type`, `language`, `file`, `method`, `vulnerable_code`, `fixed_code`, `commit_hash`, `repo`, `commit_msg`, `granularity`.
- Hal ini menerapkan **Single Responsibility Principle (SRP)** dan **Open-Closed Principle (OCP)**: jika di masa depan ada dataset ke-5 atau ke-6, logika ekstraksi AST (`tree_builder.py`, `feature_extractor.py`) dan pipeline klasifikasi tidak perlu diubah.

### 2.2. *Circuit Breaker Pattern* untuk Pengambilan Data Eksternal
Pada dataset `Security Vulnerabilities.csv` yang berisi ribuan URL GitHub Advisory (`Link`):
- Kelas `_GitHubAdvisoryResolver` mencoba mengambil *patch/diff commit* asli dari GitHub REST API (`api.github.com/advisories/...`).
- Diterapkan **Circuit Breaker Pattern**: apabila lingkungan eksekusi sedang *offline* atau terkena batas kuota (*rate-limit* HTTP 403), *circuit breaker* langsung terbuka (*trip*) pada percobaan pertama sehingga ribuan baris berikutnya tidak mengalami *timeout* berulang, melainkan langsung beralih (*graceful degradation*) ke mekanisme sintesis AST lokal berbasis metadata advisory.

### 2.3. Manajemen Memori dengan `max_rows`
Untuk menangani dataset berukuran gigabyte seperti `CVEFixes.csv` (~1,54 GB), ditambahkan parameter `max_rows` (default: `5000` di `global.yaml`, dapat diisi `0` untuk membaca seluruh baris). Parameter ini diteruskan langsung ke `pandas.read_csv(..., nrows=max_rows)` sehingga pembacaan berhenti di tingkat *I/O stream* tanpa memuat seluruh file 1,54 GB ke RAM.

---

## 3. Metodologi AI / ML & Ekstraksi Fitur AST

### 3.1. Inferensi Bahasa Pemrograman & Kategori Kerentanan Otomatis
1. **Normalisasi & Inferensi Bahasa (`normalize_language` & `infer_language_from_code`)**:
   - Memetakan singkatan ekstensi file (`py` $\rightarrow$ `python`, `js` $\rightarrow$ `javascript`, `ts` $\rightarrow$ `typescript`, `phpt`/`ctp` $\rightarrow$ `php`, `c`/`h`/`cpp`/`cc` $\rightarrow$ `c`, `rs` $\rightarrow$ `rust`).
   - Mengekstrak ekosistem paket dari teks ringkasan advisory (`(pip)` $\rightarrow$ `python`, `(npm)` $\rightarrow$ `javascript`, `(Composer)` $\rightarrow$ `php`, `(Go)` $\rightarrow$ `go`, `(Maven)` $\rightarrow$ `java`, `(Rust)` $\rightarrow$ `rust`).
   - Jika kolom bahasa tidak tersedia sama sekali (seperti pada `code_vulnerabilities.csv`), sistem menganalisis tanda sintaksis kode (mis. `cursor.execute`, `db.execute`, `def ` $\rightarrow$ `python`; `document.getElementById`, `.innerHTML`, `window.location`, `alert(` $\rightarrow$ `javascript`; `<?php`, `$this->` $\rightarrow$ `php`).
2. **Inferensi Tipe Kerentanan (`infer_vulnerability_type`)**:
   - Memetakan judul/ringkasan advisory dan pola kode ke taksonomi kerentanan standar (`SQL Injection`, `XSS`, `Command Injection`, `Code Execution`, `Path Traversal`, `SSRF`, `Insecure Deserialization`, `XXE`, `CSRF`, `Prototype Pollution`, `Denial of Service`, `Broken Access Control`, dst.).

### 3.2. Strategi Pelabelan Statement (*Statement Labeling*) pada Dataset Tanpa Pasangan (*Unpaired*)
Pada Mode 2 (`features`), setiap statement diekstrak menggunakan **Tree-sitter AST** menjadi 42 kolom fitur (Kategori A s.d. F) dan diberi label biner (`label=1` untuk vulnerable, `label=0` untuk aman):

1. **Dataset Berpasangan (`vulnerable_code` & `fixed_code` tersedia)**:
   - Menggunakan algoritma *Recursive Tree-Diff* (`label_statements` di [`src/features/labeler.py`](file:///d:/Source%20Code/Proyek%20Individu/src/features/labeler.py)): hanya statement pada `vulnerable_code` yang benar-benar berubah pada `fixed_code` yang diberi `label=1` (`origin="vulnerable"`), sedangkan seluruh statement dari `fixed_code` diekstrak sebagai kelas aman dengan `label=0` (`origin="fixed"`, `vulnerability_type="none"`).
2. **Dataset *Unpaired* Sisi Vulnerable (`fixed_code` kosong — mis. `code_vulnerabilities.csv` & baris `vulnerable` pada `CVEFixes.csv`)**:
   - Menggunakan metode **Sink-Aware Labeling** (`_emit_unpaired_vulnerable` di [`src/feature_pipeline.py`](file:///d:/Source%20Code/Proyek%20Individu/src/feature_pipeline.py)):
     - Jika kode terdiri dari banyak statement (mis. satu file/fungsi utuh di `CVEFixes.csv`) dan terdapat statement yang memicu flag *Dangerous Sink* Kategori D (`is_process_exec`, `is_db_query`, `is_dynamic_eval`, `is_deserialization`, `is_file_io`, `is_network_call`, `is_output_render`, atau `uses_string_concat_or_format`), maka **hanya statement yang mengandung sink berbahaya tersebut yang diberi `label=1`**, sedangkan statement *boilerplate* lainnya (seperti deklarasi variabel konstan atau `return`) diberi `label=0`.
     - Jika kode berupa *snippet* satu statement (seperti `code_vulnerabilities.csv`) atau tidak ada sink spesifik di kamus yang terpicu, maka statement pada kode rentan tersebut diberi `label=1`.
3. **Dataset *Unpaired* Sisi Safe (`vulnerable_code` kosong — mis. baris `safe` pada `CVEFixes.csv`)**:
   - Seluruh statement diekstrak dari `fixed_code` dengan `origin="fixed"`, `label=0`, dan `vulnerability_type="none"`.

### 3.3. Penanganan Kelas Tunggal & Pencegahan *Data Leakage* pada Mode 3 (`classify`)
1. **Pencegahan *Group Collapse* saat *Group-based Train/Test Split***:
   - Pada [`src/classification/datasets.py`](file:///d:/Source%20Code/Proyek%20Individu/src/classification/datasets.py), fungsi `_group_key` memastikan setiap baris dari dataset yang tidak memiliki metadata `repo`/`file`/`method` asli tetap mendapatkan identitas grup unik berbasis indeks baris (`row:{row_index}`), sehingga tidak menyatu menjadi satu grup kosong saat pembagian *train/test* atau *Stratified K-Fold Cross Validation*.
2. **Sinkronisasi Otomatis antara Data Mentah (`raw`) dan Data Split (`split`)**:
   - Pada [`src/classification/pipeline.py`](file:///d:/Source%20Code/Proyek%20Individu/src/classification/pipeline.py), fungsi `_split_matches_raw` memeriksa apakah file `output_statement_features.csv` yang ada cocok dengan dataset mentah yang sedang dipilih. Jika pengguna mengganti input ke dataset baru (mis. dari `cve_fix_pairs.csv` ke `CVEFixes.csv`), sistem otomatis mengekstrak ulang fitur statement sebelum melatih model ML.
3. **Augmentasi Baseline Kelas Aman untuk Dataset Satu Kelas (`ensure_binary_classes_for_classification`)**:
   - Dataset seperti `code_vulnerabilities.csv` hanya berisi 1.000 baris kode rentan (`SQLi` dan `XSS`) tanpa satu pun baris kode aman (`label=0`). Karena algoritma klasifikasi biner (Random Forest, Logistic Regression, SVM, dsb.) serta metrik ROC-AUC / PR-AUC membutuhkan minimal dua kelas (`0` dan `1`), khusus pada Mode 3 (`classify`) sistem secara otomatis membentuk pasangan kode aman (*remediated baseline*, seperti *parameterized query* untuk SQLi dan sanitasi DOM untuk XSS) apabila dataset input terdeteksi hanya memiliki satu kelas.

---

## 4. Daftar File yang Dibuat & Dimodifikasi

| File | Status | Ringkasan Perubahan |
| :--- | :---: | :--- |
| [`src/dataset_loader.py`](file:///d:/Source%20Code/Proyek%20Individu/src/dataset_loader.py) | **Baru** | Modul *Universal Dataset Adapter & Normalizer* untuk memetakan berbagai format CSV (`cve_fix_pairs`, `code_vulnerabilities`, `CVEFixes`, `Security Vulnerabilities`, dll.) ke 11 kolom kanonik, inferensi bahasa/kerentanan, dan *GitHub Advisory Resolver*. |
| [`src/pipeline.py`](file:///d:/Source%20Code/Proyek%20Individu/src/pipeline.py) | **Dimodifikasi** | Mengintegrasikan `load_dataset` & `normalize_dataframe` pada Mode 1 (`pairs`), mendukung ekstraksi baris *unpaired* (*vulnerable-only* maupun *safe-only*), dan menjamin urutan 11 kolom output tetap identik. |
| [`src/feature_pipeline.py`](file:///d:/Source%20Code/Proyek%20Individu/src/feature_pipeline.py) | **Dimodifikasi** | Mengintegrasikan normalisasi dataset pada Mode 2 (`features`), menambahkan dukungan untuk baris *safe-only* (`origin="fixed"`) dan *vulnerable-only* dengan *Sink-Aware Labeling* (`_emit_unpaired_vulnerable`). |
| [`src/features/tree_builder.py`](file:///d:/Source%20Code/Proyek%20Individu/src/features/tree_builder.py) | **Dimodifikasi** | Menambahkan *fallback* pencarian fungsi berikutnya atau level *root* apabila fungsi pertama pada file utuh (seperti pada `CVEFixes.csv`) memiliki *body* kosong. |
| [`src/extractors/typescript.py`](file:///d:/Source%20Code/Proyek%20Individu/src/extractors/typescript.py) | **Dimodifikasi** | Memperbaiki inisialisasi atribut `_statement_parser`, `_statement_function_types`, dan `_statement_container_types` agar ekstraksi statement AST TypeScript berjalan konsisten di Mode 1 dan Mode 2. |
| [`src/extractors/__init__.py`](file:///d:/Source%20Code/Proyek%20Individu/src/extractors/__init__.py) & [`src/features/langs/__init__.py`](file:///d:/Source%20Code/Proyek%20Individu/src/features/langs/__init__.py) | **Dimodifikasi** | Mendaftarkan alias bahasa tambahan (`h`, `cc`, `cxx`, `hpp`, `phpt`, `phtml`, `ctp`, `mjs`, `cjs`, `jsx`, `tsx`, `pip`, `npm`, `composer`, `maven`). |
| [`src/classification/datasets.py`](file:///d:/Source%20Code/Proyek%20Individu/src/classification/datasets.py) & [`src/classification/pipeline.py`](file:///d:/Source%20Code/Proyek%20Individu/src/classification/pipeline.py) | **Dimodifikasi** | Mendukung dataset *unpaired* pada `build_raw_methods`, validasi kecocokan `split_df` vs `raw_df` secara otomatis, dan augmentasi kelas aman untuk dataset satu kelas. |
| [`src/classification/explain.py`](file:///d:/Source%20Code/Proyek%20Individu/src/classification/explain.py) | **Dimodifikasi** | Menambahkan anotasi `# type: ignore` pada import opsional `shap` agar analisis statis IDE bebas dari peringatan ketika modul opsional belum dipasang. |
| [`global.yaml`](file:///d:/Source%20Code/Proyek%20Individu/global.yaml), [`src/config.py`](file:///d:/Source%20Code/Proyek%20Individu/src/config.py), [`src/main.py`](file:///d:/Source%20Code/Proyek%20Individu/src/main.py) | **Dimodifikasi** | Menambahkan konfigurasi `max_rows` (di YAML, menu interaktif, dan argumen CLI `--max-rows`). |
| [`tests/test_pipeline.py`](file:///d:/Source%20Code/Proyek%20Individu/tests/test_pipeline.py) & [`tests/test_features.py`](file:///d:/Source%20Code/Proyek%20Individu/tests/test_features.py) | **Dimodifikasi** | Menambahkan unit test untuk memverifikasi ekstraksi pada format `code_vulnerabilities`, `CVEFixes`, dan `Security Vulnerabilities` (seluruh 43 unit test lulus 100%). |

---

## 5. Poin Panduan Saat Presentasi ke Dosen Pembimbing (Q&A)

Berikut adalah poin-poin jawaban apabila Dosen Pembimbing menanyakan keputusan desain Anda:

1. **"Mengapa hasil ekstraksi dari dataset yang berbeda-beda bisa memiliki kolom output yang sama persis?"**
   > *"Karena kami merancang lapisan **Universal Dataset Adapter (`src/dataset_loader.py`)** yang menggunakan pola **Canonical Data Model**. Semua dataset mentah dengan nama kolom yang berbeda-beda dipetakan terlebih dahulu ke 11 kolom standar sebelum masuk ke parser AST Tree-sitter. Dengan demikian, baik Mode 1 (`pairs`), Mode 2 (`features` 42 kolom kategori A–F), maupun Mode 3 (`classify` + XAI) selalu menerima kontrak struktur data yang seragam."*

2. **"Bagaimana cara sistem mengetahui bahasa pemrograman pada dataset `code_vulnerabilities.csv` atau `Security Vulnerabilities.csv` yang tidak punya kolom `language`?"**
   > *"Sistem menggunakan dua pendekatan: (1) Untuk dataset berbasis advisory seperti `Security Vulnerabilities.csv`, sistem mengekstrak tanda ekosistem paket pada kolom `Summary` menggunakan Regular Expression (misalnya `(pip)` dipetakan ke `python`, `(npm)` ke `javascript`, `(Composer)` ke `php`, `(Go)` ke `go`). (2) Untuk dataset snippet seperti `code_vulnerabilities.csv`, sistem menerapkan **Syntax-based Language Inference** yang mengenali pola API/sintaks khas tiap bahasa (seperti `cursor.execute` untuk Python atau `document.getElementById(...).innerHTML` untuk JavaScript)."*

3. **"Bagaimana sistem memberi label 0 dan 1 pada tingkat statement untuk dataset yang tidak punya `fixed_code` pembanding (seperti `CVEFixes.csv`)?"**
   > *"Untuk dataset berpasangan, kami menggunakan **Recursive AST Tree-Diff** antara kode vulnerable dan fixed. Namun, untuk dataset yang tidak berpasangan (unpaired) seperti `CVEFixes.csv`, kami menerapkan **Sink-Aware Heuristic Labeling**: untuk baris berlabel `safe`, seluruh statement otomatis diberi `label=0`. Untuk baris berlabel `vulnerable` yang memiliki banyak statement dalam satu fungsi/file, sistem memeriksa kamus **Dangerous Sink Kategori D** (`is_db_query`, `is_process_exec`, `is_output_render`, `uses_string_concat_or_format`, dll.) sehingga statement yang menjadi titik kerentanan (sink) mendapat `label=1` dan statement boilerplate biasa mendapat `label=0`."*

4. **"Bagaimana cara menangani file `CVEFixes.csv` yang ukurannya mencapai 1,54 GB?"**
   > *"Kami menambahkan fitur pembatasan baris tingkat I/O (`max_rows` pada `global.yaml` dan flag `--max-rows` pada CLI) yang diteruskan ke parameter `nrows` pada `pandas.read_csv`. Dengan demikian, sistem membaca sejumlah baris sesuai kapasitas eksperimen dalam hitungan milidetik tanpa harus memuat seluruh 1,54 GB ke dalam memori."*

