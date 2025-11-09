# DDoS Layer 7 Vulnerability Scanner

Tool Python untuk melakukan scanning dan mengidentifikasi apakah suatu website atau server rentan terhadap serangan DDoS layer 7. Tool ini juga dapat mendeteksi apakah website sudah menggunakan proteksi anti-DDoS.

## Fitur

- ✅ Scanning kerentanan DDoS layer 7
- ✅ **Test kerentanan HTTP-Flood** - Menguji apakah website rentan terhadap serangan HTTP-flood
- ✅ **Stress Test (HTTP-Flood)** - Menguji ketahanan server dengan beban tinggi menggunakan HTTP-Flood method (50 request dengan 500 threads)
- ✅ Deteksi proteksi anti-DDoS (Cloudflare, AWS Shield, Akamai, Incapsula, Sucuri, dll)
- ✅ Deteksi rate limiting
- ✅ Deteksi WAF (Web Application Firewall)
- ✅ Deteksi CDN
- ✅ Analisis response time degradation
- ✅ Test concurrent request handling
- ✅ Scanning single website
- ✅ Scanning batch dari file list
- ✅ Vulnerability scoring (0-100)
- ✅ Rekomendasi keamanan
- ✅ Export hasil ke JSON

## Instalasi

1. Install dependencies:
```bash
pip install -r requirements.txt
```

## Penggunaan

### Scanning Single Website

```bash
python scan.py -u https://example.com
```

### Scanning dari List File

```bash
python scan.py -l websites.txt
```

### Menyimpan Hasil ke File

```bash
python scan.py -l websites.txt -o results.json
```

### Stress Test (Menguji Ketahanan Server)

```bash
python scan.py -u https://example.com -s
```

Stress test dengan konfigurasi default (50 request, 500 threads):
```bash
python scan.py -u https://example.com -s
```

Stress test dengan konfigurasi custom:
```bash
python scan.py -u https://example.com -s -r 100 -th 1000
```

- `-s, --stress`: Jalankan stress test
- `-r, --requests`: Jumlah request untuk stress test (default: 50)
- `-th, --threads`: Jumlah concurrent threads (default: 500)

### Opsi Tambahan

```bash
python scan.py -u https://example.com -t 15 -w 10
```

- `-t, --timeout`: Timeout untuk setiap request (default: 10 detik)
- `-w, --workers`: Jumlah worker thread untuk scanning batch (default: 5)

## Format File List

Buat file teks dengan satu URL per baris. Baris yang diawali dengan `#` akan diabaikan.

Contoh `websites.txt`:
```
example.com
https://google.com
github.com
# ini adalah komentar
```

## Output

Tool akan menampilkan:
- Status website (online/offline)
- Status code HTTP
- Server information
- Proteksi anti-DDoS yang terdeteksi
- **Hasil Test HTTP-Flood:**
  - Status kerentanan HTTP-flood
  - HTTP-flood score (0-100)
  - Response time baseline vs under load
  - Degradasi response time
  - Statistik request (successful, failed, blocked)
  - Efektivitas rate limiting
  - HTTP methods yang diizinkan
- Vulnerability score (0-100)
- Status kerentanan
- Rekomendasi keamanan

## Proteksi yang Dideteksi

- Cloudflare
- AWS Shield/WAF
- Akamai
- Incapsula
- Sucuri
- Rate Limiting
- WAF umum
- CDN

## Test HTTP-Flood

Tool ini melakukan simulasi HTTP-flood untuk menguji kerentanan website dengan:
- Mengirim 50 concurrent requests dengan 20 worker threads
- Membandingkan response time baseline vs under load
- Menguji efektivitas rate limiting
- Menguji berbagai HTTP methods (GET, POST, HEAD)
- Menganalisis degradasi performa server

**Catatan:** Test ini hanya melakukan simulasi ringan untuk tujuan scanning. Tidak melakukan serangan aktual yang dapat merusak server.

## Stress Test (HTTP-Flood)

Stress test adalah fitur untuk menguji ketahanan server dengan beban tinggi menggunakan **metode HTTP-Flood (Layer 7)**. Fitur ini akan:

- Mengirim banyak request secara concurrent (default: 50 request dengan 500 threads)
- Mengukur response time, success rate, dan failure rate
- Menganalisis distribusi status code
- Mengevaluasi ketahanan server (excellent, good, moderate, poor, very_poor)
- Menentukan status server (stable, protected, struggling, degraded, down/overload)

**Output Stress Test:**
- Total requests dan threads yang digunakan
- Statistik request (successful, failed, blocked, timeout, connection errors)
- Response time statistics (average, min, max)
- Status codes distribution
- Evaluasi ketahanan server
- Kesimpulan dan rekomendasi

**⚠️ PERINGATAN PENTING:**
- Stress test akan mengirim banyak request ke server
- Pastikan Anda memiliki izin untuk melakukan testing ini
- Jangan gunakan untuk aktivitas ilegal
- Tool akan meminta konfirmasi sebelum menjalankan stress test

## Catatan Penting

⚠️ **Tool ini hanya untuk tujuan edukasi dan security testing yang legal.**
- Pastikan Anda memiliki izin untuk melakukan scanning pada website target
- Jangan gunakan tool ini untuk aktivitas ilegal
- Test HTTP-flood hanya melakukan simulasi ringan, bukan serangan aktual
- **Stress test mengirim banyak request - gunakan hanya pada server yang Anda miliki atau dengan izin tertulis**
- Gunakan dengan bertanggung jawab

## Lisensi

Tool ini dibuat untuk tujuan edukasi dan security testing.

"# scan-ddos" 
