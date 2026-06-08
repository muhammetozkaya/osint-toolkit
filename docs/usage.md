# OSINT Toolkit Kullanım Kılavuzu

Bu belge, **OSINT Toolkit** aracının kurulumu, yapılandırılması ve kullanımı hakkında detaylı rehberlik sunmaktadır.

---

## 🛠️ Kurulum

Aracın çalışması için Python 3.8+ sürümü yüklü olmalıdır.

1. **Bağımlılıkları Yükleme**:
   Gerekli olan harici kütüphaneleri `requirements.txt` dosyasından yükleyin:
   ```bash
   pip install -r requirements.txt
   ```

---

## 🚀 Kullanım Yöntemleri

Araç iki farklı modda çalışabilir: **İnteraktif Terminal Arayüzü** ve **CLI (Komut Satırı) Modu**.

### 1. İnteraktif Terminal Arayüzü

Eğer hiçbir parametre girmeden aracı çalıştırırsanız, `rich` kütüphanesi ile zenginleştirilmiş interaktif menüye yönlendirilirsiniz:
```bash
python src/osint.py
```

**Menü Seçenekleri:**
- **Domain Reconnaissance**: Girdiğiniz domain hakkında DNS, WHOIS, SSL sertifika detayları, passive/active subdomain listeleri ve kullanılan sunucu teknolojilerini sorgular.
- **IP Reconnaissance**: IP adresi veya hostname'in coğrafi konumu, internet servis sağlayıcısı (ISP), ASN numarası, açık port taraması ve servis banner bilgilerini (Shodan benzeri) getirir.
- **E-posta Reconnaissance**: E-postanın biçimini denetler, MX kayıtlarını sorgular, tek kullanımlık (disposable) geçici e-posta olup olmadığını kontrol eder ve isteğe bağlı olarak veri ihlallerini tarar.
- **Tam Keşif Modu**: Tek seferde Domain, IP ve E-posta hedeflerinin hepsini paralel veya sıralı olarak analiz etmenizi sağlar.
- **Ayarlar**: HaveIBeenPwned API anahtarını tanımlamanızı veya temizlemenizi sağlar.

---

### 2. CLI (Komut Satırı) Modu

Otomasyon, script entegrasyonu ve hızlı taramalar için parametreler aracılığıyla CLI modunu kullanabilirsiniz.

#### Temel Parametreler:
- `-d`, `--domain`: Araştırılacak hedef domain.
- `-i`, `--ip`: Araştırılacak hedef IP adresi veya çözümlenebilir sunucu adı.
- `-e`, `--email`: Araştırılacak hedef e-posta adresi.
- `-o`, `--output`: Rapor dosyasının kaydedileceği yol ve isim (örn: `reports/hedef_analiz`). Belirtilmezse varsayılan isimle `reports/` dizinine kaydedilir.
- `--hibp-key`: HaveIBeenPwned API anahtarı (Alternatif olarak `HIBP_API_KEY` çevre değişkeni olarak tanımlanabilir).
- `--no-report`: Rapor üretilmesini engeller, sonuçlar sadece terminale basılır.

#### CLI Örnekleri:

* **Sadece Domain Recon Çalıştırma**:
  ```bash
  python src/osint.py --domain example.com
  ```

* **IP Coğrafi Konum ve Port Taraması**:
  ```bash
  python src/osint.py --ip 93.184.216.34 -o reports/custom_ip_report
  ```

* **E-posta Veri Sızıntısı Kontrolü (API Anahtarlı)**:
  ```bash
  python src/osint.py --email test@example.com --hibp-key SIZIN_API_KEYINIZ
  ```

* **Tüm Modülleri Tek Seferde Çalıştırma**:
  ```bash
  python src/osint.py -d example.com -i 93.184.216.34 -e test@example.com
  ```

---

## 🔑 HaveIBeenPwned API Anahtarı Yapılandırması

Veri ihlali (Breach) tespiti HaveIBeenPwned API'sine bağlıdır. Bu özellik ücretli bir API anahtarı gerektirmektedir.

**API Anahtarını Araca Tanıtmanın 3 Yolu Vardır:**
1. **Çevre Değişkeni (Önerilen)**:
   İşletim sisteminizde `HIBP_API_KEY` adında bir değişken tanımlayın.
   - **Windows PowerShell**:
     ```powershell
     $env:HIBP_API_KEY="api_keyiniz_buraya"
     ```
   - **Linux/macOS**:
     ```bash
     export HIBP_API_KEY="api_keyiniz_buraya"
     ```
2. **CLI Parametresi**:
   Her çalıştırmada `--hibp-key your_key` bayrağını kullanın.
3. **İnteraktif Menü**:
   `Ayarlar` menüsüne giderek anahtarı girin. Bu anahtar sadece program açık olduğu sürece bellekte tutulur.

---

## 📊 Rapor Formatları

Her başarılı taramadan sonra (CLI modunda `--no-report` kullanılmadığı sürece) iki tip rapor üretilir:

1. **JSON Raporu (`.json`)**: Makineler tarafından okunabilir, başka araçlara girdi olarak verilebilir temiz veri yapısı.
2. **HTML Raporu (`.html`)**: Web tarayıcınızda açabileceğiniz, modern tasarımıyla göz kamaştıran interaktif dashboard. HSL renk paleti, modern koyu tema, responsive tablolar ve JSON kopyalama butonu içerir.
