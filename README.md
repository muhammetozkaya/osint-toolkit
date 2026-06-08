# 🔍 OSINT Toolkit

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.8+-blue?style=for-the-badge&logo=python&logoColor=white" alt="Python Version" />
  <img src="https://img.shields.io/badge/Rich-UI-cyan?style=for-the-badge&logo=python&logoColor=white" alt="Rich UI" />
  <img src="https://img.shields.io/badge/License-MIT-green?style=for-the-badge" alt="License" />
  <img src="https://img.shields.io/badge/Author-Muhammet%20Özkaya-orange?style=for-the-badge&logo=github" alt="Author" />
</p>

---

## 📖 Genel Bakış

**OSINT Toolkit**, siber güvenlik uzmanları, sızma testi mühendisleri ve siber istihbarat analistleri için hedefler (domain, IP, e-posta) hakkında hızlı, otomatik ve kapsamlı bilgi toplamak (reconnaissance) üzere geliştirilmiş profesyonel bir siber istihbarat aracıdır. 

Modüler mimarisi sayesinde hem **interaktif bir terminal arayüzü** sunar hem de komut satırı parametreleri aracılığıyla **otomasyon (DevSecOps/SOC) süreçlerine** entegre edilebilir. Tüm bulguları görsel olarak göz kamaştıran modern bir **HTML Dashboard** ve entegrasyon dostu **JSON** raporları halinde kaydeder.

---

## 🛠️ Sistem Mimarisi & Çalışma Akışı

Aşağıdaki şemada aracın modüller arası veri akışı ve raporlama mekanizması gösterilmiştir:

```mermaid
graph TD
    %% CLI/UI Entegrasyonu
    Main[src/osint.py <br> CLI & İnteraktif Menü]
    
    %% Keşif Modülleri
    Sub1[src/domain_recon.py <br> Domain Analizi]
    Sub2[src/ip_recon.py <br> IP & Port Analizi]
    Sub3[src/email_recon.py <br> E-posta Güvenlik Analizi]
    
    %% Raporlama Modülü
    Rep[src/reporter.py <br> Rapor Motoru]
    
    %% Çıktılar
    Out1[(reports/report.json <br> Ham Veri)]
    Out2[reports/report.html <br> Modern Dashboard]
    
    %% Bağlantılar
    Main -->|Sorgu Hedefi| Sub1
    Main -->|Sorgu Hedefi| Sub2
    Main -->|Sorgu Hedefi| Sub3
    
    Sub1 -->|Bulgular| Rep
    Sub2 -->|Bulgular| Rep
    Sub3 -->|Bulgular| Rep
    
    Rep --> Out1
    Rep --> Out2
    
    %% Renklendirmeler
    classDef main fill:#0d1b2a,stroke:#00b4d8,stroke-width:2px,color:#fff;
    classDef module fill:#1b263b,stroke:#415a77,stroke-width:1px,color:#e0e1dd;
    classDef report fill:#0a0f1d,stroke:#06b6d4,stroke-width:2px,color:#fff;
    classDef output fill:#10b981,stroke:#059669,stroke-width:1px,color:#fff;
    
    class Main main;
    class Sub1,Sub2,Sub3 module;
    class Rep report;
    class Out1,Out2 output;
```

---

## ✨ Özellikler ve Modüller

### 🌐 1. Domain Keşfi (Domain Recon)
Hedef alan adı hakkında pasif ve aktif tüm ağaç yapısını çıkarır:
* 🗄️ **WHOIS Bilgileri:** Tescil firması, kayıt/güncelleme/bitiş tarihleri, iletişim e-postaları ve Name Server bilgi/adresleri.
* 🛰️ **DNS Analizi:** A, MX, NS ve TXT kayıtlarının hızlıca çözümlenmesi.
* 🔒 **SSL Sertifikası:** Yayıncı (Issuer), geçerlilik tarihleri ve Alternatif Alan Adları (SAN).
* 📂 **Subdomain Tespiti:** CT (Certificate Transparency) kayıtları üzerinden pasif keşif (`crt.sh`) ve popüler subdomain kelime listesiyle eşzamanlı aktif DNS sorgulaması.
* ⚙️ **Teknoloji Tespiti:** HTTP/HTTPS yanıt başlıkları (Server, Powered-By) ve çerez desenleri analiziyle sunucu altyapısının profilinin çıkarılması.

### 💻 2. IP Profil Oluşturma (IP Recon)
IP adresi veya host adı üzerinden hedef sunucu altyapısını analiz eder:
* 🗺️ **Coğrafi Konum (GeoIP):** Ülke, şehir, enlem/boylam ve zaman dilimi bilgisi.
* 🔄 **Reverse DNS:** IP adresine bağlı PTR (Pointer) alan adlarının sorgulanması.
* 🏷️ **ISP & ASN:** Ağ sağlayıcı organizasyon (ISP) ve Otonom Sistem Numarası (ASN) detayları.
* 🔌 **Port Tarama & Banner Grabbing:** En yaygın 15 servis portunun taranması ve açık portlardan ham soket verisi çekilerek Shodan benzeri yazılım sürüm banner'larının elde edilmesi.

### ✉️ 3. E-posta Analizi (Email Recon)
Kurumsal sızma testlerinde sosyal mühendislik hedeflerini denetlemek için kullanılır:
* 📝 **Format Doğrulama:** RFC 5322 standartlarına uygunluk kontrolü.
* 📬 **MX Kayıt Kontrolü:** E-postanın bağlı olduğu domainin aktif e-posta sunucusunun varlık teyidi.
* 🗑️ **Disposable Mail Algılama:** Mailinator, Yopmail gibi 35+ geçici/sahte e-posta domainiyle karşılaştırma.
* 💥 **Veri İhlali Sorgusu:** `HaveIBeenPwned API` entegrasyonu ile e-postanın dahil olduğu geçmiş veri sızıntılarının ve sızan veri sınıflarının listelenmesi.

### 📊 4. Raporlama Motoru
* 🟢 **JSON Raporu:** SIEM, SOAR, Maltego veya kendi yazdığınız scriptlere veri aktarabilmeniz için temiz hiyerarşik JSON çıktısı.
* 🔵 **HTML Raporu:** Koyu mod temalı, şeffaf glassmorphism kart tasarımlı, responsive (mobil uyumlu), Google Haritalar yönlendirmeli ve tek tıkla ham veriyi panoya kopyalama butonlu görsel web arayüzü.

---

## 🚀 Kurulum & Çalıştırma

Projenin çalışabilmesi için **Python 3.8 veya üzeri** bir sürümün kurulu olması gerekir.

```bash
# Projeyi indirin
git clone https://github.com/muhammetozkaya/osint-toolkit.git
cd osint-toolkit

# Gerekli kütüphaneleri yükleyin
pip install -r requirements.txt
```

---

## 🛠️ Kullanım Rehberi

Tüm komutların parametre açıklamaları için [docs/usage.md](file:///c:/Users/muham/Desktop/osint-toolkit/docs/usage.md) dosyasına göz atabilirsiniz.

### 1. İnteraktif Terminal Arayüzü (Rich UI)
Parametre vermeden çalıştırıldığında renkli, kullanımı kolay menüyü açar:
```bash
python src/osint.py
```

### 2. Otomasyon & CLI Modu
```bash
# 1. Sadece Domain Keşfi yapıp rapor kaydetme
python src/osint.py --domain example.com

# 2. IP araştırması ve açık port taraması yapıp özel isimle raporlama
python src/osint.py --ip 8.8.8.8 --output reports/google_dns_analiz

# 3. E-posta veri sızıntı kontrolünü API Anahtarı ile yapma
python src/osint.py --email test@example.com --hibp-key SIZIN_API_ANAHTARINIZ

# 4. Domain, IP ve E-posta taramasını tek seferde CLI üzerinden başlatma
python src/osint.py -d example.com -i 93.184.216.34 -e test@example.com
```

---

## 🕵️ Gerçek OSINT Senaryoları

### 🔹 Senaryo A: Sızma Testi Öncesi Varlık Haritalama
Güvenlik analisti, `hedef-firma.com` alan adını taratarak pasif CT loglarından (`crt.sh`) şirketin haberi olmadan `gitlab.hedef-firma.com`, `vpn.hedef-firma.com` ve `dev.hedef-firma.com` adreslerini keşfeder. SSL sertifikasındaki SAN listesinden firmanın diğer tescilli yan markalarını bularak saldırı yüzeyi haritasını genişletir.

### 🔹 Senaryo B: Güvenlik İhlali & Bilgi Sızıntısı Analizi
Bir SOC analisti, şüpheli hareketler sergileyen `mudur@hedef-firma.com` e-posta adresini sorgulatır. E-postanın disposable olmadığını teyit ettikten sonra HaveIBeenPwned veri tabanından bu hesabın geçmişte popüler bir iş platformunun veri sızıntısında yer aldığını, şifresinin ve telefon numarasının internete düştüğünü tespit eder. Analist, kullanıcının şifresini acilen sıfırlatır.

### 🔹 Senaryo C: SSH Kaba Kuvvet Saldırganı İnceleme
Sistem loglarında sürekli olarak sunucuya kaba kuvvet (brute-force) SSH denemesi yapan `198.51.100.42` IP adresi incelenir. Coğrafi konumunun farklı bir ülke olduğu, internet servis sağlayıcısının popüler bir VPS barındırma şirketi olduğu ve açık portlarında MikroTik RouterOS cihazı çalıştığı saptanır. IP adresi hızla kurumsal güvenlik duvarında engellenir.

---

## ⚠️ Etik ve Yasal Uyarı

> [!WARNING]
> **ÖNEMLİ YASAL UYARI:**  
> Bu araç sadece **siber güvenlik uzmanları**, **sistem yöneticileri**, **akademisyenler** ve **etik hacker'lar** tarafından kendi altyapılarını test etmek veya yazılı izinleri olan altyapılarda keşif/denetim yapmak amacıyla geliştirilmiştir.  
> Yazılı izin olmaksızın hedef sistemlere yönelik aktif tarama, brute-force veya keşif faaliyetleri yürütmek yasalara aykırı olabilir. Bu aracın kötüye kullanımından doğabilecek tüm yasal sorumluluk son kullanıcıya aittir. Yazar (**Muhammet Özkaya**) hiçbir sorumluluk kabul etmemektedir.

---

## 👤 Geliştirici

* **Muhammet Özkaya** - [GitHub Profili](https://github.com/muhammetozkaya)

Proje kodlarına ve güncellemelerine erişmek için: [README.md Linki](https://github.com/muhammetozkaya/osint-toolkit/blob/main/README.md)
