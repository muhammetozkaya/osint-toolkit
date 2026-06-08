import json
import os
import html
from datetime import datetime

def escape(val):
    """Safely escape HTML entities."""
    if val is None:
        return ""
    return html.escape(str(val))

def format_list(lst):
    """Format lists for HTML displays."""
    if not lst:
        return "<span class='text-muted'>Yok</span>"
    return ", ".join([f"<span class='badge'>{escape(item)}</span>" for item in lst])

def generate_json_report(data, filepath):
    """Save the raw dictionary data into a structured JSON file."""
    try:
        # Ensure parent directory exists
        os.makedirs(os.path.dirname(filepath), exist_ok=True)
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=4, ensure_ascii=False)
        return True
    except Exception as e:
        print(f"Error saving JSON report: {str(e)}")
        return False

def generate_html_report(data, filepath):
    """Generate a premium responsive HTML dashboard from the recon data."""
    try:
        os.makedirs(os.path.dirname(filepath), exist_ok=True)
        
        # Extract individual sections from data
        domain_data = data.get("domain")
        ip_data = data.get("ip")
        email_data = data.get("email")
        scan_time = data.get("timestamp", datetime.now().isoformat())
        
        # Format dates
        try:
            formatted_time = datetime.fromisoformat(scan_time).strftime("%Y-%m-%d %H:%M:%S")
        except Exception:
            formatted_time = scan_time

        # Build interactive tabs visibility
        tab_buttons = []
        tab_contents = []

        # 1. OVERVIEW TAB
        tab_buttons.append('<button class="tab-btn active" onclick="openTab(event, \'overview\')">Genel Bakış</button>')
        
        overview_html = f"""
        <div id="overview" class="tab-content active">
            <div class="grid grid-3">
                <div class="card">
                    <div class="card-header">
                        <h3>Domain Recon</h3>
                        <span class="status-indicator {'active' if domain_data else 'inactive'}">
                            {'Aktif' if domain_data else 'Taranmadı'}
                        </span>
                    </div>
                    <div class="card-body">
                        {f"<p><strong>Hedef:</strong> {escape(domain_data.get('domain'))}</p>"
                         f"<p><strong>Subdomain:</strong> {len(domain_data.get('subdomains_passive', [])) + len(domain_data.get('subdomains_active', []))} adet tespit edildi</p>"
                         f"<p><strong>Teknolojiler:</strong> {len(domain_data.get('tech', {}).get('detected_techs', []))} adet tespit edildi</p>"
                         if domain_data else "<p class='text-muted'>Domain araştırması yapılmadı.</p>"}
                    </div>
                </div>
                <div class="card">
                    <div class="card-header">
                        <h3>IP Recon</h3>
                        <span class="status-indicator {'active' if ip_data else 'inactive'}">
                            {'Aktif' if ip_data else 'Taranmadı'}
                        </span>
                    </div>
                    <div class="card-body">
                        {f"<p><strong>IP Adresi:</strong> {escape(ip_data.get('ip'))}</p>"
                         f"<p><strong>Konum:</strong> {escape(ip_data.get('geoip', {}).get('city'))}, {escape(ip_data.get('geoip', {}).get('country'))}</p>"
                         f"<p><strong>Açık Portlar:</strong> {len(ip_data.get('ports', []))} adet açık</p>"
                         if ip_data and ip_data.get('status') != 'error' else 
                         (f"<p class='text-danger'>Hata: {escape(ip_data.get('message'))}</p>" if ip_data and ip_data.get('status') == 'error'
                          else "<p class='text-muted'>IP araştırması yapılmadı.</p>")}
                    </div>
                </div>
                <div class="card">
                    <div class="card-header">
                        <h3>E-posta Recon</h3>
                        <span class="status-indicator {'active' if email_data else 'inactive'}">
                            {'Aktif' if email_data else 'Taranmadı'}
                        </span>
                    </div>
                    <div class="card-body">
                        {f"<p><strong>E-posta:</strong> {escape(email_data.get('email'))}</p>"
                         f"<p><strong>MX Kaydı:</strong> {'Var' if email_data.get('mx', {}).get('has_mx') else 'Yok'}</p>"
                         f"<p><strong>Disposable (Geçici):</strong> {'Evet (Tehlikeli)' if email_data.get('disposable') else 'Hayır'}</p>"
                         f"<p><strong>Veri Sızıntısı:</strong> {email_data.get('breach_check', {}).get('count', '0')} ihlal</p>"
                         if email_data and email_data.get('status') != 'error' else 
                         (f"<p class='text-danger'>Hata: {escape(email_data.get('message'))}</p>" if email_data and email_data.get('status') == 'error'
                          else "<p class='text-muted'>E-posta araştırması yapılmadı.</p>")}
                    </div>
                </div>
            </div>
            
            <div class="card margin-top">
                <div class="card-header">
                    <h3>Yürütülen Tarama Bilgileri</h3>
                </div>
                <div class="card-body">
                    <table class="table">
                        <tr><th>Parametre</th><th>Değer</th></tr>
                        <tr><td>Tarama Zamanı</td><td>{escape(formatted_time)}</td></tr>
                        <tr><td>Rapor Dosyası (JSON)</td><td><code>{escape(os.path.basename(filepath).replace('.html', '.json'))}</code></td></tr>
                        <tr><td>Tarama Tipi</td><td>
                            {', '.join([t for t, d in [('Domain', domain_data), ('IP', ip_data), ('E-posta', email_data)] if d])}
                        </td></tr>
                    </table>
                </div>
            </div>
        </div>
        """
        tab_contents.append(overview_html)

        # 2. DOMAIN TAB
        if domain_data:
            tab_buttons.append('<button class="tab-btn" onclick="openTab(event, \'domain-tab\')">Domain Analizi</button>')
            
            whois_info = domain_data.get("whois", {})
            dns_info = domain_data.get("dns", {})
            ssl_info = domain_data.get("ssl", {})
            tech_info = domain_data.get("tech", {})
            
            # Subdomains formatting
            subdomains_list = sorted(list(set(domain_data.get("subdomains_passive", []) + domain_data.get("subdomains_active", []))))
            
            # WHOIS Block
            whois_html = ""
            if whois_info.get("status") == "error":
                whois_html = f"<div class='alert warning'>WHOIS bilgisi alınamadı: {escape(whois_info.get('message'))}</div>"
            else:
                whois_html = f"""
                <table class="table">
                    <tr><td><strong>Domain Adı</strong></td><td>{escape(whois_info.get('domain_name'))}</td></tr>
                    <tr><td><strong>Kayıt Firması (Registrar)</strong></td><td>{escape(whois_info.get('registrar'))}</td></tr>
                    <tr><td><strong>Kayıt Tarihi</strong></td><td>{escape(whois_info.get('creation_date'))}</td></tr>
                    <tr><td><strong>Bitiş Tarihi</strong></td><td>{escape(whois_info.get('expiration_date'))}</td></tr>
                    <tr><td><strong>Güncelleme Tarihi</strong></td><td>{escape(whois_info.get('updated_date'))}</td></tr>
                    <tr><td><strong>E-postalar</strong></td><td>{format_list(whois_info.get('emails'))}</td></tr>
                    <tr><td><strong>Organizasyon</strong></td><td>{escape(whois_info.get('org'))}</td></tr>
                    <tr><td><strong>Ülke</strong></td><td>{escape(whois_info.get('country'))}</td></tr>
                    <tr><td><strong>Name Server'lar</strong></td><td>{format_list(whois_info.get('name_servers'))}</td></tr>
                </table>
                """

            # DNS Records Block
            dns_html = ""
            for r_type, records in dns_info.items():
                rec_formatted = "<br>".join([f"<code>{escape(r)}</code>" for r in records]) if records else "<span class='text-muted'>Bulunamadı</span>"
                dns_html += f"""
                <div class="dns-record-card">
                    <span class="dns-type">{r_type}</span>
                    <div class="dns-values">{rec_formatted}</div>
                </div>
                """

            # SSL Block
            ssl_html = ""
            if ssl_info.get("status") == "error":
                ssl_html = f"<div class='alert warning'>SSL Sertifika bilgisi alınamadı veya SSL portu kapalı.<br>Detay: {escape(ssl_info.get('message'))}</div>"
            else:
                ssl_html = f"""
                <table class="table">
                    <tr><td><strong>Sertifika Konusu (CN)</strong></td><td><code>{escape(ssl_info.get('subject_cn'))}</code> ({escape(ssl_info.get('subject_o'))})</td></tr>
                    <tr><td><strong>Yayınlayan (Issuer)</strong></td><td><code>{escape(ssl_info.get('issuer_cn'))}</code> ({escape(ssl_info.get('issuer_o'))})</td></tr>
                    <tr><td><strong>Geçerlilik Başlangıcı</strong></td><td>{escape(ssl_info.get('not_before'))}</td></tr>
                    <tr><td><strong>Geçerlilik Bitişi</strong></td><td>{escape(ssl_info.get('not_after'))}</td></tr>
                    <tr><td><strong>Seri Numarası</strong></td><td><code class="break-word">{escape(ssl_info.get('serial_number'))}</code></td></tr>
                    <tr><td><strong>Alternatif İsimler (SAN)</strong></td><td>
                        <div class="scroll-container max-height-150">
                            {format_list(ssl_info.get('san', []))}
                        </div>
                    </td></tr>
                </table>
                """

            # Tech Block
            tech_html = ""
            if tech_info.get("status") == "error":
                tech_html = f"<div class='alert warning'>Web server bağlantısı başarısız oldu: {escape(tech_info.get('message'))}</div>"
            else:
                tech_headers_html = ""
                for hk, hv in tech_info.get("headers", {}).items():
                    tech_headers_html += f"<tr><td><code>{escape(hk)}</code></td><td><code>{escape(hv)}</code></td></tr>"
                
                tech_html = f"""
                <p><strong>URL:</strong> <a href="{escape(tech_info.get('url'))}" target="_blank" class="link">{escape(tech_info.get('url'))}</a></p>
                <p><strong>HTTP Kodu:</strong> <span class="badge success">{escape(tech_info.get('status_code'))}</span></p>
                
                <h4 class="sub-heading">Tespit Edilen Teknolojiler</h4>
                <div class="tech-container">
                    {format_list(tech_info.get('detected_techs', [])) if tech_info.get('detected_techs') else "<span class='text-muted'>Başlık analizinde bilinen teknoloji tespit edilemedi.</span>"}
                </div>
                
                <h4 class="sub-heading margin-top-sm">Önemli HTTP Başlıkları</h4>
                <table class="table">
                    {tech_headers_html if tech_headers_html else "<tr><td colspan='2' class='text-muted'>Önemli başlık bulunamadı.</td></tr>"}
                </table>
                """

            # Subdomain List
            subdomains_html = f"""
            <p>Toplam <strong>{len(subdomains_list)}</strong> benzersiz subdomain bulundu.</p>
            <div class="subdomain-list-box scroll-container max-height-300">
                {''.join([f"<div class='subdomain-item'><code>{escape(sub)}</code></div>" for sub in subdomains_list]) if subdomains_list else "<span class='text-muted'>Subdomain bulunamadı.</span>"}
            </div>
            """

            domain_tab_html = f"""
            <div id="domain-tab" class="tab-content">
                <div class="grid grid-2">
                    <div class="card">
                        <div class="card-header"><h3>WHOIS Kayıtları</h3></div>
                        <div class="card-body">{whois_html}</div>
                    </div>
                    <div class="card">
                        <div class="card-header"><h3>DNS Kayıtları</h3></div>
                        <div class="card-body dns-grid">{dns_html}</div>
                    </div>
                </div>
                
                <div class="grid grid-2 margin-top">
                    <div class="card">
                        <div class="card-header"><h3>SSL Sertifika Detayları</h3></div>
                        <div class="card-body">{ssl_html}</div>
                    </div>
                    <div class="card">
                        <div class="card-header"><h3>Teknoloji Tespiti (Headers Analizi)</h3></div>
                        <div class="card-body">{tech_html}</div>
                    </div>
                </div>
                
                <div class="card margin-top">
                    <div class="card-header"><h3>Subdomain Tespiti (Passive + Active)</h3></div>
                    <div class="card-body">{subdomains_html}</div>
                </div>
            </div>
            """
            tab_contents.append(domain_tab_html)

        # 3. IP TAB
        if ip_data:
            tab_buttons.append('<button class="tab-btn" onclick="openTab(event, \'ip-tab\')">IP Analizi</button>')
            
            if ip_data.get("status") == "error":
                ip_tab_html = f"""
                <div id="ip-tab" class="tab-content">
                    <div class="alert danger">IP Araştırması Başarısız: {escape(ip_data.get('message'))}</div>
                </div>
                """
            else:
                geoip = ip_data.get("geoip", {})
                rdns = ip_data.get("reverse_dns", {})
                ports = ip_data.get("ports", [])
                
                # Geolocation info
                geo_html = ""
                if geoip.get("status") == "error":
                    geo_html = f"<div class='alert warning'>Coğrafi konum bilgisi alınamadı: {escape(geoip.get('message'))}</div>"
                else:
                    geo_html = f"""
                    <table class="table">
                        <tr><td><strong>IP Adresi</strong></td><td><code>{escape(ip_data.get('ip'))}</code></td></tr>
                        <tr><td><strong>Ülke / Kod</strong></td><td>{escape(geoip.get('country'))} ({escape(geoip.get('country_code'))})</td></tr>
                        <tr><td><strong>Bölge / Şehir</strong></td><td>{escape(geoip.get('region'))} / {escape(geoip.get('city'))}</td></tr>
                        <tr><td><strong>Posta Kodu</strong></td><td>{escape(geoip.get('zip'))}</td></tr>
                        <tr><td><strong>Koordinat (Enlem, Boylam)</strong></td><td>{escape(geoip.get('lat'))}, {escape(geoip.get('lon'))}</td></tr>
                        <tr><td><strong>Zaman Dilimi</strong></td><td>{escape(geoip.get('timezone'))}</td></tr>
                        <tr><td><strong>İnternet Servis Sağlayıcı (ISP)</strong></td><td>{escape(geoip.get('isp'))}</td></tr>
                        <tr><td><strong>Organizasyon</strong></td><td>{escape(geoip.get('org'))}</td></tr>
                        <tr><td><strong>ASN Bilgisi</strong></td><td><code>{escape(geoip.get('asn'))}</code></td></tr>
                    </table>
                    """
                
                # Reverse DNS info
                rdns_html = ""
                if rdns.get("status") == "success":
                    rdns_html = f"<div class='badge-info-box'><strong>Hostname:</strong> <code>{escape(rdns.get('hostname'))}</code></div>"
                else:
                    rdns_html = f"<div class='badge-info-box alert-text'>{escape(rdns.get('message'))}</div>"

                # Port scan table
                port_rows = ""
                for p in ports:
                    port_rows += f"""
                    <tr>
                        <td><code>{escape(p.get('port'))}</code></td>
                        <td>{escape(p.get('service'))}</td>
                        <td><span class="badge success">{escape(p.get('status'))}</span></td>
                        <td><code class="banner-text">{escape(p.get('banner'))}</code></td>
                    </tr>
                    """
                
                ports_table_html = f"""
                <table class="table">
                    <thead>
                        <tr><th>Port</th><th>Servis</th><th>Durum</th><th>Banner / Detay</th></tr>
                    </thead>
                    <tbody>
                        {port_rows if port_rows else "<tr><td colspan='4' class='text-muted text-center'>Taranan portlardan hiçbiri açık bulunamadı.</td></tr>"}
                    </tbody>
                </table>
                """
                
                ip_tab_html = f"""
                <div id="ip-tab" class="tab-content">
                    <div class="grid grid-2">
                        <div class="card">
                            <div class="card-header"><h3>IP Coğrafi Konum & ASN</h3></div>
                            <div class="card-body">{geo_html}</div>
                        </div>
                        <div class="card">
                            <div class="card-header"><h3>Reverse DNS (Ters DNS) Bilgisi</h3></div>
                            <div class="card-body">
                                {rdns_html}
                                <div class="map-placeholder margin-top">
                                    <div class="map-inner">
                                        <p><strong>Coğrafi Konum Harita Bağlantısı:</strong></p>
                                        <a href="https://www.google.com/maps?q={geoip.get('lat')},{geoip.get('lon')}" target="_blank" class="btn btn-primary text-center">
                                            Google Maps'te Göster ({geoip.get('lat')}, {geoip.get('lon')})
                                        </a>
                                    </div>
                                </div>
                            </div>
                        </div>
                    </div>
                    
                    <div class="card margin-top">
                        <div class="card-header"><h3>Açık Portlar & Servis Bilgisi (Banner Grabbing)</h3></div>
                        <div class="card-body">{ports_table_html}</div>
                    </div>
                </div>
                """
            tab_contents.append(ip_tab_html)

        # 4. EMAIL TAB
        if email_data:
            tab_buttons.append('<button class="tab-btn" onclick="openTab(event, \'email-tab\')">E-posta Analizi</button>')
            
            if email_data.get("status") == "error":
                email_tab_html = f"""
                <div id="email-tab" class="tab-content">
                    <div class="alert danger">E-posta Araştırması Başarısız: {escape(email_data.get('message'))}</div>
                </div>
                """
            else:
                mx = email_data.get("mx", {})
                breach = email_data.get("breach_check", {})
                
                # MX details
                mx_servers_formatted = "<br>".join([f"<code>{escape(s)}</code>" for s in mx.get('servers', [])]) if mx.get('servers') else "<span class='text-muted'>Sunucu bulunamadı</span>"
                mx_html = f"""
                <p><strong>MX Kaydı Var mı?:</strong> {'<span class="badge success">Evet</span>' if mx.get('has_mx') else '<span class="badge danger">Hayır</span>'}</p>
                <div class="margin-top-sm">
                    <strong>Bulunan Posta Sunucuları:</strong>
                    <div class="dns-values border-box margin-top-xs">{mx_servers_formatted}</div>
                </div>
                """
                
                # Disposable state
                disp_badge = '<span class="badge danger">Evet (Geçici / Disposable)</span>' if email_data.get('disposable') else '<span class="badge success">Hayır (Kalıcı / Güvenilir)</span>'
                disp_html = f"""
                <p><strong>Geçici E-posta mı?:</strong> {disp_badge}</p>
                <p class="text-muted text-sm margin-top-xs">
                    Geçici e-posta servisleri (örn. Mailinator, TempMail) genellikle sahte üyelikler veya spam amaçlı kullanılır. Kalıcı olması güvenilirlik indeksini yükseltir.
                </p>
                """
                
                # Breach list
                breach_html = ""
                if breach.get("status") == "skipped":
                    breach_html = f"""
                    <div class="alert info">
                        <h4>İhlal Araması Pasif</h4>
                        <p>{escape(breach.get('message'))}</p>
                    </div>
                    """
                elif breach.get("status") == "error":
                    breach_html = f"<div class='alert danger'>İhlal sorgusu sırasında bir hata oluştu: {escape(breach.get('message'))}</div>"
                else:
                    breach_rows = ""
                    for b in breach.get("breaches", []):
                        breach_rows += f"""
                        <div class="breach-item">
                            <div class="breach-meta">
                                <span class="breach-name">{escape(b.get('title'))}</span>
                                <span class="breach-date">Tarih: {escape(b.get('date'))}</span>
                                <span class="breach-domain">Domain: <code>{escape(b.get('domain'))}</code></span>
                            </div>
                            <div class="breach-desc">{escape(b.get('description'))}</div>
                            <div class="breach-classes"><strong>Sızan Veriler:</strong> {format_list(b.get('dataclasses'))}</div>
                        </div>
                        """
                    
                    breach_html = f"""
                    <div class="breach-header-summary">
                        <strong>Toplam İhlal Sayısı:</strong> 
                        <span class="badge {'danger' if breach.get('count', 0) > 0 else 'success'}">
                            {escape(breach.get('count'))}
                        </span>
                    </div>
                    <div class="breach-list-container margin-top">
                        {breach_rows if breach_rows else "<div class='text-success text-center padding-md'>Harika! Bu e-posta adresine ait herhangi bir veri sızıntısı (data breach) bulunamadı.</div>"}
                    </div>
                    """
                
                email_tab_html = f"""
                <div id="email-tab" class="tab-content">
                    <div class="grid grid-2">
                        <div class="card">
                            <div class="card-header"><h3>MX Posta Sunucusu Kontrolü</h3></div>
                            <div class="card-body">{mx_html}</div>
                        </div>
                        <div class="card">
                            <div class="card-header"><h3>Geçici E-posta (Disposable) Analizi</h3></div>
                            <div class="card-body">{disp_html}</div>
                        </div>
                    </div>
                    
                    <div class="card margin-top">
                        <div class="card-header"><h3>HaveIBeenPwned Veri Sızıntısı Taraması</h3></div>
                        <div class="card-body">{breach_html}</div>
                    </div>
                </div>
                """
            tab_contents.append(email_tab_html)

        # 5. RAW JSON TAB
        tab_buttons.append('<button class="tab-btn" onclick="openTab(event, \'json-tab\')">Ham JSON Raporu</button>')
        raw_json_str = json.dumps(data, indent=4, ensure_ascii=False)
        json_tab_html = f"""
        <div id="json-tab" class="tab-content">
            <div class="card">
                <div class="card-header">
                    <h3>JSON Formatında Çıktı</h3>
                    <button class="btn btn-primary btn-sm" onclick="copyJson()">Kopyala</button>
                </div>
                <div class="card-body code-body">
                    <pre><code id="json-code">{escape(raw_json_str)}</code></pre>
                </div>
            </div>
        </div>
        """
        tab_contents.append(json_tab_html)

        # Construct final HTML
        html_content = f"""<!DOCTYPE html>
<html lang="tr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>OSINT Toolkit Tarama Raporu</title>
    <link href="https://fonts.googleapis.com/css2?family=Fira+Code:wght@400;500&family=Inter:wght@300;400;500;600;700&family=Outfit:wght@400;500;600;700&display=swap" rel="stylesheet">
    <style>
        :root {{
            --bg-main: #0b0f19;
            --bg-surface: rgba(30, 41, 59, 0.4);
            --border-color: rgba(255, 255, 255, 0.08);
            --text-primary: #f8fafc;
            --text-secondary: #94a3b8;
            --text-muted: #64748b;
            --color-primary: #06b6d4;
            --color-primary-hover: #0891b2;
            --color-accent: #3b82f6;
            --color-success: #10b981;
            --color-danger: #ef4444;
            --color-warning: #f59e0b;
            --font-main: 'Inter', sans-serif;
            --font-display: 'Outfit', sans-serif;
            --font-code: 'Fira Code', monospace;
        }}

        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}

        body {{
            background-color: var(--bg-main);
            color: var(--text-primary);
            font-family: var(--font-main);
            line-height: 1.5;
            padding: 2rem 1rem;
            background-image: 
                radial-gradient(at 0% 0%, rgba(6, 182, 212, 0.1) 0px, transparent 50%),
                radial-gradient(at 100% 100%, rgba(59, 130, 246, 0.1) 0px, transparent 50%);
            background-attachment: fixed;
            min-height: 100vh;
        }}

        .container {{
            max-width: 1200px;
            margin: 0 auto;
        }}

        /* Header Style */
        header {{
            text-align: center;
            margin-bottom: 3rem;
            padding: 2rem;
            background: var(--bg-surface);
            border: 1px solid var(--border-color);
            border-radius: 16px;
            backdrop-filter: blur(12px);
        }}

        .logo-text {{
            font-family: var(--font-display);
            font-size: 2.5rem;
            font-weight: 700;
            background: linear-gradient(135deg, var(--color-primary), var(--color-accent));
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            margin-bottom: 0.5rem;
            letter-spacing: -0.05em;
        }}

        header p {{
            color: var(--text-secondary);
            font-size: 1.1rem;
        }}

        .meta-timestamp {{
            font-size: 0.9rem;
            color: var(--text-muted);
            margin-top: 0.5rem;
        }}

        /* Tabs Styles */
        .tabs-container {{
            display: flex;
            gap: 0.5rem;
            border-bottom: 1px solid var(--border-color);
            margin-bottom: 2rem;
            overflow-x: auto;
            padding-bottom: 0.5rem;
        }}

        .tab-btn {{
            background: transparent;
            border: 1px solid transparent;
            color: var(--text-secondary);
            padding: 0.75rem 1.5rem;
            font-family: var(--font-display);
            font-size: 1rem;
            font-weight: 500;
            cursor: pointer;
            border-radius: 8px;
            transition: all 0.3s ease;
            white-space: nowrap;
        }}

        .tab-btn:hover {{
            color: var(--text-primary);
            background: rgba(255, 255, 255, 0.03);
        }}

        .tab-btn.active {{
            color: var(--text-primary);
            background: rgba(6, 182, 212, 0.15);
            border-color: rgba(6, 182, 212, 0.3);
            box-shadow: 0 0 15px rgba(6, 182, 212, 0.1);
        }}

        .tab-content {{
            display: none;
            animation: fadeIn 0.4s ease;
        }}

        .tab-content.active {{
            display: block;
        }}

        @keyframes fadeIn {{
            from {{ opacity: 0; transform: translateY(8px); }}
            to {{ opacity: 1; transform: translateY(0); }}
        }}

        /* Layout Grid */
        .grid {{
            display: grid;
            gap: 1.5rem;
        }}

        .grid-2 {{ grid-template-columns: repeat(auto-fit, minmax(45%, 1fr)); }}
        .grid-3 {{ grid-template-columns: repeat(auto-fit, minmax(30%, 1fr)); }}

        /* Card Styles */
        .card {{
            background: var(--bg-surface);
            border: 1px solid var(--border-color);
            border-radius: 12px;
            backdrop-filter: blur(12px);
            overflow: hidden;
            box-shadow: 0 4px 30px rgba(0, 0, 0, 0.2);
            transition: transform 0.3s ease, box-shadow 0.3s ease;
        }}

        .card:hover {{
            transform: translateY(-2px);
            box-shadow: 0 8px 30px rgba(6, 182, 212, 0.05);
            border-color: rgba(6, 182, 212, 0.2);
        }}

        .card-header {{
            padding: 1.25rem 1.5rem;
            border-bottom: 1px solid var(--border-color);
            display: flex;
            justify-content: space-between;
            align-items: center;
        }}

        .card-header h3 {{
            font-family: var(--font-display);
            font-size: 1.2rem;
            font-weight: 600;
        }}

        .card-body {{
            padding: 1.5rem;
        }}

        .card-body.code-body {{
            padding: 0;
            background: #05070c;
        }}

        pre {{
            margin: 0;
            padding: 1.5rem;
            overflow: auto;
            max-height: 600px;
        }}

        code {{
            font-family: var(--font-code);
            font-size: 0.9rem;
            color: #38bdf8;
        }}

        /* Status & Badges */
        .status-indicator {{
            font-size: 0.8rem;
            font-weight: 600;
            padding: 0.25rem 0.75rem;
            border-radius: 9999px;
        }}

        .status-indicator.active {{
            background: rgba(16, 185, 129, 0.15);
            color: var(--color-success);
            border: 1px solid rgba(16, 185, 129, 0.3);
        }}

        .status-indicator.inactive {{
            background: rgba(100, 116, 139, 0.15);
            color: var(--text-secondary);
            border: 1px solid rgba(100, 116, 139, 0.3);
        }}

        .badge {{
            display: inline-block;
            font-size: 0.8rem;
            font-weight: 500;
            padding: 0.15rem 0.5rem;
            border-radius: 4px;
            background: rgba(255, 255, 255, 0.08);
            color: var(--text-primary);
            margin: 0.15rem;
            border: 1px solid var(--border-color);
        }}

        .badge.success {{
            background: rgba(16, 185, 129, 0.15);
            color: var(--color-success);
            border-color: rgba(16, 185, 129, 0.3);
        }}

        .badge.danger {{
            background: rgba(239, 68, 68, 0.15);
            color: var(--color-danger);
            border-color: rgba(239, 68, 68, 0.3);
        }}

        /* Tables */
        .table {{
            width: 100%;
            border-collapse: collapse;
            text-align: left;
            font-size: 0.95rem;
        }}

        .table th, .table td {{
            padding: 0.75rem 1rem;
            border-bottom: 1px solid var(--border-color);
        }}

        .table th {{
            font-family: var(--font-display);
            font-weight: 600;
            color: var(--text-secondary);
            text-transform: uppercase;
            font-size: 0.8rem;
            letter-spacing: 0.05em;
        }}

        .table tr:last-child td {{
            border-bottom: none;
        }}

        /* DNS specific */
        .dns-grid {{
            display: grid;
            grid-template-columns: 1fr;
            gap: 1rem;
        }}

        .dns-record-card {{
            display: flex;
            align-items: flex-start;
            background: rgba(255, 255, 255, 0.02);
            border: 1px solid var(--border-color);
            border-radius: 8px;
            padding: 0.75rem 1rem;
        }}

        .dns-type {{
            background: var(--color-primary);
            color: var(--bg-main);
            font-family: var(--font-display);
            font-weight: 700;
            font-size: 0.85rem;
            padding: 0.2rem 0.5rem;
            border-radius: 4px;
            min-width: 50px;
            text-align: center;
            margin-right: 1rem;
        }}

        .dns-values {{
            flex-grow: 1;
            font-size: 0.9rem;
            word-break: break-all;
        }}

        /* Tech Detection Styling */
        .tech-container {{
            display: flex;
            flex-wrap: wrap;
            gap: 0.5rem;
            margin-top: 0.5rem;
        }}

        .sub-heading {{
            font-family: var(--font-display);
            font-size: 1rem;
            font-weight: 600;
            margin-top: 1rem;
            margin-bottom: 0.5rem;
            color: var(--color-primary);
            border-left: 3px solid var(--color-primary);
            padding-left: 0.5rem;
        }}

        /* Utilities */
        .margin-top {{ margin-top: 1.5rem; }}
        .margin-top-sm {{ margin-top: 1rem; }}
        .margin-top-xs {{ margin-top: 0.5rem; }}
        .text-muted {{ color: var(--text-muted); }}
        .text-danger {{ color: var(--color-danger); }}
        .text-success {{ color: var(--color-success); }}
        .text-center {{ text-align: center; }}
        .link {{
            color: var(--color-primary);
            text-decoration: none;
            transition: color 0.2s ease;
        }}
        .link:hover {{
            color: var(--color-primary-hover);
            text-decoration: underline;
        }}
        .break-word {{ word-break: break-all; }}
        
        .scroll-container {{
            overflow-y: auto;
            border: 1px solid var(--border-color);
            border-radius: 6px;
            background: rgba(0, 0, 0, 0.1);
        }}
        .max-height-150 {{ max-height: 150px; }}
        .max-height-300 {{ max-height: 300px; }}
        
        /* Alert Box */
        .alert {{
            padding: 1rem;
            border-radius: 8px;
            margin-bottom: 1rem;
            font-size: 0.95rem;
            border: 1px solid transparent;
        }}
        .alert.warning {{
            background: rgba(245, 158, 11, 0.1);
            color: var(--color-warning);
            border-color: rgba(245, 158, 11, 0.2);
        }}
        .alert.danger {{
            background: rgba(239, 68, 68, 0.1);
            color: var(--color-danger);
            border-color: rgba(239, 68, 68, 0.2);
        }}
        .alert.info {{
            background: rgba(59, 130, 246, 0.1);
            color: var(--color-accent);
            border-color: rgba(59, 130, 246, 0.2);
        }}

        /* Subdomain Layout */
        .subdomain-list-box {{
            padding: 0.5rem;
        }}
        .subdomain-item {{
            padding: 0.4rem 0.75rem;
            border-bottom: 1px solid rgba(255, 255, 255, 0.03);
        }}
        .subdomain-item:last-child {{ border-bottom: none; }}
        .subdomain-item code {{ color: var(--text-primary); }}

        /* Map styling */
        .map-placeholder {{
            background: rgba(255, 255, 255, 0.02);
            border: 1px dashed var(--border-color);
            border-radius: 8px;
            padding: 2rem;
            text-align: center;
        }}

        /* Buttons */
        .btn {{
            display: inline-block;
            padding: 0.5rem 1.25rem;
            border-radius: 6px;
            font-family: var(--font-display);
            font-weight: 500;
            text-decoration: none;
            cursor: pointer;
            transition: all 0.2s ease;
            border: none;
        }}
        .btn-primary {{
            background: var(--color-primary);
            color: var(--bg-main);
        }}
        .btn-primary:hover {{
            background: var(--color-primary-hover);
            box-shadow: 0 0 10px rgba(6, 182, 212, 0.3);
        }}
        .btn-sm {{
            padding: 0.25rem 0.75rem;
            font-size: 0.85rem;
        }}

        /* Breach list item */
        .breach-item {{
            background: rgba(239, 68, 68, 0.02);
            border: 1px solid rgba(239, 68, 68, 0.1);
            border-radius: 8px;
            padding: 1rem;
            margin-bottom: 1rem;
        }}
        .breach-item:hover {{
            border-color: rgba(239, 68, 68, 0.3);
        }}
        .breach-meta {{
            display: flex;
            flex-wrap: wrap;
            gap: 1rem;
            margin-bottom: 0.5rem;
            align-items: center;
        }}
        .breach-name {{
            font-weight: 600;
            color: var(--color-danger);
            font-size: 1.1rem;
        }}
        .breach-date, .breach-domain {{
            font-size: 0.85rem;
            color: var(--text-secondary);
        }}
        .breach-desc {{
            font-size: 0.9rem;
            color: var(--text-secondary);
            margin-bottom: 0.5rem;
        }}
        .breach-classes {{
            font-size: 0.85rem;
        }}

        .banner-text {{
            font-size: 0.85rem;
            color: #10b981;
            word-break: break-all;
        }}
        
        .badge-info-box {{
            padding: 0.75rem 1rem;
            background: rgba(255, 255, 255, 0.03);
            border: 1px solid var(--border-color);
            border-radius: 8px;
        }}
        .alert-text {{
            color: var(--color-warning);
        }}

        @media (max-width: 768px) {{
            .grid-2, .grid-3 {{
                grid-template-columns: 1fr;
            }}
            body {{
                padding: 1rem 0.5rem;
            }}
            .logo-text {{
                font-size: 2rem;
            }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <div class="logo-text">OSINT TOOLKIT</div>
            <p>Pasif ve Aktif İstihbarat Analiz Raporu</p>
            <div class="meta-timestamp">Tarama Tarihi: {escape(formatted_time)}</div>
        </header>

        <div class="tabs-container">
            {''.join(tab_buttons)}
        </div>

        <div class="tab-contents-container">
            {''.join(tab_contents)}
        </div>
    </div>

    <script>
        function openTab(evt, tabId) {{
            var i, tabcontent, tablinks;
            tabcontent = document.getElementsByClassName("tab-content");
            for (i = 0; i < tabcontent.length; i++) {{
                tabcontent[i].classList.remove("active");
            }}
            tablinks = document.getElementsByClassName("tab-btn");
            for (i = 0; i < tablinks.length; i++) {{
                tablinks[i].classList.remove("active");
            }}
            document.getElementById(tabId).classList.add("active");
            evt.currentTarget.classList.add("active");
        }}

        function copyJson() {{
            var codeElement = document.getElementById("json-code");
            var range = document.createRange();
            range.selectNode(codeElement);
            window.getSelection().removeAllRanges();
            window.getSelection().addRange(range);
            try {{
                document.execCommand("copy");
                alert("JSON raporu panoya kopyalandı!");
            }} catch (err) {{
                alert("Kopyalama başarısız oldu.");
            }}
            window.getSelection().removeAllRanges();
        }}
    </script>
</body>
</html>
"""
        with open(filepath, "w", encoding="utf-8") as f:
            f.write(html_content)
        return True
    except Exception as e:
        print(f"Error saving HTML report: {str(e)}")
        return False
