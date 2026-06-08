import argparse
import sys
import os
from datetime import datetime

# Reconfigure stdout to UTF-8 on Windows to prevent UnicodeEncodeError on legacy terminals
if sys.platform.startswith('win'):
    try:
        sys.stdout.reconfigure(encoding='utf-8')
        sys.stderr.reconfigure(encoding='utf-8')
    except Exception:
        pass

# Import modules from src
from domain_recon import run_domain_recon
from ip_recon import run_ip_recon
from email_recon import run_email_recon
from reporter import generate_json_report, generate_html_report

# Rich library components for visual brilliance
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.prompt import Prompt, IntPrompt
from rich.align import Align

console = Console()

ASCII_BANNER = r"""
  ____   _____ ___ _   _ _____   _____ ___   ___  _     _  _______ 
 / __ \ / ____|_ _| \ | |_   _| |_   _/ _ \ / _ \| |   | |/ /_   _|
| |  | | (___  | ||  \| | | |     | || | | | | | | |   | ' /  | |  
| |  | |\___ \ | || . ` | | |     | || | | | | | | |   |  <   | |  
| |__| |____) || || |\  | | |     | || |_| | |_| | |___| . \  | |  
 \____/|_____/___|_| \_| |_|     |_| \___/ \___/|_____|_|\_\ |_|  
"""

def print_banner():
    """Display the toolkit's colorful banner and credits."""
    console.print(Align.center(f"[bold cyan]{ASCII_BANNER}[/bold cyan]"))
    info_panel = Panel(
        Align.center(
            "[bold white]OSINT Toolkit v1.0.0[/bold white] | "
            "[bold yellow]Yazar: Muhammet Özkaya[/bold yellow] | "
            "[bold red]Etik ve Eğitim Amaçlıdır[/bold red]"
        ),
        border_style="cyan",
        title="[bold green]İstihbarat Toplama Aracı[/bold green]",
        subtitle="[bold white]Siber Güvenlik & Keşif[/bold white]"
    )
    console.print(info_panel)
    console.print()

def format_domain_on_terminal(res):
    """Format and print domain recon results to terminal using Rich."""
    console.print(Panel(f"[bold cyan]Domain Recon Sonuçları: {res['domain']}[/bold cyan]", border_style="cyan"))
    
    # 1. WHOIS Table
    w = res["whois"]
    if w.get("status") == "error":
        console.print(f"[bold red][X] WHOIS Hatası:[/bold red] {w.get('message')}")
    else:
        table = Table(title="WHOIS Özet Bilgileri", show_header=True, header_style="bold magenta")
        table.add_column("Parametre", style="cyan")
        table.add_column("Değer", style="white")
        table.add_row("Kayıt Firması (Registrar)", str(w.get("registrar")))
        table.add_row("Kayıt Tarihi", str(w.get("creation_date")))
        table.add_row("Bitiş Tarihi", str(w.get("expiration_date")))
        table.add_row("E-postalar", ", ".join(w.get("emails", [])) if w.get("emails") else "Yok")
        table.add_row("Name Server'lar", ", ".join(w.get("name_servers", [])) if w.get("name_servers") else "Yok")
        table.add_row("Organizasyon / Ülke", f"{w.get('org', 'Bilinmiyor')} / {w.get('country', 'Bilinmiyor')}")
        console.print(table)
    
    # 2. DNS Table
    dns = res["dns"]
    table_dns = Table(title="DNS Kayıtları", show_header=True, header_style="bold green")
    table_dns.add_column("Kayıt Tipi", style="yellow")
    table_dns.add_column("Değerler", style="white")
    for r_type, records in dns.items():
        table_dns.add_row(r_type, "\n".join(records) if records else "[dim red]Kayıt yok[/dim red]")
    console.print(table_dns)
    
    # 3. SSL Table
    ssl_info = res["ssl"]
    if ssl_info.get("status") == "error":
        console.print(f"[bold yellow][!] SSL Bilgisi Alınamadı:[/bold yellow] {ssl_info.get('message')}")
    else:
        table_ssl = Table(title="SSL Sertifika Bilgileri", show_header=True, header_style="bold blue")
        table_ssl.add_column("Özellik", style="cyan")
        table_ssl.add_column("Değer", style="white")
        table_ssl.add_row("Ortak Ad (CN)", str(ssl_info.get("subject_cn")))
        table_ssl.add_row("Yayınlayan (Issuer)", str(ssl_info.get("issuer_cn")))
        table_ssl.add_row("Geçerlilik Başlangıcı", str(ssl_info.get("not_before")))
        table_ssl.add_row("Geçerlilik Bitişi", str(ssl_info.get("not_after")))
        console.print(table_ssl)
        
    # 4. Tech Table
    tech = res["tech"]
    if tech.get("status") == "error":
        console.print(f"[bold red][X] Web Sunucusuna Ulaşılamadı:[/bold red] {tech.get('message')}")
    else:
        table_tech = Table(title="Teknoloji ve Headers Analizi", show_header=True, header_style="bold cyan")
        table_tech.add_column("Detay", style="cyan")
        table_tech.add_column("Sonuç", style="white")
        table_tech.add_row("HTTP Status Code", str(tech.get("status_code")))
        table_tech.add_row("Tespit Edilen Teknolojiler", ", ".join(tech.get("detected_techs", [])) if tech.get("detected_techs") else "Bulunamadı")
        console.print(table_tech)

    # 5. Subdomain count
    subs = sorted(list(set(res.get("subdomains_passive", []) + res.get("subdomains_active", []))))
    console.print(f"\n[bold green][+] Subdomain Analizi:[/bold green] Toplam [bold white]{len(subs)}[/bold white] adet subdomain tespit edildi. Detaylar raporda yer alıyor.")
    console.print()

def format_ip_on_terminal(res):
    """Format and print IP recon results to terminal."""
    console.print(Panel(f"[bold cyan]IP Recon Sonuçları: {res['ip']}[/bold cyan]", border_style="cyan"))
    
    # 1. Geolocation Table
    g = res["geoip"]
    if g.get("status") == "error":
        console.print(f"[bold red][X] Coğrafi Konum Hatası:[/bold red] {g.get('message')}")
    else:
        table = Table(title="Coğrafi Konum & ASN Bilgisi", show_header=True, header_style="bold magenta")
        table.add_column("Alan", style="cyan")
        table.add_column("Değer", style="white")
        table.add_row("Ülke / Şehir", f"{g.get('country')} ({g.get('country_code')}) / {g.get('region')} - {g.get('city')}")
        table.add_row("Koordinatlar", f"{g.get('lat')}, {g.get('lon')}")
        table.add_row("ISP / Organizasyon", f"{g.get('isp')} ({g.get('org')})")
        table.add_row("ASN", str(g.get("asn")))
        console.print(table)

    # 2. Reverse DNS
    rdns = res["reverse_dns"]
    if rdns.get("status") == "success":
        console.print(f"[bold green][+] Reverse DNS (Ptr):[/bold green] [bold white]{rdns.get('hostname')}[/bold white]")
    else:
        console.print(f"[bold yellow][!] Reverse DNS Kaydı Bulunamadı[/bold yellow]")

    # 3. Port Scan Table
    ports = res["ports"]
    table_ports = Table(title="Açık Portlar ve Servis Bannerları", show_header=True, header_style="bold green")
    table_ports.add_column("Port", style="yellow")
    table_ports.add_column("Servis", style="cyan")
    table_ports.add_column("Banner / Yanıt", style="white")
    
    if ports:
        for p in ports:
            table_ports.add_row(str(p["port"]), p["service"], p["banner"])
        console.print(table_ports)
    else:
        console.print("[dim red]Taranan standart portlar arasında açık port bulunamadı.[/dim red]")
    console.print()

def format_email_on_terminal(res):
    """Format and print email recon results to terminal."""
    console.print(Panel(f"[bold cyan]E-posta Recon Sonuçları: {res['email']}[/bold cyan]", border_style="cyan"))
    
    if not res.get("format_valid"):
        console.print("[bold red][X] Geçersiz e-posta formatı![/bold red]")
        return
        
    table = Table(title="E-posta Doğrulama Detayları", show_header=True, header_style="bold magenta")
    table.add_column("Metrik", style="cyan")
    table.add_column("Sonuç", style="white")
    table.add_row("MX Posta Sunucusu", "[bold green]Mevcut[/bold green]" if res["mx"].get("has_mx") else "[bold red]Bulunamadı[/bold red]")
    table.add_row("Geçici E-posta mı? (Disposable)", "[bold red]Evet (Tehlikeli)[/bold red]" if res["disposable"] else "[bold green]Hayır[/bold green]")
    
    b = res["breach_check"]
    if b.get("status") == "skipped":
        table.add_row("Veri Sızıntısı (HaveIBeenPwned)", "[yellow]Atlandı (API Anahtarı Yok)[/yellow]")
    elif b.get("status") == "error":
        table.add_row("Veri Sızıntısı (HaveIBeenPwned)", f"[red]Hata: {b.get('message')}[/red]")
    else:
        breach_text = f"[bold red]{b.get('count')} adet veri ihlalinde bulundu![/bold red]" if b.get("breached") else "[bold green]Sızıntı bulunamadı.[/bold green]"
        table.add_row("Veri Sızıntısı (HaveIBeenPwned)", breach_text)
        
    console.print(table)
    
    # Detail breaches if they exist
    if b.get("status") == "success" and b.get("breached"):
        table_breaches = Table(title="Tespit Edilen Veri İhlalleri", show_header=True, header_style="bold red")
        table_breaches.add_column("Platform", style="yellow")
        table_breaches.add_column("Tarih", style="cyan")
        table_breaches.add_column("Domain", style="white")
        for br in b.get("breaches", []):
            table_breaches.add_row(br.get("title"), br.get("date"), br.get("domain") or "Bilinmiyor")
        console.print(table_breaches)
    console.print()

def execute_recon(domain_target=None, ip_target=None, email_target=None, output_path=None, hibp_key=None, save_reports=True):
    """Run specified recon operations and optionally write reports."""
    report_data = {
        "domain": None,
        "ip": None,
        "email": None,
        "timestamp": datetime.now().isoformat()
    }
    
    # Run Domain
    if domain_target:
        with console.status(f"[bold green]'{domain_target}' için Domain Recon yürütülüyor...") as status:
            report_data["domain"] = run_domain_recon(domain_target)
        format_domain_on_terminal(report_data["domain"])
        
    # Run IP
    if ip_target:
        with console.status(f"[bold green]'{ip_target}' için IP Recon yürütülüyor...") as status:
            report_data["ip"] = run_ip_recon(ip_target)
        format_ip_on_terminal(report_data["ip"])
        
    # Run Email
    if email_target:
        with console.status(f"[bold green]'{email_target}' için E-posta Recon yürütülüyor...") as status:
            report_data["email"] = run_email_recon(email_target, hibp_key=hibp_key)
        format_email_on_terminal(report_data["email"])

    # Reports Generation
    if save_reports and (domain_target or ip_target or email_target):
        if not output_path:
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_path = os.path.join("reports", f"osint_report_{ts}")
            
        json_file = output_path if output_path.endswith(".json") else f"{output_path}.json"
        html_file = output_path.replace(".json", ".html") if output_path.endswith(".json") else f"{output_path}.html"
        
        # Write JSON
        if generate_json_report(report_data, json_file):
            console.print(f"[bold green][+][/bold green] JSON raporu kaydedildi: [bold white]{json_file}[/bold white]")
        # Write HTML
        if generate_html_report(report_data, html_file):
            console.print(f"[bold green][+][/bold green] HTML raporu kaydedildi: [bold white]{html_file}[/bold white]")
            
    return report_data

def run_interactive_menu():
    """Main interactive terminal loop using rich prompts."""
    # Read environment HIBP key if available
    hibp_key = os.environ.get("HIBP_API_KEY")
    
    while True:
        console.clear()
        print_banner()
        
        console.print("[bold yellow]Lütfen gerçekleştirmek istediğiniz işlemi seçin:[/bold yellow]")
        console.print("[bold cyan]1.[/bold cyan] Domain Reconnaissance (DNS, WHOIS, SSL, Subdomain, Tech)")
        console.print("[bold cyan]2.[/bold cyan] IP Reconnaissance (Konum, ASN, Port Tarama, Banner Grab)")
        console.print("[bold cyan]3.[/bold cyan] E-posta Reconnaissance (Format, MX, Geçici E-posta, Sızıntı)")
        console.print("[bold cyan]4.[/bold cyan] Tam Keşif Modu (Domain + IP + E-posta)")
        console.print("[bold cyan]5.[/bold cyan] Ayarlar & HaveIBeenPwned Yapılandırması")
        console.print("[bold cyan]6.[/bold cyan] Çıkış")
        console.print()
        
        choice = IntPrompt.ask("[bold green]Seçiminiz (1-6)[/bold green]", choices=[1, 2, 3, 4, 5, 6], default=1)
        
        if choice == 6:
            console.print("\n[bold red]OSINT Toolkit Kapatılıyor. Güvenli kalın![/bold red]")
            sys.exit(0)
            
        elif choice == 1:
            domain = Prompt.ask("\n[bold cyan]Araştırmak istediğiniz domain adını girin (Örn: google.com)[/bold cyan]")
            execute_recon(domain_target=domain, hibp_key=hibp_key)
            Prompt.ask("\nDevam etmek için [bold green]ENTER[/bold green] tuşuna basın...")
            
        elif choice == 2:
            ip_val = Prompt.ask("\n[bold cyan]Araştırmak istediğiniz IP adresi veya domaini girin (Örn: 8.8.8.8 veya dns.google)[/bold cyan]")
            execute_recon(ip_target=ip_val, hibp_key=hibp_key)
            Prompt.ask("\nDevam etmek için [bold green]ENTER[/bold green] tuşuna basın...")
            
        elif choice == 3:
            email = Prompt.ask("\n[bold cyan]Araştırmak istediğiniz e-posta adresini girin (Örn: test@example.com)[/bold cyan]")
            execute_recon(email_target=email, hibp_key=hibp_key)
            Prompt.ask("\nDevam etmek için [bold green]ENTER[/bold green] tuşuna basın...")
            
        elif choice == 4:
            domain = Prompt.ask("\n[bold cyan]Domain adını girin (İstemiyorsanız boş bırakın)[/bold cyan]", default="")
            ip_val = Prompt.ask("[bold cyan]IP adresi / Hostname girin (İstemiyorsanız boş bırakın)[/bold cyan]", default="")
            email = Prompt.ask("[bold cyan]E-posta adresi girin (İstemiyorsanız boş bırakın)[/bold cyan]", default="")
            
            d_param = domain if domain.strip() else None
            i_param = ip_val if ip_val.strip() else None
            e_param = email if email.strip() else None
            
            if not d_param and not i_param and not e_param:
                console.print("[bold red]Hata: En az bir adet hedef belirtmelisiniz![/bold red]")
            else:
                execute_recon(domain_target=d_param, ip_target=i_param, email_target=e_param, hibp_key=hibp_key)
            Prompt.ask("\nDevam etmek için [bold green]ENTER[/bold green] tuşuna basın...")
            
        elif choice == 5:
            console.print("\n[bold yellow]--- Ayarlar ---[/bold yellow]")
            console.print(f"Mevcut HIBP API Anahtarı: {f'[green]Yüklendi (***{hibp_key[-4:]})[/green]' if hibp_key else '[red]Yüklenmedi (Veri sızıntısı taraması atlanacaktır)[/red]'}")
            new_key = Prompt.ask("[bold cyan]Yeni HIBP API Anahtarı girin (Silmek için 'clear', değiştirmemek için boş bırakın)[/bold cyan]", default="")
            if new_key.strip():
                if new_key.strip().lower() == 'clear':
                    hibp_key = None
                    console.print("[bold red]API Anahtarı silindi.[/bold red]")
                else:
                    hibp_key = new_key.strip()
                    console.print("[bold green]API Anahtarı bu oturum için başarıyla tanımlandı.[/bold green]")
            Prompt.ask("\nDevam etmek için [bold green]ENTER[/bold green] tuşuna basın...")

def main():
    """Parsing CLI arguments. If no arguments are provided, launch interactive menu."""
    parser = argparse.ArgumentParser(
        description="OSINT Toolkit - Profesyonel Pasif ve Aktif İstihbarat Toplama Aracı",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Örnekler:\n"
               "  python src/osint.py --domain example.com\n"
               "  python src/osint.py --ip 93.184.216.34 -o reports/custom_report\n"
               "  python src/osint.py --email test@gmail.com --hibp-key YOUR_API_KEY\n"
               "  python src/osint.py (İnteraktif Terminal Arayüzü)"
    )
    
    parser.add_argument("-d", "--domain", help="Hedef domain araştırması (WHOIS, DNS, SSL, Subdomain, Teknoloji)")
    parser.add_argument("-i", "--ip", help="Hedef IP coğrafi konum, ASN, port tarama ve banner grab")
    parser.add_argument("-e", "--email", help="Hedef e-posta doğrulama, MX kaydı ve veri sızıntısı taraması")
    parser.add_argument("-o", "--output", help="Raporların kaydedileceği dosya yolu ve adı (Örn: reports/hedef_rapor)")
    parser.add_argument("--hibp-key", help="HaveIBeenPwned API Anahtarı (Belirtilmezse HIBP_API_KEY çevre değişkeni aranır)")
    parser.add_argument("--no-report", action="store_true", help="JSON ve HTML raporlarının üretilmesini engeller")
    
    args = parser.parse_args()
    
    # If no flags are specified, launch interactive menu
    if not (args.domain or args.ip or args.email):
        run_interactive_menu()
    else:
        # Running in CLI execution mode
        print_banner()
        hibp = args.hibp_key or os.environ.get("HIBP_API_KEY")
        execute_recon(
            domain_target=args.domain,
            ip_target=args.ip,
            email_target=args.email,
            output_path=args.output,
            hibp_key=hibp,
            save_reports=not args.no_report
        )

if __name__ == "__main__":
    main()
