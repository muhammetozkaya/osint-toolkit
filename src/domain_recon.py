import socket
import ssl
import re
import urllib.parse
from datetime import datetime
import concurrent.futures
import requests
import dns.resolver
import whois

def clean_whois_date(date_val):
    """Normalize WHOIS dates which can be list of datetimes, single datetime, or string."""
    if not date_val:
        return None
    if isinstance(date_val, list):
        # Take the first date in the list
        date_val = date_val[0]
    if isinstance(date_val, datetime):
        return date_val.isoformat()
    return str(date_val)

def query_whois(domain):
    """Retrieve WHOIS information for the domain."""
    try:
        w = whois.whois(domain)
        # normalize results since whois fields can be highly inconsistent
        return {
            "status": "success",
            "domain_name": w.domain_name if isinstance(w.domain_name, str) else (w.domain_name[0] if isinstance(w.domain_name, list) else domain),
            "registrar": w.registrar,
            "creation_date": clean_whois_date(w.creation_date),
            "expiration_date": clean_whois_date(w.expiration_date),
            "updated_date": clean_whois_date(w.updated_date),
            "name_servers": w.name_servers if isinstance(w.name_servers, list) else [w.name_servers] if w.name_servers else [],
            "emails": w.emails if isinstance(w.emails, list) else [w.emails] if w.emails else [],
            "org": w.org,
            "country": w.country
        }
    except Exception as e:
        return {
            "status": "error",
            "message": f"WHOIS query failed: {str(e)}"
        }

def query_dns(domain):
    """Query standard DNS records (A, MX, NS, TXT)."""
    results = {}
    record_types = ["A", "MX", "NS", "TXT"]
    
    for r_type in record_types:
        results[r_type] = []
        try:
            answers = dns.resolver.resolve(domain, r_type)
            for rdata in answers:
                if r_type == "MX":
                    results[r_type].append(f"{rdata.preference} {rdata.exchange.to_text().rstrip('.')}")
                elif r_type in ("NS", "CNAME"):
                    results[r_type].append(rdata.target.to_text().rstrip('.'))
                else:
                    results[r_type].append(rdata.to_text().strip('"'))
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            pass
        except Exception as e:
            results[r_type] = [f"Error: {str(e)}"]
            
    return results

def get_passive_subdomains(domain):
    """Discover subdomains passively using crt.sh certificate transparency logs."""
    subdomains = set()
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        response = requests.get(url, headers={"User-Agent": "OSINT-Toolkit/1.0"}, timeout=15)
        if response.status_code == 200:
            data = response.json()
            for entry in data:
                name = entry.get("name_value", "")
                # Names can be newline separated or wildcard
                for sub in name.split("\n"):
                    sub = sub.strip().lower()
                    if sub.endswith(f".{domain}") and not sub.startswith("*."):
                        subdomains.add(sub)
    except Exception:
        pass
    return sorted(list(subdomains))

def check_single_subdomain(sub, domain):
    """Helper to check DNS resolution for a single subdomain."""
    full_domain = f"{sub}.{domain}"
    try:
        dns.resolver.resolve(full_domain, "A")
        return full_domain
    except Exception:
        return None

def get_active_subdomains(domain, custom_wordlist=None):
    """Discover subdomains actively using DNS resolution on a list of common subdomains."""
    wordlist = custom_wordlist or [
        "www", "mail", "ftp", "admin", "dev", "staging", "api", "portal", "blog", 
        "test", "support", "webmail", "vpn", "secure", "dns", "m", "shop", "cloud", 
        "app", "cpanel", "whm", "autodiscover", "email", "git", "gitlab", "jenkins"
    ]
    resolved = []
    # Query concurrently for fast performance
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
        futures = {executor.submit(check_single_subdomain, sub, domain): sub for sub in wordlist}
        for future in concurrent.futures.as_completed(futures):
            res = future.result()
            if res:
                resolved.append(res)
    return sorted(resolved)

def get_ssl_info(domain):
    """Fetch and parse SSL certificate information from port 443."""
    try:
        context = ssl.create_default_context()
        # Do not verify to ensure we can fetch expired/self-signed certificates
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        
        with socket.create_connection((domain, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert(binary_form=True)
                # Need to run with verification or parsing binary form if we want detailed cert info
                # getpeercert() returns empty dict if verify_mode is CERT_NONE, unless we load it or use pyOpenSSL/ssl
                # So we connect with verification active first, if it fails we retry with verify_mode=CERT_NONE
                
        # Try getting certified details with validation enabled
        context_verify = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=5) as sock:
            with context_verify.wrap_socket(sock, server_hostname=domain) as ssock:
                cert_dict = ssock.getpeercert()
                
        if cert_dict:
            # Parse fields
            subject = dict(x[0] for x in cert_dict.get('subject', []))
            issuer = dict(x[0] for x in cert_dict.get('issuer', []))
            
            # Dates
            not_before_str = cert_dict.get('notBefore')
            not_after_str = cert_dict.get('notAfter')
            
            def parse_ssl_date(date_str):
                if not date_str:
                    return None
                try:
                    return datetime.strptime(date_str, "%b %d %H:%M:%S %Y %Z").isoformat()
                except ValueError:
                    return date_str
            
            return {
                "status": "success",
                "subject_cn": subject.get('commonName'),
                "subject_o": subject.get('organizationName'),
                "issuer_cn": issuer.get('commonName'),
                "issuer_o": issuer.get('organizationName'),
                "not_before": parse_ssl_date(not_before_str),
                "not_after": parse_ssl_date(not_after_str),
                "serial_number": cert_dict.get('serialNumber'),
                "version": cert_dict.get('version'),
                "san": [alt[1] for alt in cert_dict.get('subjectAltName', []) if alt[0] == 'DNS']
            }
    except Exception as e:
        # Retry logic or fail gracefully
        return {
            "status": "error",
            "message": f"SSL connection/certificate reading failed: {str(e)}"
        }

def detect_technologies(domain):
    """Analyze HTTP/HTTPS headers and basic content indicators for technology detection."""
    techs = []
    headers_info = {}
    
    # Try HTTPS first, fallback to HTTP
    urls = [f"https://{domain}", f"http://{domain}"]
    response = None
    final_url = None
    
    for url in urls:
        try:
            response = requests.get(url, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) OSINT-Toolkit/1.0"}, timeout=5, allow_redirects=True)
            final_url = response.url
            break
        except Exception:
            continue
            
    if response is None:
        return {
            "status": "error",
            "message": "Target web server is unreachable on ports 80/443.",
            "detected_techs": []
        }
        
    headers = response.headers
    body = response.text.lower()
    
    # Extract important headers
    for h in ["Server", "X-Powered-By", "X-AspNet-Version", "Via", "X-Cache", "Set-Cookie"]:
        if h in headers:
            headers_info[h] = headers[h]
            
    # Check Server Header
    server = headers.get("Server", "").lower()
    if "apache" in server:
        techs.append("Apache HTTP Server")
    if "nginx" in server:
        techs.append("Nginx")
    if "cloudflare" in server:
        techs.append("Cloudflare CDN")
    if "iis" in server or "microsoft-iis" in server:
        techs.append("Microsoft IIS Server")
    if "litespeed" in server:
        techs.append("LiteSpeed Web Server")
        
    # Check X-Powered-By Header
    powered = headers.get("X-Powered-By", "").lower()
    if "php" in powered:
        techs.append("PHP")
    if "asp.net" in powered or "aspnet" in powered:
        techs.append("ASP.NET")
        
    # Check Cookies
    cookies = headers.get("Set-Cookie", "").lower()
    if "phpsessid" in cookies:
        techs.append("PHP (Session Cookie)")
    if "jsessionid" in cookies:
        techs.append("Java (JSESSIONID)")
    if "csrftoken" in cookies or "sessionid" in cookies:
        techs.append("Django / Python Framework")
    if "wp-settings" in cookies or "wordpress_" in cookies:
        techs.append("WordPress CMS")
        
    # Check HTML body indicators
    if "wp-content" in body or "wp-includes" in body:
        techs.append("WordPress CMS")
    if "bootstrap" in body:
        techs.append("Bootstrap CSS Framework")
    if "jquery" in body:
        techs.append("jQuery JS Library")
    if "react" in body or "_reactroot" in body:
        techs.append("React JS Framework")
    if "vue" in body:
        techs.append("Vue.js Framework")
    if "angular" in body:
        techs.append("Angular JS Framework")
    if "google analytics" in body or "gtag" in body or "ua-" in body:
        techs.append("Google Analytics")
        
    return {
        "status": "success",
        "url": final_url,
        "status_code": response.status_code,
        "headers": headers_info,
        "detected_techs": sorted(list(set(techs)))
    }

def run_domain_recon(domain):
    """Orchestrate and consolidate all domain reconnaissance checks."""
    # Strip URL formatting (e.g. https://www.example.com -> example.com)
    cleaned_domain = domain.strip()
    if "://" in cleaned_domain:
        cleaned_domain = urllib.parse.urlparse(cleaned_domain).netloc
    # Strip any path details
    cleaned_domain = cleaned_domain.split('/')[0].split(':')[0]
    
    return {
        "domain": cleaned_domain,
        "whois": query_whois(cleaned_domain),
        "dns": query_dns(cleaned_domain),
        "subdomains_passive": get_passive_subdomains(cleaned_domain),
        "subdomains_active": get_active_subdomains(cleaned_domain),
        "ssl": get_ssl_info(cleaned_domain),
        "tech": detect_technologies(cleaned_domain),
        "timestamp": datetime.now().isoformat()
    }
