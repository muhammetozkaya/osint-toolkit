import socket
import requests
import concurrent.futures
from datetime import datetime

COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    139: "NetBIOS",
    443: "HTTPS",
    445: "SMB",
    1433: "MSSQL",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    8080: "HTTP-Alt"
}

def resolve_host_to_ip(target):
    """Resolve a target string (which could be a domain or IP) to an IP address."""
    target = target.strip()
    # Check if target is already an IP address
    try:
        socket.inet_aton(target)
        return target
    except socket.error:
        # Not a valid IPv4 address, treat as hostname and resolve
        try:
            return socket.gethostbyname(target)
        except Exception:
            return None

def query_geoip(ip):
    """Retrieve geolocation and ASN information from ip-api.com."""
    try:
        response = requests.get(f"http://ip-api.com/json/{ip}", headers={"User-Agent": "OSINT-Toolkit/1.0"}, timeout=10)
        if response.status_code == 200:
            data = response.json()
            if data.get("status") == "success":
                return {
                    "status": "success",
                    "country": data.get("country"),
                    "country_code": data.get("countryCode"),
                    "region": data.get("regionName"),
                    "city": data.get("city"),
                    "zip": data.get("zip"),
                    "lat": data.get("lat"),
                    "lon": data.get("lon"),
                    "timezone": data.get("timezone"),
                    "isp": data.get("isp"),
                    "org": data.get("org"),
                    "asn": data.get("as")
                }
            else:
                return {
                    "status": "error",
                    "message": f"API Error: {data.get('message', 'Unknown error')}"
                }
    except Exception as e:
        return {
            "status": "error",
            "message": f"GeoIP query failed: {str(e)}"
        }
    return {"status": "error", "message": "Failed to retrieve IP geolocation."}

def query_reverse_dns(ip):
    """Perform a reverse DNS lookup on the IP address."""
    try:
        hostname, _, _ = socket.gethostbyaddr(ip)
        return {
            "status": "success",
            "hostname": hostname
        }
    except socket.herror:
        return {
            "status": "not_found",
            "message": "No reverse DNS record found for this IP."
        }
    except Exception as e:
        return {
            "status": "error",
            "message": f"Reverse DNS query failed: {str(e)}"
        }

def grab_banner(ip, port, timeout=2.0):
    """Attempt to grab service banner for open ports."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((ip, port))
            
            # For web ports, we must send a request to get response headers
            if port in [80, 443, 8080]:
                if port == 443:
                    # For HTTPS, we will just say HTTPS since raw socket requires SSL handshake
                    # We can fetch via SSL wrap, or let detect_technologies handle it.
                    # But we'll try a basic SSL wrap connection to get cert/headers if possible.
                    import ssl
                    context = ssl.create_default_context()
                    context.check_hostname = False
                    context.verify_mode = ssl.CERT_NONE
                    with context.wrap_socket(sock, server_hostname=ip) as ssock:
                        ssock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                        response = ssock.recv(1024).decode('utf-8', errors='ignore')
                        # Extract first line or Server header
                        for line in response.split("\r\n"):
                            if line.startswith("Server:") or line.startswith("HTTP/"):
                                return line.strip()
                        return "HTTPS Web Service"
                else:
                    sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                    response = sock.recv(1024).decode('utf-8', errors='ignore')
                    for line in response.split("\r\n"):
                        if line.startswith("Server:") or line.startswith("HTTP/"):
                            return line.strip()
                    return "HTTP Web Service"
                    
            # For standard services, read the greeting banner (if any)
            # Some services require client to send data first (e.g. SMTP requires EHLO sometimes, but usually sends banner)
            # We wait briefly and try to read
            try:
                banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
                if banner:
                    # Clean up long lines / control characters
                    banner_cleaned = re.sub(r'[\x00-\x1F\x7F-\x9F]', '', banner)
                    return banner_cleaned[:150]
            except socket.timeout:
                # If it times out, try to send a probe
                if port == 21:  # FTP
                    sock.sendall(b"USER anonymous\r\n")
                elif port == 25:  # SMTP
                    sock.sendall(b"EHLO localhost\r\n")
                elif port == 3306:  # MySQL (sometimes sends greeting, but let's try reading)
                    pass
                try:
                    banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
                    if banner:
                        banner_cleaned = re.sub(r'[\x00-\x1F\x7F-\x9F]', '', banner)
                        return banner_cleaned[:150]
                except Exception:
                    pass
                    
            return "Service active (no banner returned)"
    except Exception:
        return "Unknown service"

def scan_port(ip, port, timeout=1.5):
    """Scan a single port and grab banner if open."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((ip, port))
            if result == 0:
                # Port is open, grab banner
                banner = grab_banner(ip, port, timeout)
                return {
                    "port": port,
                    "service": COMMON_PORTS.get(port, "Unknown"),
                    "status": "open",
                    "banner": banner
                }
    except Exception:
        pass
    return None

def scan_ports_concurrent(ip, ports_to_scan=None):
    """Perform concurrent port scanning on the IP address."""
    ports = ports_to_scan or list(COMMON_PORTS.keys())
    open_ports = []
    
    # Run with thread pool for rapid response
    with concurrent.futures.ThreadPoolExecutor(max_workers=15) as executor:
        futures = {executor.submit(scan_port, ip, port): port for port in ports}
        for future in concurrent.futures.as_completed(futures):
            res = future.result()
            if res:
                open_ports.append(res)
                
    return sorted(open_ports, key=lambda x: x["port"])

def run_ip_recon(target):
    """Orchestrate IP address reconnaissance."""
    ip = resolve_host_to_ip(target)
    if not ip:
        return {
            "target": target,
            "status": "error",
            "message": f"Could not resolve host '{target}' to an IP address."
        }
        
    return {
        "target": target,
        "ip": ip,
        "geoip": query_geoip(ip),
        "reverse_dns": query_reverse_dns(ip),
        "ports": scan_ports_concurrent(ip),
        "timestamp": datetime.now().isoformat()
    }
import re
