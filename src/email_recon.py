import re
import os
import requests
import dns.resolver
from datetime import datetime

# Comprehensive list of common disposable email domains
DISPOSABLE_DOMAINS = {
    "mailinator.com", "yopmail.com", "guerrillamail.com", "guerrillamail.net", 
    "guerrillamail.org", "guerrillamail.biz", "guerrillamail.co", "guerrillamail.de",
    "tempmail.com", "temp-mail.org", "10minutemail.com", "10minutemail.net", 
    "sharklasers.com", "guerrillamailblock.com", "guerrillamail.de", "spam4.me",
    "grr.la", "pokemail.net", "getairmail.com", "tempmailaddress.com", 
    "dispostable.com", "maildrop.cc", "mohmal.com", "mohmal.net", "generator.email", 
    "fakeinbox.com", "mailnesia.com", "sendspace.com", "trashmail.com", "trashmail.net",
    "mintemail.com", "mytrashmail.com", "mailcatch.com", "discard.email", "owlymail.com"
}

def validate_email_format(email):
    """Validate email syntax using a standard RFC 5322 regex."""
    regex = r"^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$"
    return re.match(regex, email) is not None

def check_mx_records(domain):
    """Check if the email's domain has valid MX records."""
    try:
        answers = dns.resolver.resolve(domain, "MX")
        mx_servers = []
        for rdata in answers:
            mx_servers.append(f"{rdata.preference} {rdata.exchange.to_text().rstrip('.')}")
        return {
            "has_mx": len(mx_servers) > 0,
            "servers": mx_servers
        }
    except Exception as e:
        return {
            "has_mx": False,
            "servers": [],
            "error": str(e)
        }

def is_disposable_email(domain):
    """Check if the domain belongs to a known disposable email provider."""
    return domain.lower() in DISPOSABLE_DOMAINS

def check_hibp_breaches(email, api_key=None):
    """Query HaveIBeenPwned API for data breaches matching the email address."""
    key = api_key or os.environ.get("HIBP_API_KEY")
    if not key:
        return {
            "status": "skipped",
            "message": "HIBP API key is missing. Set HIBP_API_KEY environment variable or pass --hibp-key to run breach checks."
        }
        
    url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}?truncateResponse=false"
    headers = {
        "hibp-api-key": key,
        "user-agent": "OSINT-Toolkit/1.0"
    }
    
    try:
        # HIBP requires a small delay if querying repeatedly, but standard lookup will suffice
        response = requests.get(url, headers=headers, timeout=10)
        
        if response.status_code == 200:
            breaches = response.json()
            formatted_breaches = []
            for b in breaches:
                formatted_breaches.append({
                    "name": b.get("Name"),
                    "title": b.get("Title"),
                    "domain": b.get("Domain"),
                    "date": b.get("BreachDate"),
                    "dataclasses": b.get("DataClasses", []),
                    "description": re.sub('<[^<]+?>', '', b.get("Description", "")) # strip HTML tags
                })
            return {
                "status": "success",
                "breached": True,
                "count": len(formatted_breaches),
                "breaches": formatted_breaches
            }
        elif response.status_code == 404:
            return {
                "status": "success",
                "breached": False,
                "count": 0,
                "breaches": []
            }
        elif response.status_code == 401:
            return {
                "status": "error",
                "message": "Unauthorized: Invalid HaveIBeenPwned API key."
            }
        elif response.status_code == 429:
            return {
                "status": "error",
                "message": "Rate limited by HaveIBeenPwned API. Try again in a few seconds."
            }
        else:
            return {
                "status": "error",
                "message": f"Unexpected response code from HIBP: {response.status_code}"
            }
    except Exception as e:
        return {
            "status": "error",
            "message": f"Connection to HaveIBeenPwned API failed: {str(e)}"
        }

def run_email_recon(email, hibp_key=None):
    """Orchestrate email address reconnaissance."""
    cleaned_email = email.strip()
    
    if not validate_email_format(cleaned_email):
        return {
            "email": cleaned_email,
            "format_valid": False,
            "status": "error",
            "message": "Invalid email syntax format."
        }
        
    parts = cleaned_email.split("@")
    domain = parts[-1]
    
    return {
        "email": cleaned_email,
        "format_valid": True,
        "domain": domain,
        "mx": check_mx_records(domain),
        "disposable": is_disposable_email(domain),
        "breach_check": check_hibp_breaches(cleaned_email, api_key=hibp_key),
        "timestamp": datetime.now().isoformat()
    }
