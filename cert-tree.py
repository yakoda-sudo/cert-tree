#!/usr/bin/env python3
import sys
import subprocess
import re
from datetime import datetime
import shlex

def get_color(color_code):
    if sys.stdout.isatty():
        return f"\033[{color_code}m"
    return ""

RESET = get_color("0")
RED = get_color("31")
GREEN = get_color("32")
YELLOW = get_color("33")
BOLD = get_color("1")
CYAN = get_color("36")

def parse_date(date_str):
    # formats like: Mar 15 00:00:00 2024 GMT
    try:
        return datetime.strptime(date_str, "%b %d %H:%M:%S %Y %Z")
    except ValueError:
        return None

def get_cert_details(pem_blob):
    """Pipes a single PEM block to openssl x509 to get details."""
    cmd = ["openssl", "x509", "-noout", "-subject", "-issuer", "-enddate", "-fingerprint", "-sha1"]
    result = subprocess.run(cmd, input=pem_blob, capture_output=True, text=True)
    
    details = {}
    for line in result.stdout.splitlines():
        if line.startswith("subject="):
            # Clean up the bulky subject string to get the Common Name (CN)
            subject_raw = line[8:].strip()
            # Try to extract just the CN if possible for cleaner title
            cn_match = re.search(r"CN\s*=\s*([^/,]+)", subject_raw)
            details['subject_cn'] = cn_match.group(1) if cn_match else subject_raw
            details['subject_raw'] = subject_raw
        elif line.startswith("issuer="):
            issuer_raw = line[7:].strip()
            cn_match = re.search(r"CN\s*=\s*([^/,]+)", issuer_raw)
            details['issuer_cn'] = cn_match.group(1) if cn_match else issuer_raw
        elif line.startswith("notAfter="):
            date_str = line.split("=")[1].strip()
            details['expiry_str'] = date_str
            details['expiry_date'] = parse_date(date_str)
        elif line.startswith("SHA1 Fingerprint="):
            details['fingerprint'] = line.split("=")[1].strip()
            
    return details

def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <domain> [port]")
        sys.exit(1)

    domain = sys.argv[1]
    port = sys.argv[2] if len(sys.argv) > 2 else "443"

    print(f"{BOLD}Checking chain for {CYAN}{domain}:{port}{RESET}...")

    # Run openssl s_client
    cmd = f"openssl s_client -connect {domain}:{port} -showcerts -servername {domain}"
    process = subprocess.Popen(shlex.split(cmd), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    
    # We send "Q" to quit the connection immediately after handshake so it doesn't hang
    stdout, stderr = process.communicate(input="Q\n")
    
    output = stdout + stderr

    # 1. Parse Global Verification Status
    verify_match = re.search(r"Verify return code: (.+)", output)
    verify_status = verify_match.group(1) if verify_match else "Unknown"
    
    if "ok (0)" in verify_status.lower():
        status_color = GREEN
    else:
        status_color = RED

    print(f"Global Verify Status: {status_color}{verify_status}{RESET}")
    print(f"{'-'*60}\n")

    # 2. Extract Certificates
    cert_pattern = re.compile(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.DOTALL)
    certs = cert_pattern.findall(output)

    if not certs:
        print(f"{RED}No certificates found. Check connection or hostname.{RESET}")
        print(f"Error output: {stderr}")
        return

    # 3. Analyze and Print Tree
    for i, cert_pem in enumerate(certs):
        data = get_cert_details(cert_pem)
        
        # Analyze Expiry
        days_left = (data['expiry_date'] - datetime.now()).days if data.get('expiry_date') else 0
        if days_left < 0:
            date_display = f"{RED}EXPIRED ({days_left} days ago){RESET}"
        elif days_left < 30:
            date_display = f"{YELLOW}Expires soon ({days_left} days left){RESET}"
        else:
            date_display = f"{GREEN}Valid ({days_left} days left){RESET}"

        # Analyze Trust (Self-Signed)
        is_self_signed = data.get('subject_raw') == data.get('issuer_raw')
        type_str = f"{YELLOW}[SELF-SIGNED]{RESET}" if is_self_signed else f"[Depth {i}]"
        
        # Tree Formatting
        prefix = " └─ " if i > 0 else " 📁 "
        indent = "    " * i
        
        print(f"{indent}{prefix}{BOLD}{data.get('subject_cn', 'Unknown')}{RESET} {type_str}")
        print(f"{indent}    {BOLD}Issuer:{RESET} {data.get('issuer_cn', 'Unknown')}")
        print(f"{indent}    {BOLD}Expiry:{RESET} {data.get('expiry_str')} | {date_display}")
        print(f"{indent}    {BOLD}Fingerprint:{RESET} {data.get('fingerprint', 'N/A')}")
        print("")

if __name__ == "__main__":
    main()
