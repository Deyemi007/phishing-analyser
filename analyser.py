import email
import re
import datetime
from email import policy
from email.parser import BytesParser, Parser

def extract_headers(msg):
    print("\n" + "="*55)
    print("         PHISHING EMAIL TRIAGE REPORT")
    print("="*55)
    print(f"  Date Analysed : {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("-"*55)
    print("[HEADERS]")
    print(f"  From         : {msg.get('From', 'N/A')}")
    print(f"  Reply-To     : {msg.get('Reply-To', 'N/A')}")
    print(f"  Return-Path  : {msg.get('Return-Path', 'N/A')}")
    print(f"  To           : {msg.get('To', 'N/A')}")
    print(f"  Subject      : {msg.get('Subject', 'N/A')}")
    print(f"  Date         : {msg.get('Date', 'N/A')}")

def check_spoofing(msg):
    print("\n[SPOOFING CHECK]")
    from_addr = msg.get('From', '')
    reply_to  = msg.get('Reply-To', '')
    return_path = msg.get('Return-Path', '')

    if reply_to and reply_to.strip() != from_addr.strip():
        print(f"  [!] MISMATCH: From and Reply-To are different!")
        print(f"      From     : {from_addr}")
        print(f"      Reply-To : {reply_to}")
    else:
        print(f"  [OK] From and Reply-To match")

    if return_path and return_path.strip() not in from_addr:
        print(f"  [!] MISMATCH: Return-Path differs from From address")
        print(f"      Return-Path : {return_path}")
    else:
        print(f"  [OK] Return-Path looks consistent")

def check_authentication(msg):
    print("\n[EMAIL AUTHENTICATION]")
    auth_results = msg.get('Authentication-Results', '')
    received_spf = msg.get('Received-SPF', '')

    if auth_results:
        spf  = 'pass' if 'spf=pass'  in auth_results.lower() else 'FAIL/MISSING'
        dkim = 'pass' if 'dkim=pass' in auth_results.lower() else 'FAIL/MISSING'
        dmarc= 'pass' if 'dmarc=pass'in auth_results.lower() else 'FAIL/MISSING'
        print(f"  SPF  : {spf}")
        print(f"  DKIM : {dkim}")
        print(f"  DMARC: {dmarc}")
    elif received_spf:
        status = 'pass' if 'pass' in received_spf.lower() else 'FAIL/MISSING'
        print(f"  SPF  : {status}")
        print(f"  DKIM : Not available")
        print(f"  DMARC: Not available")
    else:
        print("  [!] No authentication headers found - HIGH RISK")

def extract_urls(body):
    print("\n[URLs FOUND IN EMAIL BODY]")
    urls = re.findall(r'https?://[^\s<>"\']+', body)
    if urls:
        for url in set(urls):
            print(f"  -> {url}")
    else:
        print("  No URLs found")
    return urls

def check_keywords(body):
    print("\n[SUSPICIOUS KEYWORD CHECK]")
    keywords = [
        'urgent', 'verify', 'password', 'login', 'suspended',
        'account', 'click here', 'confirm', 'update your',
        'limited time', 'act now', 'unusual activity', 'unauthorised',
        'validate', 'expires', 'immediate', 'security alert'
    ]
    found = [kw for kw in keywords if kw.lower() in body.lower()]
    if found:
        print(f"  [!] Suspicious keywords detected: {', '.join(found)}")
    else:
        print("  [OK] No suspicious keywords found")
    return found

def save_report(msg, urls, keywords, filename):
    report_name = f"triage_report_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
    with open(report_name, 'w') as f:
        f.write("="*55 + "\n")
        f.write("       PHISHING EMAIL TRIAGE REPORT\n")
        f.write("="*55 + "\n")
        f.write(f"File Analysed : {filename}\n")
        f.write(f"Date          : {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write("-"*55 + "\n")
        f.write(f"From          : {msg.get('From', 'N/A')}\n")
        f.write(f"Reply-To      : {msg.get('Reply-To', 'N/A')}\n")
        f.write(f"Return-Path   : {msg.get('Return-Path', 'N/A')}\n")
        f.write(f"Subject       : {msg.get('Subject', 'N/A')}\n")
        f.write(f"Date          : {msg.get('Date', 'N/A')}\n")
        f.write("-"*55 + "\n")
        f.write(f"URLs Found    : {len(urls)}\n")
        for url in urls:
            f.write(f"  -> {url}\n")
        f.write(f"Keywords Hit  : {', '.join(keywords) if keywords else 'None'}\n")
        f.write("="*55 + "\n")
    print(f"\n  [+] Report saved to: {report_name}")

def get_body(msg):
    body = ""
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() == 'text/plain':
                body += part.get_payload(decode=True).decode(errors='ignore')
    else:
        body = msg.get_payload(decode=True).decode(errors='ignore')
    return body

def main():
    print("\n" + "="*55)
    print("       PYTHON PHISHING EMAIL ANALYSER v1.0")
    print("="*55)
    filename = input("\nEnter path to email file (.eml): ").strip()

    try:
        with open(filename, 'rb') as f:
            msg = BytesParser(policy=policy.default).parse(f)
    except FileNotFoundError:
        print(f"\n  [ERROR] File not found: {filename}")
        return

    body = get_body(msg)
    extract_headers(msg)
    check_spoofing(msg)
    check_authentication(msg)
    urls = extract_urls(body)
    keywords = check_keywords(body)
    save_report(msg, urls, keywords, filename)
    print("\n" + "="*55)
    print("  Analysis complete!")
    print("="*55 + "\n")

main()