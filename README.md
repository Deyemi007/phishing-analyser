# Python Phishing Email Analyser

A command-line phishing email triage tool built in Python.
Analyses .eml files for indicators of phishing and produces a structured triage report.

## Features
- Extracts and displays key email headers (From, Reply-To, Return-Path)
- Detects spoofing by comparing From vs Reply-To vs Return-Path
- Checks SPF, DKIM and DMARC authentication results
- Extracts all URLs from the email body
- Flags suspicious phishing keywords
- Exports a timestamped triage report to .txt

## How to Run

python3 analyser.py

## Example Output

[SPOOFING CHECK]
  [!] MISMATCH: From and Reply-To are different!
[EMAIL AUTHENTICATION]
  SPF  : FAIL/MISSING
  DKIM : FAIL/MISSING
  DMARC: FAIL/MISSING
[URLs FOUND IN EMAIL BODY]
  -> http://paypal-secure-login.suspicious-domain.com/verify
[SUSPICIOUS KEYWORD CHECK]
  [!] Suspicious keywords detected: urgent, verify, suspended...

## Technologies Used
- Python 3
- Email parsing (email, BytesParser)
- Regex for URL extraction
- Header analysis and authentication checks

## Author
Deyemis