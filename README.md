# PhishGuard India
Explainable phishing URL & email analyzer focused on Indian bank / UPI / payment-brand impersonation.
Pure Python 3.10+ standard library. No installs needed.

## Run
    python phishguard.py url "http://sbi-secure-login.xyz/verify"
    python phishguard.py email sample_phish.eml
    python phishguard.py web          # http://127.0.0.1:8000

## What it checks
URL: HTTP vs HTTPS, raw IP host, '@' trick, odd ports, punycode, shorteners, risky TLDs,
subdomain/hyphen/digit abuse, long URLs, keywords, open-redirect params, brand impersonation and typosquatting.
Email: From vs Reply-To/Return-Path mismatch, SPF/DKIM/DMARC results, display-name spoofing,
urgency and credential-request language, risky links, link-text vs real-href mismatch, dangerous attachments.

Score 0-100: LOW (<25), MEDIUM (25-54), HIGH (55+). Each point is explained.
