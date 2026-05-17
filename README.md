# Recon-Vuln Scanner 🔍

A browser-based **reconnaissance and vulnerability scanner** UI built with pure HTML, CSS, and JavaScript.

> ⚠️ **For authorized testing only.** Only scan systems you own or have explicit written permission to test.

---

## Features

### Recon Modules
- **DNS** — A, MX, NS, TXT, CNAME records
- **Subdomains** — passive + brute-force enumeration
- **WHOIS** — registrar, creation/expiry dates
- **Port scan** — common ports with risk ratings
- **SSL/TLS** — grade, cipher, HSTS analysis
- **HTTP headers** — security header audit
- **Tech detect** — stack fingerprinting

### Vulnerability Modules
- **CVE map** — maps detected tech to known CVEs
- **SQLi** — error-based and blind SQL injection
- **XSS** — reflected and stored cross-site scripting
- **SSRF** — server-side request forgery + AWS metadata
- **LFI/RFI** — local file inclusion + log poisoning
- **Auth flaws** — default creds, JWT bypass, IDOR
- **Misconfig** — exposed S3, .git, debug mode, directory listing

### Export Formats
- TXT plain text report
- JSON structured data
- Markdown report
- Full HTML report

---

## Quick Start

No installation needed. Just open `index.html` in your browser.

```
recon-vuln-scanner/
├── index.html   ← open this in browser
├── style.css    ← styles
├── scanner.js   ← all scanner logic
└── README.md
```

---

## Live Demo (GitHub Pages)

After pushing to GitHub, enable **GitHub Pages** on the `main` branch to get a free live URL:

`https://YOUR-USERNAME.github.io/recon-vuln-scanner/`

---

## License

MIT — free to use and modify.
