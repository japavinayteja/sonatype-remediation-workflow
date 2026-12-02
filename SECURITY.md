# Security Policy

## Supported Versions

The following versions of the Sonatype Vulnerability Remediation Workflow are
currently receiving security updates:

| Version | Supported          |
| ------- | ------------------ |
| 1.0.x   | :white_check_mark: |
| < 1.0   | :x:                |

---

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub Issues.**

If you discover a vulnerability in this project — including issues with the
remediation logic, secrets handling, GitHub Actions workflow permissions, or
the Sonatype IQ Server integration — please report it privately via email:

📧 **[vinayteja.japa@gmail.com](mailto:vinayteja.japa@gmail.com)**

### What to include in your report

To help us assess and reproduce the issue quickly, please include:

- A clear description of the vulnerability and its potential impact
- The component or file where the issue exists (e.g. `ValidationRunner.java`,
  `remediate.yml`)
- Steps to reproduce or a proof-of-concept (if applicable)
- Any relevant log output (with secrets redacted)

### What to expect

| Milestone | Timeframe |
| --------- | --------- |
| Acknowledgement of your report | Within **48 hours** |
| Initial severity assessment | Within **5 business days** |
| Status update (accepted / declined / in progress) | Within **10 business days** |
| Patch release for accepted critical/high findings | Within **30 days** |

### Outcomes

- **Accepted** — a fix will be developed, you will be credited in the release
  notes (unless you prefer to remain anonymous), and a patched version will be
  published.
- **Declined** — we will explain why the reported behaviour is considered
  out-of-scope or not a vulnerability, and suggest any mitigations if relevant.

### Scope

The following are considered in-scope for this project:

- Credential or secret leakage through logs, artifacts, or PR descriptions
- Privilege escalation via the GitHub Actions workflow
- Prompt-injection vulnerabilities in build log or scan result handling
- Incorrect enforcement of the "never merge / never deploy" constraints
- Bypasses of the Sonatype policy re-scan gate

The following are **out of scope**:

- Vulnerabilities in Sonatype IQ Server itself (report to [Sonatype](https://www.sonatype.com/report-a-security-vulnerability))
- Vulnerabilities in GitHub Actions runners or the GitHub platform
- Issues in the `sample-vulnerable-service` fixture (it is intentionally vulnerable)

---

*Thank you for helping keep this project and its users safe.*
