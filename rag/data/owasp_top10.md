---
source: OWASP Top 10 2021 (summarised for training use)
url: https://owasp.org/Top10/
topic: owasp
---

## A02:2021 Cryptographic Failures
<!-- meta: owasp_id=A02:2021; language=any -->
Failures related to cryptography, such as weak algorithms, missing encryption in transit, disabled certificate validation and poor password storage, often lead to exposure of sensitive data. Prefer modern algorithms, TLS everywhere, and slow salted password hashing.

## A03:2021 Injection
<!-- meta: owasp_id=A03:2021; language=any -->
Injection covers SQL, OS command, LDAP, template and code injection. The root cause is mixing untrusted data with commands or queries. Safe APIs that keep data separate from code (parameterised queries, argument lists) are the primary defence; input validation and escaping are secondary.

## A05:2021 Security Misconfiguration
<!-- meta: owasp_id=A05:2021; language=any -->
Includes debug features left on, default accounts, verbose errors and overly permissive settings. Use hardened, repeatable configuration and separate production settings.

## A06:2021 Vulnerable and Outdated Components
<!-- meta: owasp_id=A06:2021; language=any -->
Applications inherit the vulnerabilities of their libraries and frameworks. Keep an inventory of dependencies, monitor advisories, and upgrade promptly.

## A07:2021 Identification and Authentication Failures
<!-- meta: owasp_id=A07:2021; language=any -->
Weak authentication, credential stuffing and hard-coded credentials fall here. Never embed credentials in code; use a secret store and multi-factor authentication.

## A08:2021 Software and Data Integrity Failures
<!-- meta: owasp_id=A08:2021; language=any -->
Trusting code or data without integrity verification, including insecure deserialisation and unsigned updates. Use data-only formats and verify signatures.
