---
source: MITRE CWE (summarised for training use)
url: https://cwe.mitre.org/
topic: weaknesses
---

## CWE-89: SQL Injection
<!-- meta: cwe_id=CWE-89; owasp_id=A03:2021; language=any; severity_hint=critical -->
SQL injection happens when text from a user becomes part of a SQL statement without separation between code and data. An attacker can change the meaning of the query, read or delete data, or bypass login checks. Building queries with string formatting, f-strings or concatenation is the usual cause. Mitigation: always use parameterised queries or an ORM that binds parameters; never build SQL text from request values; apply least-privilege database accounts.

## CWE-78: OS Command Injection
<!-- meta: cwe_id=CWE-78; owasp_id=A03:2021; language=any; severity_hint=critical -->
Command injection occurs when user-controlled input is placed in a shell command. Shell metacharacters such as ; | & $() let an attacker run extra commands on the server. In Python, os.system, os.popen and subprocess with shell=True are the common sinks. Mitigation: call subprocess with an argument list and shell=False, validate input against an allow-list, and prefer library functions (shutil, tarfile) over shelling out.

## CWE-95: Eval Injection
<!-- meta: cwe_id=CWE-95; owasp_id=A03:2021; language=python; severity_hint=critical -->
Passing untrusted data to eval or exec executes it as code with the privileges of the application. Mitigation: never evaluate user input; use ast.literal_eval for literals or write an explicit parser.

## CWE-502: Deserialization of Untrusted Data
<!-- meta: cwe_id=CWE-502; owasp_id=A08:2021; language=python; severity_hint=critical -->
Formats such as pickle, marshal and unsafe YAML loaders can construct arbitrary objects while loading, which leads to remote code execution when the data comes from an attacker (cookies, uploads, queues). Mitigation: use data-only formats like JSON with schema validation, yaml.safe_load for YAML, and sign and verify any serialised payload that must cross a trust boundary.

## CWE-327: Use of a Broken or Risky Cryptographic Algorithm
<!-- meta: cwe_id=CWE-327; owasp_id=A02:2021; language=any; severity_hint=major -->
MD5 and SHA-1 are broken for collision resistance, and fast hashes of any kind are unsuitable for storing passwords because they can be brute-forced quickly. Mitigation: use SHA-256 or better for integrity, and a slow salted password hash (argon2, bcrypt, scrypt or PBKDF2 with a high iteration count) for passwords.

## CWE-798: Use of Hard-coded Credentials
<!-- meta: cwe_id=CWE-798; owasp_id=A07:2021; language=any; severity_hint=critical -->
Passwords, API tokens and keys written in source code are exposed to everyone with repository access, end up in backups and forks, and cannot be rotated without a release. Mitigation: store secrets in a vault such as Azure Key Vault, inject them through managed identity or environment variables, rotate any secret that was committed, and run secret scanning in CI.

## CWE-295: Improper Certificate Validation
<!-- meta: cwe_id=CWE-295; owasp_id=A02:2021; language=any; severity_hint=major -->
Disabling TLS certificate checks (for example requests with verify=False) allows man-in-the-middle attacks. Mitigation: keep verification on and supply a custom CA bundle when internal certificates are used.

## CWE-489: Active Debug Code
<!-- meta: cwe_id=CWE-489; owasp_id=A05:2021; language=any; severity_hint=minor -->
Debug modes expose stack traces, configuration and sometimes interactive consoles. Mitigation: drive debug flags from configuration and keep them off in production.

## CWE-193: Off-by-one Error
<!-- meta: cwe_id=CWE-193; language=any; severity_hint=major -->
Loops or indexes that run one element too far cause IndexError crashes or read wrong data; loops that stop one short silently skip data. A loop over range(len(items) + 1) that indexes items is a classic example. Mitigation: iterate directly over the sequence or use range(len(items)).

## CWE-476: NULL Pointer Dereference
<!-- meta: cwe_id=CWE-476; language=any; severity_hint=major -->
In Python this appears as calling a method on a value that can be None, such as dict.get(key).lower() or re.match(...).group(1). The code works in testing and fails with AttributeError on unexpected input. Mitigation: check for None, provide a default, or raise a clear domain error.

## CWE-772: Missing Release of Resource after Effective Lifetime
<!-- meta: cwe_id=CWE-772; language=python; severity_hint=minor -->
Files, sockets and database connections that are opened without being closed leak handles and can exhaust limits under load. Mitigation: use context managers (with open(...) as f) so resources are always released, even when an exception is raised.

## CWE-1188: Insecure Default Initialization
<!-- meta: cwe_id=CWE-1188; language=python; severity_hint=minor -->
A mutable default argument such as def f(x, items=[]) is created once and shared between calls, so data leaks from one call to the next. Mitigation: default to None and create a new list or dict inside the function.

## CWE-390: Detection of Error Condition Without Action
<!-- meta: cwe_id=CWE-390; language=any; severity_hint=minor -->
Catching broad exceptions and doing nothing hides failures, loses audit data and makes incidents hard to diagnose. Mitigation: catch specific exceptions, log them with context, and re-raise or return an explicit error.

## CWE-1395: Dependency on Vulnerable Third-Party Component
<!-- meta: cwe_id=CWE-1395; owasp_id=A06:2021; language=any; severity_hint=major -->
Pinning a library version with a published vulnerability imports that vulnerability into the application. Mitigation: upgrade to the fixed version, run dependency auditing (pip-audit, Trivy, Dependabot) in CI, and track an SBOM.
