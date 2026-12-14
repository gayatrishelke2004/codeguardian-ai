---
source: CodeGuardian remediation patterns
topic: remediation
---

## Fix pattern: SQL injection
<!-- meta: cwe_id=CWE-89; language=python -->
Before: cursor.execute("SELECT * FROM users WHERE name = '%s'" % name)
After: cursor.execute("SELECT * FROM users WHERE name = %s", (name,))

## Fix pattern: command injection
<!-- meta: cwe_id=CWE-78; language=python -->
Before: subprocess.run("ping -c 1 " + host, shell=True)
After: subprocess.run(["ping", "-c", "1", host], check=False) after validating host with a hostname regex.

## Fix pattern: hard-coded secret
<!-- meta: cwe_id=CWE-798; language=python -->
Before: DB_PASSWORD = "literal"
After: DB_PASSWORD = os.environ["DB_PASSWORD"]  (value injected from Key Vault), then rotate the old password.

## Fix pattern: pickle
<!-- meta: cwe_id=CWE-502; language=python -->
Before: session = pickle.loads(cookie)
After: session = SessionModel.model_validate_json(cookie) with the cookie signed by itsdangerous or similar.

## Fix pattern: password hashing
<!-- meta: cwe_id=CWE-327; language=python -->
Before: hashlib.md5(password.encode()).hexdigest()
After: argon2.PasswordHasher().hash(password)

## Fix pattern: possible None
<!-- meta: cwe_id=CWE-476; language=python -->
Before: m = re.match(p, s).group(1)
After: m = re.match(p, s); if m is None: raise ValueError("bad input"); value = m.group(1)
