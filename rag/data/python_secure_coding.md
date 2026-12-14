---
source: Python secure coding guide (programme handout)
topic: language-guide
---

## Building SQL queries safely in Python
<!-- meta: language=python; cwe_id=CWE-89 -->
With DB-API drivers pass values separately: cursor.execute("SELECT * FROM users WHERE name = %s", (name,)) for psycopg/MySQL or "?" placeholders for sqlite3. Never use %, + or f-strings to put values into SQL text. Identifiers such as table names cannot be parameterised, so map them from an allow-list.

## Running external commands safely in Python
<!-- meta: language=python; cwe_id=CWE-78 -->
Use subprocess.run(["tar", "-czf", dest, src], check=True) with a list and the default shell=False. Avoid os.system and os.popen. If a shell is unavoidable, quote arguments with shlex.quote, but prefer removing the shell.

## Handling secrets in Python services on Azure
<!-- meta: language=python; cwe_id=CWE-798 -->
Use azure-identity DefaultAzureCredential with a managed identity and read secrets from Azure Key Vault with SecretClient, or reference Key Vault secrets from Container Apps settings. Keep .env files out of Git and run Gitleaks in pre-commit and CI.

## Safe serialisation in Python
<!-- meta: language=python; cwe_id=CWE-502 -->
Use json for data exchange and validate with Pydantic. Use yaml.safe_load instead of yaml.load. Only unpickle data your own process wrote and that never left a trusted boundary.
