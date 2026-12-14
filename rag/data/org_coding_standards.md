---
source: Sample organisation coding standard (provided by trainer; replace with your own)
topic: org-standards
---

## ORG-ERR-01 Error handling
<!-- meta: rule_id=ORG-ERR-01; mandatory=true; language=python -->
Never use a bare except or swallow exceptions with pass. Catch specific exceptions, log them with the request or correlation id, and either re-raise or return a typed error.

## ORG-SEC-01 Secrets
<!-- meta: rule_id=ORG-SEC-01; mandatory=true; language=any -->
No secrets, tokens or connection strings in source code, images or logs. All secrets live in Azure Key Vault and are accessed with managed identity.

## ORG-SEC-02 Dependencies
<!-- meta: rule_id=ORG-SEC-02; mandatory=true; language=any -->
Pin dependency versions and upgrade any package with a known high or critical vulnerability within 14 days of the advisory.

## ORG-STY-01 Function size and parameters
<!-- meta: rule_id=ORG-STY-01; mandatory=false; language=python -->
Functions should stay under 50 lines and take at most 6 parameters. Group related parameters in a dataclass.

## ORG-STY-02 Naming
<!-- meta: rule_id=ORG-STY-02; mandatory=false; language=python -->
Use descriptive snake_case names for functions and variables; avoid one- or two-letter names outside short loops and comprehensions.

## ORG-STY-03 Imports and dead code
<!-- meta: rule_id=ORG-STY-03; mandatory=false; language=python -->
Remove unused imports, commented-out code and unreachable statements before merging.

## ORG-STY-04 Complexity, nesting and duplication
<!-- meta: rule_id=ORG-STY-04; mandatory=false; language=python -->
Keep cyclomatic complexity at 10 or below and nesting at 4 levels or fewer; flatten logic with guard clauses. Extract duplicated blocks into one shared function, and avoid module-level mutable global state.
