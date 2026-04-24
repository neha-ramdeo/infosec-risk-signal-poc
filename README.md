# RiskSignal — Validation POC

A command-line tool that detects material security-relevant changes in GitHub PRs and signals whether the security team needs to engage.

## What It Does

1. Takes a GitHub PR URL
2. Fetches the PR diff and metadata
3. Classifies the change against defined security engagement criteria
4. Outputs a structured signal: category, domain, and reason — or no signal if the change is not material

## Setup

```bash
pip install -r requirements.txt

export GITHUB_TOKEN=your_github_token
export ANTHROPIC_API_KEY=your_anthropic_key
```

## Run

```bash
python risksignal.py
```

## Example Output

**Signal detected:**
```
====================================================
  SIGNAL DETECTED
  Category : auth_change
  Domain   : AppSec
  Change   : Existing JWT validation middleware was modified to skip verification for internal routes
  Why      : Auth logic was weakened; AppSec should review the scope of the bypass
====================================================
```

**No signal:**
```
====================================================
  NO SIGNAL
  Refactoring of internal loan calculation utilities with no changes to security boundaries.
====================================================
```

## Signal Categories

| Category | Description |
|---|---|
| `auth_change` | Auth/authz logic modified or removed |
| `new_endpoint` | New route added without visible auth |
| `external_integration` | New third-party data sharing |
| `secrets` | Hardcoded credentials in code |
| `cryptography` | Crypto/hashing implementation changed |
| `infrastructure_iam` | IAM or permissions policy modified |
| `security_control_change` | Existing control removed or weakened |
