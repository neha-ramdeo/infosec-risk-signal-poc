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

### Generating GITHUB_TOKEN

1. Go to **github.com → Settings → Developer settings → Personal access tokens → Tokens (classic)**
2. Click **Generate new token (classic)**
3. Give it a name (e.g. `risksignal`)
4. Select the **`repo`** scope (required to read PR diffs from private repos)
5. Click **Generate token** and copy it — it is only shown once
6. If your org uses SSO (e.g. Upstart), click **Authorize** next to the org name after generating

### Generating ANTHROPIC_API_KEY

1. Go to **console.anthropic.com → Organization Settings → API Keys**
2. Click **+ Create key**, give it a name, and copy it — it is only shown once
3. You must be added to your organization's Anthropic workspace first; contact your admin if you see an access error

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

## Workshop

1. Pick 10 PRs at random from `test_prs.txt` (not the first 10)
2. Run each through `risksignal.py`
3. Log results in the sheet: https://docs.google.com/spreadsheets/d/16BIxTpa4Rjg1_As3X-A5mLN9wb6e5Gd0RHjnckiJNwo — PR URL, signal fired (Y/N), verdict (TP / FP / FN / TN), one-line note
4. For any false positives or false negatives, update the signal criteria or prompt in `risksignal.py` and re-run to verify the fix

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
| `ai_model_access` | New or modified calls to AI/LLM services (Bedrock, OpenAI, Anthropic, etc.) |
