import os
import re
import json
import httpx
import anthropic

GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "")


def parse_pr_url(url):
    match = re.search(r"github\.com/([^/]+)/([^/]+)/pull/(\d+)", url)
    if not match:
        raise ValueError("Invalid GitHub PR URL. Expected format: https://github.com/org/repo/pull/123")
    return match.group(1), match.group(2), int(match.group(3))


def fetch_pr(url):
    owner, repo, pr_number = parse_pr_url(url)
    headers = {
        "Authorization": f"Bearer {GITHUB_TOKEN}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }

    pr_response = httpx.get(
        f"https://api.github.com/repos/{owner}/{repo}/pulls/{pr_number}",
        headers=headers,
    )
    pr_response.raise_for_status()
    pr = pr_response.json()

    files_response = httpx.get(
        f"https://api.github.com/repos/{owner}/{repo}/pulls/{pr_number}/files",
        headers=headers,
    )
    files_response.raise_for_status()
    files = files_response.json()

    diff_parts = []
    for f in files:
        if f.get("patch"):
            diff_parts.append(f"--- {f['filename']} (+{f['additions']} -{f['deletions']})")
            diff_parts.append(f["patch"])

    pr_data = {
        "title": pr.get("title", ""),
        "description": pr.get("body", "") or "",
        "files": [f["filename"] for f in files],
    }

    return "\n".join(diff_parts), pr_data


def analyze(diff, pr_data):
    client = anthropic.Anthropic()

    prompt = f"""You are a security change classifier. Your job is to determine whether a GitHub PR contains a material change that requires security team engagement.

You are NOT performing a vulnerability assessment. You are answering one question:
"Does the security team need to know about this change?"

SIGNAL CRITERIA — only trigger if the change clearly meets one of these:

1. AUTH LOGIC MODIFIED OR REMOVED: Existing authentication or authorization logic is changed or removed. Do NOT signal for adding new auth checks (that is safe).

2. NEW ENDPOINT WITH NO VISIBLE AUTH: A new API route is added and there is no visible auth middleware, decorator, or dependency applied to it. Do NOT signal if the endpoint clearly has auth applied.

3. NEW THIRD-PARTY DATA SHARING: Code sends user data, PII, or internal data to a new external service not previously present in the diff. Do NOT signal for read-only API calls or internal service calls.

4. SECRETS OR CREDENTIALS IN CODE: Hardcoded API keys, tokens, passwords, or private keys appear in the diff. Do NOT signal for references to environment variables or secret manager lookups.

5. CRYPTOGRAPHIC IMPLEMENTATION CHANGE: The implementation of encryption, hashing, or signing logic is modified — not just calling an existing utility, but changing how it works.

6. IAM OR PERMISSIONS POLICY CHANGE: Cloud IAM policies, role bindings, or resource permissions are modified in infrastructure code. Do NOT signal for application-level role checks.

7. SECURITY CONTROL REMOVED OR WEAKENED: An existing control (rate limiting, CORS policy, input validation, auth requirement) is explicitly removed or its scope is reduced.

8. AI MODEL ACCESS INTRODUCED OR MODIFIED: Code adds or changes calls to AI/LLM services such as AWS Bedrock, OpenAI, Anthropic, or similar. This includes new model invocations, new Bedrock client instantiation, new prompt construction that includes user or internal data, or changes to which model is called. Do NOT signal for changes to AI infrastructure that have no data flow (e.g. purely renaming a variable).

DO NOT SIGNAL FOR:
- Adding new auth checks or security controls (this is good practice, not a risk)
- New endpoints that clearly have auth applied
- Refactoring, renaming, tests, docs, comments, logging
- Dependency version bumps (minor or patch)
- New packages unless they replace or modify an auth/crypto/secrets flow
- Any change in test files, fixtures, or mocks
- Internal service calls with no new external data sharing
- New endpoints that only return non-sensitive, non-user data

PRECISION OVER RECALL: It is better to miss a borderline case than to generate noise. Only signal when you are confident the change is material. When in doubt, do not signal.

Respond with JSON only. No text outside the JSON object:
{{
  "signal": true or false,
  "category": "one of: new_endpoint | auth_change | external_integration | sensitive_data | cryptography | secrets | infrastructure_iam | security_control_change | ai_model_access | other | none",
  "domain": "one of: AppSec | SecOps | Compliance | CorpSec | none",
  "summary": "one sentence describing what changed",
  "reason": "one sentence explaining why security engagement is needed, or empty string if no signal"
}}

PR Title: {pr_data['title']}
PR Description: {pr_data['description']}
Files Changed: {', '.join(pr_data['files'][:20])}

Diff:
{diff[:8000]}"""

    response = client.messages.create(
        model="claude-sonnet-4-6",
        max_tokens=256,
        messages=[{"role": "user", "content": prompt}],
    )

    raw = response.content[0].text.strip()
    if raw.startswith("```"):
        raw = raw.split("```")[1]
        if raw.startswith("json"):
            raw = raw[4:]
        raw = raw.strip()
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return {
            "signal": False,
            "category": "none",
            "domain": "none",
            "summary": f"Parse error. Raw response: {raw[:200]}",
            "reason": "",
        }


def check_env():
    missing = []
    if not os.environ.get("GITHUB_TOKEN"):
        missing.append("  export GITHUB_TOKEN=your_github_token")
    if not os.environ.get("ANTHROPIC_API_KEY"):
        missing.append("  export ANTHROPIC_API_KEY=your_anthropic_key")
    if missing:
        print("\nMissing required environment variables:\n")
        for m in missing:
            print(m)
        print()
        exit(1)


def main():
    check_env()

    print()
    print("=" * 52)
    print("  RISKSIGNAL — Validation POC")
    print("=" * 52)
    print()

    pr_url = input("Enter PR URL: ").strip()
    print()

    print("Fetching PR...")
    try:
        diff, pr_data = fetch_pr(pr_url)
    except Exception as e:
        print(f"Failed to fetch PR: {e}")
        return

    print("Analyzing...")
    result = analyze(diff, pr_data)

    print()
    print("=" * 52)
    if result.get("signal"):
        print("  SIGNAL DETECTED")
        print(f"  Category : {result.get('category', '—')}")
        print(f"  Domain   : {result.get('domain', '—')}")
        print(f"  Change   : {result.get('summary', '—')}")
        print(f"  Why      : {result.get('reason', '—')}")
    else:
        print("  NO SIGNAL")
        print(f"  {result.get('summary', 'No material security-relevant changes detected.')}")
    print("=" * 52)
    print()


if __name__ == "__main__":
    main()
