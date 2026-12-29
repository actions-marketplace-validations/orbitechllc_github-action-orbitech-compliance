# Orbitech SBOM and Domain Security Check

Audit a CycloneDX or SPDX software bill of materials (SBOM) for vulnerabilities, license issues, and completeness, and passively check the security of a domain. Run either check or both in one step.

The SBOM file is sent to Orbitech's API for analysis. **Do not send real patient data** or other sensitive personal information. Remove secrets from files before sending them.

## Get an API key

1. Open [Orbitech API](https://api.orbitechllc.com) and choose **Docs & Pricing** for [SbomShield](https://api.orbitechllc.com/sbom-shield#pricing) or [DomainPosture](https://api.orbitechllc.com/domain-posture#pricing).
2. Buy a one-time prepaid credit pack through Stripe. Both services offer 1,000 credits for $29, 5,000 for $99, or 20,000 for $299. There is no free tier.
3. After payment, copy your key from the confirmation page. The key is shown only once, so save it immediately. One key works across all eight Orbitech APIs, and credits do not expire.
4. In your repository, open **Settings → Secrets and variables → Actions** and add a repository secret named `ORBITECH_API_KEY`.

Each SBOM audit and each domain check uses 1 credit.

## Usage

```yaml
name: Security checks
on:
  workflow_dispatch:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - name: Check SBOM and domain
        id: security
        uses: orbitechllc/github-action-orbitech-compliance@v1.0.1
        with:
          api-key: ${{ secrets.ORBITECH_API_KEY }}
          sbom-path: sbom.cyclonedx.json
          domain: example.com
          fail-on: high
          domain-min-score: '70'
      - name: Show results
        if: always()
        run: echo "Domain score $DOMAIN_SCORE"
        env:
          DOMAIN_SCORE: ${{ steps.security.outputs.domain-score }}
```

Replace `sbom.cyclonedx.json` with an SBOM in your repository and `example.com` with the domain you want to check.

## Inputs

| Input | Default | Description |
| --- | --- | --- |
| `api-key` | Required | API key from a GitHub secret. The action masks it in logs. |
| `sbom-path` | Empty | Path within the workspace to a CycloneDX (1.4–1.6) or SPDX (2.2–2.3) JSON SBOM. |
| `domain` | Empty | Bare domain name, such as `example.com`. |
| `license-policy` | API default | `strict-commercial`, `enterprise-saas`, or `permissive-only`. |
| `fail-on` | `none` | Fail on SBOM vulnerabilities at or above `critical`, `high`, `medium`, or `low`. Vulnerabilities with unknown severity produce a warning. |
| `domain-min-score` | Empty | Fail if the domain score is below this number (0–100). |
| `fail-on-verdict` | `false` | Fail if the overall SBOM audit verdict is `FAIL`. |

Provide `sbom-path`, `domain`, or both. Without failure thresholds, findings are reported without failing the job. Invalid inputs and API errors always fail the job.

## Outputs

| Output | Description |
| --- | --- |
| `threshold-exceeded` | `true` if a configured threshold was exceeded; otherwise `false`. |
| `sbom-verdict` | Overall SBOM audit verdict. |
| `sbom-vulnerabilities` | Total vulnerabilities found. |
| `sbom-critical` | Critical vulnerabilities found. |
| `sbom-high` | High-severity vulnerabilities found. |
| `sbom-completeness-score` | NTIA completeness score. |
| `domain-score` | Domain security score. |
| `domain-grade` | Domain security grade. |
| `domain-risk` | Domain risk tier. |
| `report-path` | Temporary JSON file with the full reports, available for later steps in the same job. |

A readable report is also added to the workflow run's **Summary** page.

## Tests

```sh
node --test tests/action.test.js
```

## Terms and disclaimer

Use of this action and of the Orbitech API is governed by the [Orbitech Terms of Service](https://api.orbitechllc.com/terms), which are the end user agreement for this product, and by the [Orbitech Privacy Policy](https://api.orbitechllc.com/privacy). The action's own code is provided under the MIT License.

Results are informational software outputs. They are not legal, security-certification or compliance advice, and they do not certify compliance with any law or standard. Review findings before acting on them. Do not send real patient data or protected health information; Orbitech does not offer a HIPAA business associate agreement.

## Links

- [API documentation and pricing](https://api.orbitechllc.com)
- [Privacy policy](https://api.orbitechllc.com/privacy)
- [Terms of service](https://api.orbitechllc.com/terms)

Check your remaining credits with `GET https://api.orbitechllc.com/v1/billing/balance`.

License: [MIT](LICENSE).
