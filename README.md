# ChangeGate GitHub Action

Lightweight, zero-dependency, **push-only** GitHub Action for ChangeGate CI/CD change control & tamper-evident compliance evidence (BNM RMiT, Act 854 NCII, ISO/IEC 27001:2022 A.8.32/A.5.3, SOC 2 CC8.1, EU DORA).

> This repository contains **only** the public REST API client (`action.yml` + `changegate_cli.py`). No backend source code, database credentials, or secrets are stored here. It never accesses your repository source code or admin tokens.

## Usage
```yaml
- name: ChangeGate Pre-Deploy Compliance Gate
  id: gate
  uses: mohdazharadie/changegate-action@v1
  with:
    api_url: ${{ vars.CHANGEGATE_API_URL || 'https://api.changegate.dev' }}
    api_key: ${{ secrets.CHANGEGATE_API_KEY }}
    mode: gate
    change_type: standard # standard | normal | emergency
    environment: production
    service_id: my-service-api
    artifact_digest: ${{ steps.build.outputs.digest }}
    pr_reviewers: "reviewer_username"
    unit_tests_passed: "true"
    sast_passed: "true"
    security_scan_tool: trivy
    security_scan_passed: "true"
    security_scan_critical_vulns: "0"
    target_frameworks: BNM_RMIT,ISO_27001_2022,SOC2_TSC,EU_DORA
```
