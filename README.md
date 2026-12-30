# ChangeGate Release & Compliance Gate

Automated change governance, Segregation of Duties (SoD), freeze window enforcement, and tamper-evident SHA-256 audit evidence for CI/CD deployments — aligned with **ISO/IEC 27001:2022**, **SOC 2**, **BNM RMiT**, **EU DORA**, and **ISO/IEC 42001**.

> **Zero-dependency, push-only client:** This repository contains only the public REST API client (`action.yml` + `changegate_cli.py`) using Python's standard library. It never reads your source code, never stores database credentials, and never requires repository admin tokens.

Get your free workspace and `CHANGEGATE_API_KEY` at **[usechangegate.com](https://usechangegate.com)**.

## Why ChangeGate?

- **Pre-deploy Policy Gate (`mode: gate`):** Evaluates risk score, PR Segregation of Duties, unit/SAST test attestations, vulnerability scan results, rollback plans, and active freeze windows before production deploys.
- **CAB Approval Polling (`wait_for_approval: "true"`):** Pauses high-risk or `normal` releases until an independent CAB approver signs off in ChangeGate Console, then mints a short-lived signed `gate_token`.
- **Emergency Break-Glass:** Expedites P1 incident fixes with mandatory `linked_incident_id` + `emergency_reason` and automatically schedules a Post-Implementation Review (PIR) SLA.
- **AI Asset Binding (`asset_id`):** Links production releases directly to registered AI systems (`ast_...`) for ISO 42001 change traceability.
- **Post-Deploy Audit Recording (`mode: record-deployment`):** Seals deployment outcomes (`succeeded`, `failed`, `rolled_back`) into an immutable SHA-256 hash chain ready for one-click auditor PDF packs.

## Quick Start (Standard Release)

Add `CHANGEGATE_API_KEY` (minted in **Getting Started → Step 3** at [usechangegate.com](https://usechangegate.com)) to your repository **Settings → Secrets and variables → Actions**.

```yaml
name: Production Deploy

on:
  push:
    branches: [main]

jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: ChangeGate Pre-Deploy Compliance Gate
        id: changegate
        uses: mohdazharadie/changegate-action@v1
        with:
          api_url: "https://api.usechangegate.com"
          api_key: ${{ secrets.CHANGEGATE_API_KEY }}
          mode: "gate"
          change_type: "standard"
          environment: "production"
          service_id: "payments-api"
          pr_reviewers: "reviewer_username"
          unit_tests_passed: "true"
          sast_passed: "true"
          security_scan_tool: "trivy"
          security_scan_passed: "true"
          security_scan_critical_vulns: "0"
          target_frameworks: "ISO_27001_2022,SOC2_TSC,BNM_RMIT"
          rollback_strategy: "revert_image_tag"
          rollback_instructions: "Revert container image tag to previous verified release."

      - name: Deploy Application
        run: echo "Deploying approved change ${{ steps.changegate.outputs.change_id }}"

      - name: Record Deployment Outcome
        if: always()
        uses: mohdazharadie/changegate-action@v1
        with:
          api_url: "https://api.usechangegate.com"
          api_key: ${{ secrets.CHANGEGATE_API_KEY }}
          mode: "record-deployment"
          change_id: ${{ steps.changegate.outputs.change_id }}
          gate_token: ${{ steps.changegate.outputs.gate_token }}
          deployment_status: ${{ job.status == 'success' && 'succeeded' || 'failed' }}
          cluster_or_region: "ap-southeast-1"
```

## Common Workflows

### 1. CAB Approval with Live Polling (`normal` + DB Migration)

```yaml
- name: ChangeGate CAB Approval Gate
  id: changegate
  uses: mohdazharadie/changegate-action@v1
  with:
    api_url: "https://api.usechangegate.com"
    api_key: ${{ secrets.CHANGEGATE_API_KEY }}
    change_type: "normal"
    environment: "production"
    service_id: "core-ledger-api"
    database_migration_included: "true"
    pii_schema_touched: "true"
    ticket_id: "CHG-1042"
    wait_for_approval: "true"
    approval_timeout_seconds: "600"
```

### 2. Emergency Break-Glass Release

```yaml
- name: ChangeGate Emergency Gate
  id: changegate
  uses: mohdazharadie/changegate-action@v1
  with:
    api_url: "https://api.usechangegate.com"
    api_key: ${{ secrets.CHANGEGATE_API_KEY }}
    change_type: "emergency"
    environment: "production"
    service_id: "payments-api"
    linked_incident_id: ${{ github.event.inputs.incident_id }}
    emergency_reason: ${{ github.event.inputs.emergency_reason }}
```

### 3. Binding an AI System Release (`ISO 42001`)

```yaml
- name: ChangeGate AI Release Gate
  id: changegate
  uses: mohdazharadie/changegate-action@v1
  with:
    api_url: "https://api.usechangegate.com"
    api_key: ${{ secrets.CHANGEGATE_API_KEY }}
    change_type: "normal"
    environment: "production"
    service_id: "credit-scoring-service"
    asset_id: "ast_YOUR_AI_ASSET_ID"
    target_frameworks: "ISO_42001_2023,ISO_27001_2022"
```

## Inputs

| Input | Required | Default | Description |
| :--- | :---: | :--- | :--- |
| `api_key` | **Yes** | — | ChangeGate pipeline `X-API-Key` secret (`cg_live_...`). |
| `api_url` | No | `https://api.usechangegate.com` | ChangeGate API base URL. |
| `mode` | No | `gate` | Execution mode: `gate`, `record-deployment`, or `full`. |
| `title` | No | Auto-generated | Human-readable summary of the software change. |
| `change_type` | No | `standard` | Change classification: `standard`, `normal`, or `emergency`. |
| `environment` | No | `production` | Target environment: `development`, `staging`, `uat`, or `production`. |
| `service_id` | No | `svc_app` | Primary service / Configuration Item identifier. |
| `asset_id` | No | `""` | Optional registered AI Asset ID (`ast_...`) for ISO 42001 traceability. |
| `affected_services` | No | `""` | Comma-separated list of services in the blast radius. |
| `ticket_id` | No | `""` | External change ticket ID (Jira, Linear, ServiceNow). |
| `linked_incident_id` | No | `""` | Active incident ID (required when `change_type` is `emergency`). |
| `emergency_reason` | No | `""` | Break-glass justification (required when `change_type` is `emergency`). |
| `author_id` | No | `GITHUB_ACTOR` | Immutable author identifier. |
| `author_email` | No | Auto-derived | Author email address. |
| `pr_reviewers` | No | `""` | Comma-separated distinct reviewer IDs who approved the PR (for SoD). |
| `artifact_digest` | No | Auto-derived | Immutable container or build SHA-256 digest. |
| `rollback_strategy` | No | `revert_image_tag` | `revert_image_tag`, `feature_flag_disable`, `blue_green_switchback`, or `backward_compatible_migration`. |
| `previous_version` | No | `previous-stable` | Known-good previous release tag. |
| `estimated_recovery_minutes` | No | `5` | Estimated rollback recovery time in minutes. |
| `rollback_instructions` | No | Default runbook | Step-by-step rollback runbook instructions. |
| `unit_tests_passed` | No | `false` | Whether automated unit tests passed (`true` or `false`). |
| `sast_passed` | No | `false` | Whether SAST security scan passed (`true` or `false`). |
| `security_scan_tool` | No | `""` | Vulnerability scanner name (e.g., `trivy`, `snyk`, `semgrep`). |
| `security_scan_passed` | No | `false` | Whether the security scan passed (`true` or `false`). |
| `security_scan_critical_vulns` | No | `0` | Count of critical vulnerabilities reported by scanner. |
| `target_frameworks` | No | `ISO_27001_2022,SOC2_TSC,BNM_RMIT` | Comma-separated compliance frameworks. |
| `database_migration_included` | No | `false` | Whether the release alters database schema. |
| `pii_schema_touched` | No | `false` | Whether the release touches regulated PII/customer data tables. |
| `wait_for_approval` | No | `false` | Pause and poll ChangeGate Console until CAB approves or rejects. |
| `approval_timeout_seconds` | No | `600` | Max seconds to wait when `wait_for_approval` is `true`. |
| `approval_poll_interval_seconds` | No | `5` | Polling interval in seconds while waiting for approval. |
| `change_id` | No | `""` | Existing Change ID (for `mode: record-deployment`). |
| `gate_token` | No | `""` | Signed `gate_token` from the gate step (for `mode: record-deployment`). |
| `deployment_status` | No | `succeeded` | Deployment outcome: `started`, `succeeded`, `failed`, or `rolled_back`. |
| `cluster_or_region` | No | `asia-southeast1` | Target cluster or cloud region. |

## Outputs

| Output | Description |
| :--- | :--- |
| `change_id` | Registered ChangeGate RFC identifier (`chg_...`). |
| `decision` | Policy decision (`AUTO_APPROVED`, `EXPEDITED_APPROVED`, `APPROVAL_REQUIRED`, `REJECTED`). |
| `risk_score` | Calculated change risk score (`0`–`100`). |
| `gate_token` | Masked short-lived deployment authorization token. |
| `audit_hash` | SHA-256 ledger hash chaining this change event. |

## Support & License

- Platform & Documentation: **[usechangegate.com](https://usechangegate.com)**
- License: **[MIT](LICENSE)**
