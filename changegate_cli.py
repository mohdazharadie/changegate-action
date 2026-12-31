#!/usr/bin/env python3
"""Zero-dependency GitHub Actions CLI runner for ChangeGate v1 API."""
from __future__ import annotations

import json
import os
import time
import re
import sys
import urllib.error
import urllib.request
import uuid
from typing import Any, Callable

HttpFn = Callable[[str, str, str, dict[str, Any] | None, str | None], tuple[int, dict[str, Any]]]


def _csv_list(raw: str | None) -> list[str]:
    if not raw:
        return []
    return [item.strip() for item in raw.split(",") if item.strip()]


def _bool_val(raw: str | None, default: bool = True) -> bool:
    if raw is None or raw == "":
        return default
    return raw.strip().lower() in ("1", "true", "yes", "y")


def default_http_call(
    method: str,
    url: str,
    api_key: str,
    body: dict[str, Any] | None = None,
    idempotency_key: str | None = None,
) -> tuple[int, dict[str, Any]]:
    headers = {
        "Accept": "application/json",
        "X-API-Key": api_key,
        "User-Agent": "changegate-github-action/1.0.0",
    }
    if idempotency_key:
        headers["Idempotency-Key"] = idempotency_key
    data_bytes = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data_bytes = json.dumps(body).encode("utf-8")

    req = urllib.request.Request(url=url, data=data_bytes, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8")
        try:
            parsed = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            parsed = {"error": {"code": "HTTP_ERROR", "message": raw}}
        return exc.code, parsed


def build_create_payload(env: dict[str, str]) -> dict[str, Any]:
    service_id = env.get("INPUT_SERVICE_ID", "svc_default").strip()
    affected = _csv_list(env.get("INPUT_AFFECTED_SERVICES")) or [service_id]
    reviewers = _csv_list(env.get("INPUT_PR_REVIEWERS"))
    server_url = env.get("GITHUB_SERVER_URL", "https://github.com").rstrip("/")
    repo = env.get("GITHUB_REPOSITORY", "org/repository")
    run_id = env.get("GITHUB_RUN_ID", "1000")
    run_url = f"{server_url}/{repo}/actions/runs/{run_id}"

    commit_sha = env.get("GITHUB_SHA", "0000000000000000000000000000000000000000")
    artifact_digest = env.get("INPUT_ARTIFACT_DIGEST") or f"sha256:{commit_sha.ljust(64, '0')[:64]}"
    actor = env.get("INPUT_AUTHOR_ID") or env.get("GITHUB_ACTOR") or "usr_ci_author"
    actor_email = env.get("INPUT_AUTHOR_EMAIL") or f"{actor}@users.noreply.github.com"

    payload: dict[str, Any] = {
        "title": env.get("INPUT_TITLE") or f"Deploy {service_id} ({commit_sha[:7]})",
        "change_type": env.get("INPUT_CHANGE_TYPE", "standard").strip(),
        "environment": env.get("INPUT_ENVIRONMENT", "production").strip(),
        "service_id": service_id,
        "affected_services": affected,
        "author": {
            "actor_id": actor,
            "email": actor_email,
            "role": env.get("INPUT_AUTHOR_ROLE", "developer"),
        },
        "pr_reviewer_ids": reviewers,
        "repository": repo,
        "commit_sha": commit_sha,
        "artifact_digest": artifact_digest,
        "rollback_plan": {
            "strategy": env.get("INPUT_ROLLBACK_STRATEGY", "revert_image_tag"),
            "previous_version": env.get("INPUT_PREVIOUS_VERSION", "previous-stable"),
            "estimated_recovery_minutes": int(env.get("INPUT_ESTIMATED_RECOVERY_MINUTES", "5")),
            "instructions": env.get(
                "INPUT_ROLLBACK_INSTRUCTIONS",
                "Revert deployment artifact to previous stable release and verify /v1/health.",
            ),
        },
        "test_attestations": [
            {
                "suite": "unit_tests",
                "passed": _bool_val(env.get("INPUT_UNIT_TESTS_PASSED"), True),
                "evidence_url": run_url,
            },
            {
                "suite": "sast_scan",
                "passed": _bool_val(env.get("INPUT_SAST_PASSED"), True),
                "evidence_url": run_url,
            },
        ],
    }
    linked_inc = (env.get("INPUT_LINKED_INCIDENT_ID") or "").strip()
    if linked_inc:
        payload["linked_incident_id"] = linked_inc
    ticket_id = (env.get("INPUT_TICKET_ID") or "").strip()
    if ticket_id:
        payload["ticket_id"] = ticket_id
    asset_id = (env.get("INPUT_ASSET_ID") or "").strip()
    if asset_id:
        payload["asset_id"] = asset_id
    emg_reason = (env.get("INPUT_EMERGENCY_REASON") or "").strip()
    if emg_reason:
        payload["emergency_reason"] = emg_reason
    scan_json_raw = (env.get("INPUT_SECURITY_SCAN_JSON") or "").strip()
    if scan_json_raw:
        if os.path.isfile(scan_json_raw):
            with open(scan_json_raw, "r", encoding="utf-8") as fh:
                scan_obj = json.load(fh)
        else:
            scan_obj = json.loads(scan_json_raw)
        if isinstance(scan_obj, dict):
            scan_obj.setdefault("evidence_url", run_url)
            payload["security_scan"] = scan_obj
    else:
        scan_tool = (env.get("INPUT_SECURITY_SCAN_TOOL") or "").strip()
        if scan_tool:
            scan_obj = {
                "tool": scan_tool,
                "passed": _bool_val(env.get("INPUT_SECURITY_SCAN_PASSED"), True),
                "critical_vulns": int(env.get("INPUT_SECURITY_SCAN_CRITICAL_VULNS", "0") or 0),
                "evidence_url": (env.get("INPUT_SECURITY_SCAN_EVIDENCE_URL") or "").strip() or run_url,
            }
            for env_key, field_key in (
                ("INPUT_SECURITY_SCAN_HIGH_VULNS", "high_vulns"),
                ("INPUT_SECURITY_SCAN_MEDIUM_VULNS", "medium_vulns"),
                ("INPUT_SECURITY_SCAN_LOW_VULNS", "low_vulns"),
            ):
                raw_n = (env.get(env_key) or "").strip()
                if raw_n != "":
                    scan_obj[field_key] = int(raw_n)
            report_sha = (env.get("INPUT_SECURITY_SCAN_REPORT_SHA256") or "").strip().lower()
            if report_sha:
                scan_obj["report_sha256"] = report_sha
            top_raw = (env.get("INPUT_SECURITY_SCAN_TOP_FINDINGS") or "").strip()
            if top_raw:
                parsed_top = json.loads(top_raw)
                if isinstance(parsed_top, list):
                    scan_obj["top_findings"] = parsed_top[:5]
            payload["security_scan"] = scan_obj
    return payload


def _write_github_output(env: dict[str, str], kv: dict[str, Any]) -> None:
    out_path = env.get("GITHUB_OUTPUT")
    if not out_path:
        return
    with open(out_path, "a", encoding="utf-8") as fh:
        for k, v in kv.items():
            if v is not None:
                fh.write(f"{k}={v}\n")


def _write_step_summary(env: dict[str, str], markdown: str) -> None:
    sum_path = env.get("GITHUB_STEP_SUMMARY")
    if not sum_path:
        return
    with open(sum_path, "a", encoding="utf-8") as fh:
        fh.write(markdown + "\n")


def run_cli(env: dict[str, str] | None = None, http_fn: HttpFn = default_http_call) -> int:
    cfg = dict(os.environ if env is None else env)
    api_url = cfg.get("INPUT_API_URL", "https://api.usechangegate.com").rstrip("/")
    api_key = cfg.get("INPUT_API_KEY", "").strip()
    mode = cfg.get("INPUT_MODE", "gate").strip()

    if not api_key:
        print("::error::Missing required ChangeGate api_key input.", file=sys.stderr)
        return 1
    print(f"::add-mask::{api_key}")

    job_id = re.sub(r"[^a-zA-Z0-9_-]+", "-", cfg.get("GITHUB_JOB", "job")).strip("-") or "job"

    svc_slug = re.sub(r"[^a-zA-Z0-9_-]+", "-", cfg.get("INPUT_SERVICE_ID", "svc")).strip("-") or "svc"

    run_prefix = f"ghrun-{cfg.get('GITHUB_RUN_ID', 'local')}-{cfg.get('GITHUB_RUN_ATTEMPT', '1')}-{job_id}-{svc_slug}"

    if mode in ("gate", "full"):
        create_body = build_create_payload(cfg)
        st_create, res_create = http_fn(
            "POST",
            f"{api_url}/v1/changes",
            api_key,
            create_body,
            f"{run_prefix}-create",
        )
        if st_create != 201:
            err = res_create.get("error", {})
            print(f"::error::ChangeGate createChange failed ({st_create} {err.get('code')}): {err.get('message')}")
            return 1

        change_id = res_create["change_id"]
        audit_hash = res_create.get("audit_hash", "")

        frameworks = _csv_list(cfg.get("INPUT_TARGET_FRAMEWORKS")) or [
            "ISO_27001_2022",
            "SOC2_TSC",
            "BNM_RMIT",
        ]
        eval_body = {
            "target_frameworks": frameworks,
            "database_migration_included": _bool_val(cfg.get("INPUT_DATABASE_MIGRATION_INCLUDED"), False),
            "pii_schema_touched": _bool_val(cfg.get("INPUT_PII_SCHEMA_TOUCHED"), False),
        }
        st_eval, res_eval = http_fn(
            "POST",
            f"{api_url}/v1/changes/{change_id}/evaluations",
            api_key,
            eval_body,
            f"{run_prefix}-eval",
        )
        if st_eval != 200:
            err = res_eval.get("error", {})
            print(f"::error::ChangeGate evaluateChange failed ({st_eval} {err.get('code')}): {err.get('message')}")
            return 1

        decision = res_eval["decision"]
        gate_token = res_eval.get("gate_token")
        risk_score = res_eval.get("risk_score", 0)
        if gate_token:
            print(f"::add-mask::{gate_token}")

        _write_github_output(
            cfg,
            {
                "change_id": change_id,
                "decision": decision,
                "risk_score": risk_score,
                "gate_token": gate_token or "",
                "audit_hash": audit_hash,
            },
        )
        _write_step_summary(
            cfg,
            (
                "### ChangeGate Release & Compliance Gate\n\n"
                "| Field | Value |\n| :--- | :--- |\n"
                f"| **Change ID** | `{change_id}` |\n"
                f"| **Decision** | `{decision}` |\n"
                f"| **Risk Score** | `{risk_score}/100` |\n"
                f"| **SoD Verified** | `{res_eval.get('sod_verified')}` |\n"
                f"| **Freeze Clear** | `{res_eval.get('freeze_window_clear')}` |\n"
                f"| **Audit Hash** | `{audit_hash}` |\n"
            ),
        )

        if decision == "APPROVAL_REQUIRED":
            wait_enabled = cfg.get("INPUT_WAIT_FOR_APPROVAL", "false").strip().lower() in ("1", "true", "yes")
            if not wait_enabled:
                print(
                    f"::warning::Change {change_id} requires human CAB approval (risk_score={risk_score}). "
                    "Approve via ChangeGate Console or POST /v1/changes/{change_id}/approvals."
                )
                return 2
            timeout_s = max(10, int(cfg.get("INPUT_APPROVAL_TIMEOUT_SECONDS", "600") or "600"))
            poll_s = max(2, int(cfg.get("INPUT_APPROVAL_POLL_INTERVAL_SECONDS", "5") or "5"))
            print(
                f"::notice::Change {change_id} requires CAB approval (risk_score={risk_score}). "
                f"Waiting up to {timeout_s}s for decision in ChangeGate Console (polling every {poll_s}s)...",
                flush=True,
            )
            deadline = time.monotonic() + timeout_s
            approved_state = None
            while time.monotonic() < deadline:
                time.sleep(poll_s)
                st_poll, res_poll = http_fn(
                    "GET",
                    f"{api_url}/v1/changes/{change_id}",
                    api_key,
                    None,
                    None,
                )
                if st_poll != 200:
                    continue
                cur_state = res_poll.get("state", "")
                if cur_state in ("APPROVED", "AUTO_APPROVED", "EXPEDITED_APPROVED"):
                    approved_state = cur_state
                    break
                if cur_state in ("REJECTED", "CANCELLED"):
                    print(f"::error::Change {change_id} was {cur_state} in ChangeGate Console.", flush=True)
                    return 1
                remaining = max(0, int(deadline - time.monotonic()))
                print(f"Still awaiting CAB approval for {change_id} (state={cur_state}, {remaining}s left)...", flush=True)
            if not approved_state:
                print(f"::warning::Timed out after {timeout_s}s waiting for CAB approval on {change_id}.", flush=True)
                return 2
            st_tok, res_tok = http_fn(
                "POST",
                f"{api_url}/v1/changes/{change_id}/gate-token",
                api_key,
                {},
                None,
            )
            if st_tok != 200 or not res_tok.get("gate_token"):
                err = res_tok.get("error", {})
                print(f"::error::Failed to mint gate_token after CAB approval ({st_tok}): {err.get('message')}")
                return 1
            decision = approved_state
            gate_token = res_tok["gate_token"]
            print(f"::add-mask::{gate_token}")
            _write_github_output(
                cfg,
                {
                    "change_id": change_id,
                    "decision": decision,
                    "risk_score": risk_score,
                    "gate_token": gate_token,
                    "audit_hash": audit_hash,
                },
            )
            print(f"CAB APPROVED {change_id}! Fresh gate_token issued — resuming deployment.", flush=True)
        if decision == "REJECTED" or not gate_token:
            print(f"::error::Change {change_id} was REJECTED by ChangeGate policy controls.")
            return 1

        if mode == "gate":
            print(f"ChangeGate authorized deployment for {change_id} ({decision}).")
            return 0

        # mode == "full": also record succeeded deployment
        cfg["INPUT_CHANGE_ID"] = change_id
        cfg["INPUT_GATE_TOKEN"] = gate_token

    if mode in ("record-deployment", "full"):
        change_id = cfg.get("INPUT_CHANGE_ID", "").strip()
        gate_token = cfg.get("INPUT_GATE_TOKEN", "").strip()
        dep_status = cfg.get("INPUT_DEPLOYMENT_STATUS", "succeeded").strip()
        if not change_id:
            print("::error::record-deployment requires change_id input.")
            return 1
        if not gate_token:
            # GitHub Actions strips ::add-mask:: secrets from cross-job outputs.
            # Mint a fresh short-lived gate_token for an already-approved change_id.
            st_tok, res_tok = http_fn(
                "POST",
                f"{api_url}/v1/changes/{change_id}/gate-token",
                api_key,
                {},
                None,
            )
            if st_tok != 200 or not res_tok.get("gate_token"):
                err = res_tok.get("error", {})
                print(
                    f"::error::record-deployment could not obtain gate_token for {change_id} "
                    f"({st_tok} {err.get('code')}): {err.get('message')}"
                )
                return 1
            gate_token = res_tok["gate_token"]
        print(f"::add-mask::{gate_token}")
        server_url = cfg.get("GITHUB_SERVER_URL", "https://github.com").rstrip("/")
        repo = cfg.get("GITHUB_REPOSITORY", "org/repository")
        run_id = cfg.get("GITHUB_RUN_ID", "1000")
        dep_body = {
            "gate_token": gate_token,
            "status": dep_status,
            "pipeline_run_url": f"{server_url}/{repo}/actions/runs/{run_id}",
            "deployed_by": cfg.get("GITHUB_ACTOR", "github-actions[bot]"),
            "cluster_or_region": cfg.get("INPUT_CLUSTER_OR_REGION", "ap-southeast-1"),
        }
        st_dep, res_dep = http_fn(
            "POST",
            f"{api_url}/v1/changes/{change_id}/deployments",
            api_key,
            dep_body,
            f"{run_prefix}-deploy-{dep_status}",
        )
        if st_dep != 201:
            err = res_dep.get("error", {})
            print(f"::error::ChangeGate recordDeployment blocked ({st_dep} {err.get('code')}): {err.get('message')}")
            return 1
        print(f"ChangeGate recorded deployment '{dep_status}' -> state {res_dep.get('resulting_state')}.")
        return 0

    print(f"::error::Unsupported mode '{mode}'. Use 'gate', 'record-deployment', or 'full'.")
    return 1


if __name__ == "__main__":
    sys.exit(run_cli())
