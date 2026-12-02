"""Scan worker: runs once per request inside a Fargate task.

Inputs (environment):
  REPO_ID, SCAN_RECORD_ID          set per task by the launcher Lambda
  AI_DEFENSE_API_KEY               from SSM (secret)
  AI_DEFENSE_BASE_URL              e.g. https://api.security.cisco.com
  SNOW_INSTANCE_URL, SNOW_USER, SNOW_PASSWORD
  ALLOWED_AUTHORS                  comma separated, empty = any
  MAX_MODEL_GB, SCAN_MODE (repo|files), SCAN_TIMEOUT_SECONDS

The worker never imports or loads model files. It only downloads and hands
them to aidcli, then reports a verdict back to the ServiceNow scan record.
"""
import os
import signal
import subprocess
import sys
import time

import requests

import gating

WORK = os.environ.get("WORK_DIR", "/work")
AIDCLI = os.environ.get("AIDCLI_BIN", "aidcli")
SNOW_URL = os.environ.get("SNOW_INSTANCE_URL", "").rstrip("/")
SNOW_TABLE = "u_hf_model_scan"
MODE = os.environ.get("SCAN_MODE", "repo")
MAX_GB = float(os.environ.get("MAX_MODEL_GB", "25"))
SCAN_TIMEOUT = int(os.environ.get("SCAN_TIMEOUT_SECONDS", "5400"))
OVERALL_TIMEOUT = SCAN_TIMEOUT + 1800
LOG_RAW = os.environ.get("LOG_RAW_OUTPUT", "1") == "1"
SECRET_ENVS = ("AI_DEFENSE_API_KEY", "SNOW_PASSWORD")


def log(msg):
    print(f"[scan] {msg}", flush=True)


def redact(text):
    for name in SECRET_ENVS:
        value = os.environ.get(name)
        if value:
            text = text.replace(value, "***")
    return text


def snow_update(record_id, fields):
    url = f"{SNOW_URL}/api/now/table/{SNOW_TABLE}/{record_id}"
    auth = (os.environ["SNOW_USER"], os.environ["SNOW_PASSWORD"])
    last = None
    for attempt in range(4):
        try:
            resp = requests.patch(url, auth=auth, json=fields, timeout=30,
                                  headers={"Accept": "application/json"})
            if resp.status_code < 300:
                return
            last = f"HTTP {resp.status_code}"
        except requests.RequestException as exc:
            last = type(exc).__name__
        time.sleep(2 ** attempt)
    raise RuntimeError(f"ServiceNow callback failed: {last}")


def run_aidcli(args):
    """Run aidcli, return parsed JSON report (or raise)."""
    env = dict(os.environ)
    proc = subprocess.run([AIDCLI, *args], capture_output=True, text=True,
                          timeout=SCAN_TIMEOUT, env=env)
    out = proc.stdout or ""
    if LOG_RAW:
        log("aidcli exit=%s stdout(tail)=%s" % (proc.returncode, redact(out[-20000:])))
        if proc.stderr:
            log("aidcli stderr(tail)=%s" % redact(proc.stderr[-4000:]))
    report = gating.extract_json(out)
    if report is None:
        tail = redact((proc.stderr or out)[-500:])
        raise RuntimeError(f"aidcli produced no JSON (exit {proc.returncode}): {tail}")
    return report


def main():
    record_id = os.environ["SCAN_RECORD_ID"]
    repo_id = os.environ["REPO_ID"]
    allowed = [a for a in os.environ.get("ALLOWED_AUTHORS", "").split(",") if a.strip()]

    def on_alarm(signum, frame):
        raise TimeoutError("scan exceeded the overall time limit")

    signal.signal(signal.SIGALRM, on_alarm)
    signal.alarm(OVERALL_TIMEOUT)

    try:
        if not gating.valid_repo_id(repo_id, allowed):
            snow_update(record_id, {"u_state": "error",
                                    "u_findings": "Repo id is malformed or its author is not on the allow list."})
            return 0

        snow_update(record_id, {"u_state": "running"})

        from huggingface_hub import HfApi, snapshot_download
        info = HfApi().model_info(repo_id, files_metadata=True)
        sha = info.sha or ""
        total_bytes = sum((s.size or 0) for s in (info.siblings or []))
        log(f"{repo_id} revision={sha} size={total_bytes / 1e9:.2f}GB mode={MODE}")

        if info.gated:
            snow_update(record_id, {"u_state": "review", "u_revision": sha,
                                    "u_findings": "Gated repository. A licensed HF token is required; manual handling needed."})
            return 0
        if total_bytes > MAX_GB * 1e9:
            snow_update(record_id, {"u_state": "review", "u_revision": sha,
                                    "u_findings": f"Repository is {total_bytes / 1e9:.1f}GB, over the {MAX_GB:g}GB automatic scan limit."})
            return 0

        if MODE == "files":
            local = os.path.join(WORK, "model")
            snapshot_download(repo_id, revision=sha, local_dir=local)
            reports = []
            for root, _dirs, files in os.walk(local):
                for name in sorted(files):
                    if os.path.splitext(name)[1].lower() in gating.WEIGHT_EXTS:
                        reports.append(run_aidcli(["model-scan", "run", "-f", os.path.join(root, name)]))
            if not reports:
                reports = [{"is_safe": True, "is_skipped": True, "file_name": "(no weight files found)"}]
            report = reports
        else:
            report = run_aidcli(["model-scan", "run", "--repo-url", f"https://huggingface.co/{repo_id}"])

        verdict = gating.decide(report)
        snow_update(record_id, {
            "u_state": verdict.state,
            "u_max_severity": verdict.max_severity,
            "u_scan_id": ",".join(verdict.scan_ids)[:250],
            "u_revision": sha,
            "u_findings": verdict.summary,
        })
        log(f"verdict={verdict.state} severity={verdict.max_severity}")
        return 0

    except Exception as exc:  # fail closed: report an error state, never "clean"
        message = redact(f"{type(exc).__name__}: {exc}")[:1000]
        log(f"failed: {message}")
        try:
            snow_update(record_id, {"u_state": "error", "u_findings": message})
        except Exception as cb_exc:
            log(f"callback also failed: {redact(str(cb_exc))}")
            return 2
        return 0
    finally:
        signal.alarm(0)


if __name__ == "__main__":
    sys.exit(main())
