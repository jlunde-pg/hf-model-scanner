"""Turn aidcli model-scan JSON output into a gating verdict.

Pure functions only (no network, no subprocess) so the rules can be unit tested.
The report shape follows the investigation notes: each file result carries
file_name, is_safe, has_issues, max_severity, analyses_results[], analyzer_errors,
global_errors and is_skipped. The parser is deliberately tolerant about nesting
because the top-level wrapper has not been verified against a real run.
"""
import json
import os
import re
from dataclasses import dataclass, field

SEVERITY_ORDER = {"NONE": 0, "INFO": 1, "LOW": 2, "MEDIUM": 3, "HIGH": 4, "CRITICAL": 5}
BLOCK_AT = SEVERITY_ORDER["HIGH"]

# Extensions that can carry model weights or executable payloads. If one of these
# was skipped by the scanner we cannot call the repo clean.
WEIGHT_EXTS = {
    ".bin", ".pt", ".pth", ".pkl", ".pickle", ".ckpt", ".h5", ".keras",
    ".onnx", ".safetensors", ".gguf", ".npy", ".npz", ".pb",
}

MAX_FINDINGS_CHARS = 3800


@dataclass
class Verdict:
    state: str  # clean | review | blocked | error
    max_severity: str = "NONE"
    scan_ids: list = field(default_factory=list)
    summary: str = ""


def extract_json(text):
    """Return the largest JSON object embedded in text (aidcli may print log lines first)."""
    if not text:
        return None
    try:
        return json.loads(text)
    except ValueError:
        pass
    decoder = json.JSONDecoder()
    best, best_len, pos = None, 0, 0
    while True:
        idx = text.find("{", pos)
        if idx == -1:
            break
        try:
            obj, end = decoder.raw_decode(text, idx)
        except ValueError:
            pos = idx + 1
            continue
        if end - idx > best_len:
            best, best_len = obj, end - idx
        pos = end
    return best


def walk(obj):
    """Yield every dict in a nested structure."""
    if isinstance(obj, dict):
        yield obj
        for value in obj.values():
            yield from walk(value)
    elif isinstance(obj, list):
        for item in obj:
            yield from walk(item)


def find_scan_ids(obj):
    ids = []
    for d in walk(obj):
        sid = d.get("scan_id")
        if isinstance(sid, str) and sid and sid not in ids:
            ids.append(sid)
    return ids


def _sev(value):
    return SEVERITY_ORDER.get(str(value or "NONE").strip().upper(), 0)


def _sev_name(rank):
    for name, r in SEVERITY_ORDER.items():
        if r == rank:
            return name
    return "NONE"


def _has_errors(d):
    return bool(d.get("analyzer_errors")) or bool(d.get("global_errors"))


def decide(report):
    """report: parsed JSON (dict or list of dicts). Returns a Verdict. Fails closed."""
    results = [d for d in walk(report) if "is_safe" in d]
    scan_ids = find_scan_ids(report)
    if not results:
        return Verdict("error", scan_ids=scan_ids,
                       summary="Scanner output contained no per-file results.")

    max_rank = 0
    findings = []
    any_unsafe = False
    any_errors = any(_has_errors(d) for d in walk(report))
    skipped_weights = []
    scanned = 0
    issues_without_severity = False

    for r in results:
        name = r.get("file_name") or r.get("file") or "(unknown file)"
        max_rank = max(max_rank, _sev(r.get("max_severity")))
        if r.get("is_safe") is False:
            any_unsafe = True
        if r.get("is_skipped"):
            if os.path.splitext(str(name))[1].lower() in WEIGHT_EXTS:
                skipped_weights.append(name)
        else:
            scanned += 1
        for a in r.get("analyses_results") or []:
            if not isinstance(a, dict):
                continue
            rank = _sev(a.get("severity"))
            max_rank = max(max_rank, rank)
            findings.append(
                f"{name}: [{str(a.get('severity', '?')).upper()}] "
                f"{a.get('threat_id', '')} {a.get('threat_type', '')}: {a.get('description', '')}".strip()
            )
        if r.get("has_issues") and not r.get("analyses_results") and _sev(r.get("max_severity")) == 0:
            issues_without_severity = True

    notes = []
    if any_unsafe or max_rank >= BLOCK_AT:
        state = "blocked"
        notes.append("Scanner flagged the model as unsafe or HIGH/CRITICAL severity.")
    elif any_errors:
        state = "review"
        notes.append("Scanner reported analyzer or global errors; result is incomplete.")
    elif skipped_weights:
        state = "review"
        notes.append("Weight files were skipped by the scanner: " + ", ".join(skipped_weights[:10]))
    elif scanned == 0:
        state = "review"
        notes.append("No files were actually scanned.")
    elif max_rank >= SEVERITY_ORDER["LOW"] or issues_without_severity:
        state = "review"
        notes.append("Lower-severity findings need a human decision.")
    else:
        state = "clean"
        notes.append(f"No findings. {scanned} file(s) scanned, {len(results) - scanned} skipped.")

    text = "\n".join(notes + findings)
    if len(text) > MAX_FINDINGS_CHARS:
        text = text[: MAX_FINDINGS_CHARS - 20] + "\n...[truncated]"
    return Verdict(state, _sev_name(max_rank), scan_ids, text)


REPO_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}/[A-Za-z0-9][A-Za-z0-9._-]{0,95}$")


def valid_repo_id(repo_id, allowed_authors=()):
    if not isinstance(repo_id, str) or not REPO_RE.match(repo_id):
        return False
    if allowed_authors:
        author = repo_id.split("/", 1)[0].lower()
        return author in {a.lower() for a in allowed_authors}
    return True
