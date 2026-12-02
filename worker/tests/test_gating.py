import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import gating  # noqa: E402


def file_result(name, safe=True, severity="NONE", analyses=None, skipped=False, errors=None):
    return {
        "file_name": name, "is_safe": safe, "has_issues": bool(analyses),
        "max_severity": severity, "analyses_results": analyses or [],
        "analyzer_errors": errors or [], "global_errors": [], "is_skipped": skipped,
    }


MALICIOUS = file_result("evil.pkl", safe=False, severity="CRITICAL", analyses=[
    {"description": "Dangerous REDUCE operation: os.system", "severity": "CRITICAL",
     "threat_type": "OS_COMMAND", "threat_id": "MDL-008"},
    {"description": "Unsafe import detected: os", "severity": "HIGH",
     "threat_type": "UNSAFE_IMPORT", "threat_id": "MDL-002"},
])


class DecideTests(unittest.TestCase):
    def test_clean(self):
        v = gating.decide({"scan_id": "abc", "results": [
            file_result("model.safetensors"),
            file_result("config.json", skipped=True)]})
        self.assertEqual(v.state, "clean")
        self.assertEqual(v.scan_ids, ["abc"])

    def test_malicious_blocks(self):
        v = gating.decide({"scan_id": "x", "results": [MALICIOUS]})
        self.assertEqual(v.state, "blocked")
        self.assertEqual(v.max_severity, "CRITICAL")
        self.assertIn("MDL-008", v.summary)

    def test_high_severity_blocks_even_if_marked_safe(self):
        v = gating.decide([file_result("m.bin", safe=True, severity="HIGH")])
        self.assertEqual(v.state, "blocked")

    def test_low_severity_goes_to_review(self):
        v = gating.decide([file_result("m.bin", severity="LOW", analyses=[
            {"description": "odd", "severity": "LOW", "threat_type": "X", "threat_id": "MDL-1"}])])
        self.assertEqual(v.state, "review")

    def test_analyzer_errors_go_to_review(self):
        v = gating.decide([file_result("m.safetensors", errors=["analyzer crashed"])])
        self.assertEqual(v.state, "review")

    def test_skipped_weight_file_goes_to_review(self):
        v = gating.decide([file_result("a.safetensors"), file_result("b.pt", skipped=True)])
        self.assertEqual(v.state, "review")

    def test_nothing_scanned_goes_to_review(self):
        v = gating.decide([file_result("config.json", skipped=True)])
        self.assertEqual(v.state, "review")

    def test_no_results_is_error_not_clean(self):
        self.assertEqual(gating.decide({"scan_id": "x"}).state, "error")


class ParseTests(unittest.TestCase):
    def test_json_after_log_lines(self):
        text = 'INFO registering scan\nvalidating url\n{"scan_id": "s1", "files": [{"is_safe": true}]}\n'
        obj = gating.extract_json(text)
        self.assertEqual(obj["scan_id"], "s1")

    def test_no_json(self):
        self.assertIsNone(gating.extract_json("Error: Authentication error"))


class RepoIdTests(unittest.TestCase):
    def test_valid(self):
        self.assertTrue(gating.valid_repo_id("Qwen/Qwen3-4B", ["Qwen"]))
        self.assertTrue(gating.valid_repo_id("qwen/Qwen3-4B", ["Qwen"]))

    def test_wrong_author(self):
        self.assertFalse(gating.valid_repo_id("evil/model", ["Qwen"]))

    def test_malformed(self):
        for bad in ["Qwen", "Qwen/../x", "Qwen/a b", "https://huggingface.co/Qwen/x", "", None]:
            self.assertFalse(gating.valid_repo_id(bad, ["Qwen"]), bad)


if __name__ == "__main__":
    unittest.main()
