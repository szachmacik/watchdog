import unittest

from watchdog import normalize_ollama_results, rule_severity


class WatchdogValidationTests(unittest.TestCase):
    def test_only_accepts_current_apps_and_allowed_severities(self):
        items = [
            {"app": "api", "severity": "critical", "likely_cause": "crash loop"},
            {"app": "unknown", "severity": "critical", "likely_cause": "ignored"},
            {"app": "worker", "severity": "fatal", "likely_cause": "invalid severity"},
            {"app": "bad-shape", "severity": [], "likely_cause": "invalid type"},
            "not-an-object",
        ]

        result = normalize_ollama_results(items, {"api", "worker", "bad-shape"})

        self.assertEqual(set(result), {"api"})
        self.assertEqual(result["api"]["severity"], "critical")

    def test_model_cause_is_bounded(self):
        result = normalize_ollama_results(
            [{"app": "api", "severity": "warning", "likely_cause": "x" * 1000}],
            {"api"},
        )

        self.assertEqual(len(result["api"]["likely_cause"]), 500)

    def test_rule_severity_uses_restart_count(self):
        self.assertEqual(
            rule_severity({"status": "restarting", "restarts": 8})[0],
            "critical",
        )
        self.assertEqual(
            rule_severity({"status": "exited", "restarts": 1})[0],
            "warning",
        )


if __name__ == "__main__":
    unittest.main()
