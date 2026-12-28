import tempfile
import unittest
import json

from pathlib import Path

from serversentry import (
    analyze_text,
    analyze_file,
    scan_directory,
    RULES
)


class ServerSentryTests(unittest.TestCase):

    def test_all_rules_exist(self):
        self.assertEqual(len(RULES), 8)

    def test_currency_detection(self):
        findings = analyze_text("Coins.Value = 500")
        self.assertEqual(findings[0]["rule_id"], "SS001")

    def test_remote_event_detection(self):
        findings = analyze_text("RemoteEvent.OnServerEvent:Connect(function() end)")
        self.assertTrue(any(f["rule_id"] == "SS002" for f in findings))

    def test_dynamic_execution(self):
        findings = analyze_text("loadstring(code)()")
        self.assertTrue(any(f["rule_id"] == "SS003" for f in findings))

    def test_http_detection(self):
        findings = analyze_text("HttpService:GetAsync(url)")
        self.assertTrue(any(f["rule_id"] == "SS004" for f in findings))

    def test_datastore_detection(self):
        findings = analyze_text("store:SetAsync(key, value)")
        self.assertTrue(any(f["rule_id"] == "SS005" for f in findings))

    def test_client_permission_detection(self):
        findings = analyze_text("LocalPlayer.IsAdmin = true")
        self.assertTrue(any(f["rule_id"] == "SS006" for f in findings))

    def test_movement_detection(self):
        findings = analyze_text(
            "RemoteEvent.OnServerEvent:Connect(function(player, Position) end)"
        )
        self.assertTrue(any(f["rule_id"] == "SS007" for f in findings))

    def test_credential_detection(self):
        findings = analyze_text('api_key = "abcdef123456"')
        self.assertTrue(any(f["rule_id"] == "SS008" for f in findings))

    def test_comments_are_ignored(self):
        findings = analyze_text("-- loadstring(code)")
        self.assertEqual(findings, [])

    def test_clean_file(self):
        findings = analyze_text("local player = game.Players.LocalPlayer")
        self.assertEqual(findings, [])

    def test_line_numbers(self):
        findings = analyze_text(
            "local x = 1\nlocal y = 2\nloadstring(code)"
        )
        self.assertEqual(findings[0]["line"], 3)

    def test_empty_file(self):
        self.assertEqual(analyze_text(""), [])

    def test_multiple_findings(self):
        findings = analyze_text(
            "loadstring(code)\nHttpService:GetAsync(url)"
        )
        self.assertEqual(len(findings), 2)

    def test_unsupported_extension(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "example.txt"
            path.write_text("loadstring(code)")
            self.assertEqual(analyze_file(path), [])

    def test_recursive_scanning(self):
        with tempfile.TemporaryDirectory() as directory:
            nested = Path(directory) / "nested"
            nested.mkdir()

            (nested / "script.lua").write_text("loadstring(code)")

            count, findings = scan_directory(directory)

            self.assertEqual(count, 1)
            self.assertEqual(len(findings), 1)

    def test_missing_directory(self):
        with self.assertRaises(ValueError):
            scan_directory("directory_that_does_not_exist_12345")

    def test_json_report_data(self):
        report = {
            "files_scanned": 1,
            "total_findings": 0,
            "findings": []
        }

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            path.write_text(json.dumps(report))

            loaded = json.loads(path.read_text())
            self.assertEqual(loaded["total_findings"], 0)


if __name__ == "__main__":
    unittest.main()
