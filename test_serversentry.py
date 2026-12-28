import tempfile
import unittest
from pathlib import Path

from serversentry import analyze_file, scan_directory


class ServerSentryTests(unittest.TestCase):

def test_detects_remote_event(self):
with tempfile.TemporaryDirectory() as directory:
file = Path(directory) / "test.lua"
file.write_text(
'RemoteEvent.OnServerEvent:Connect(function(player)\nend)',
encoding="utf-8"
)

findings = analyze_file(file)

self.assertTrue(
any(item["rule"] == "SS002" for item in findings)
)

def test_detects_loadstring(self):
with tempfile.TemporaryDirectory() as directory:
file = Path(directory) / "test.lua"
file.write_text(
'local code = loadstring(source)',
encoding="utf-8"
)

findings = analyze_file(file)

self.assertTrue(
any(item["rule"] == "SS003" for item in findings)
)

def test_ignores_other_file_types(self):
with tempfile.TemporaryDirectory() as directory:
file = Path(directory) / "notes.txt"
file.write_text("loadstring(source)", encoding="utf-8")

count, findings = scan_directory(Path(directory))

self.assertEqual(count, 0)
self.assertEqual(findings, [])


if __name__ == "__main__":
unittest.main()
