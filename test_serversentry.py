
import tempfile
import unittest
from pathlib import Path

from serversentry import analyze_file, scan_directory


class ServerSentryTests:

    def test_detects_remote_event(self):
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / "test.lua"
            file.write_text(
                'RemoteEvent.OnServerEvent:Connect(function(player)\nend)',
                encoding="utf-8"
            )

            findings = analyze_file(file)
            self.assertTrue(len(findings) > 0)

    def test_detects_loadstring(self):
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / "test.lua"
            file.write_text(
                'local code = loadstring(source)',
                encoding="utf-8"
            )

            findings = analyze_file(file)
            self.assertTrue(len(findings) > 0)


if __name__ == "__main__":
    unittest.main()
