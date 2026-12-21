import hashlib
import json
import unittest
from unittest.mock import patch

from zsvirt_sandbox import SandboxClient, PermissionDenied, UnknownOutcome


class GovernanceTests(unittest.TestCase):
    def test_decimal_export(self):
        client = SandboxClient("http://localhost", lambda: "fixture")
        fields = [""] * 22
        fields[17], fields[19] = "USD", "9007199254740993.000001"
        line = json.dumps(fields)
        page = dict(hash=hashlib.sha256((line + "\n").encode()).hexdigest(),
                    rows=[line], totals={"USD": fields[19]}, quota="", count=1, columns=[],
                    precision=6, rounding="half-away-from-zero", snapshot="snapshot")
        with patch.object(client, "_json", return_value=page):
            self.assertEqual(client.governance({"limit": 1}, key="export"), page)

    def test_denied_and_timeout_remain_distinct(self):
        client = SandboxClient("http://localhost", lambda: "fixture")
        for issue in (PermissionDenied(status=403), UnknownOutcome(timed_out=True)):
            with patch.object(client, "_json", side_effect=issue), self.assertRaises(type(issue)):
                client.governance({"limit": 1}, key="export")
