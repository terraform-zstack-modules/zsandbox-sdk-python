import unittest
from zsvirt_sandbox import SandboxError, RequestTimeout


class RecoveryTests(unittest.TestCase):
    def test_original_keys_and_reads(self):
        for status, code, result in [(404, "NOT_FOUND", "stop"),
                                     (404, "PREVIEW_NOT_CREATED", "not_created"),
                                     (409, "PREVIEW_UNCONFIRMED", "check_original"),
                                     (403, "FORBIDDEN", "stop"),
                                     (429, "LIMIT", "retry_read"),
                                     (503, "OUTCOME_UNKNOWN", "retry_read")]:
            error = SandboxError(code, status=status)
            self.assertEqual(error.recovery(write=False), result)
            self.assertEqual(error.recovery(write=True), "check_original" if result == "retry_read" else result)
        self.assertEqual(RequestTimeout().recovery(write=True), "check_original")
