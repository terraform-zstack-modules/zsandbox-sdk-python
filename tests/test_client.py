import hashlib
import io
import json
import os
import socket
import subprocess
import sys
import threading
import time
import unittest
from unittest.mock import patch
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from zsvirt_sandbox import (
    PermissionDenied,
    RequestConflict,
    RequestTimeout,
    SandboxClient,
    SandboxError,
    TransportError,
    UnknownOutcome,
    WorkspaceState,
)

BOXES = "/api/v1alpha1/sandboxes"
SID = "01900000-0000-7000-8000-000000000001"
OID = "01900000-0000-7000-8000-000000000002"
TOKEN = "PRIVATE-TEST-MARKER"
ROOT = Path(__file__).resolve().parents[1]


class Fixture(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, status, content, media="application/json", **headers):
        if isinstance(content, dict):
            content = json.dumps(content).encode()
        try:
            self.send_response(status)
            self.send_header("Content-Type", media)
            self.send_header("Content-Length", str(len(content)))
            for name, value in headers.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(content)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def disconnect(self):
        self.close_connection = True
        self.connection.shutdown(socket.SHUT_RDWR)

    def handle_request(self):
        state = self.server.fixture
        state["requests"].append((self.command, self.path))
        if self.headers.get("Authorization") != f"Bearer {TOKEN}" or state["revoked"]:
            # An unexpected provider response must never flow into exception text.
            return self.reply(401, {"error": TOKEN})
        if state["delay"]:
            time.sleep(state["delay"])
        if state["redirect"]:
            return self.reply(302, {}, Location="/admin")
        if state["unknown"] and self.path.endswith("/executions"):
            return self.reply(409, {"error": "OUTCOME_UNKNOWN", "executionId": OID})
        key = self.headers.get("Idempotency-Key")
        data = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        if self.path.endswith("/executions") and state.get("editor_error"):
            return self.reply(state["editor_error"], {"error": "EDITOR_UNSUPPORTED"})
        if self.path.endswith("/previews"):
            state["effects"][key] += 1
            status, code = state["preview_error"]
            return self.reply(status, {"error": code})
        if self.path.endswith("/developer"):
            state["effects"][key] += 1
            if key == "input":
                return self.disconnect()
            if key == "legacy":
                return self.reply(501, dict(error="DEVELOPMENT_UNSUPPORTED"))
            return self.reply(200, dict(state="Cancelled", sequence=1, executionId=OID, events=[]))
        if self.path == "/api/v1alpha1/workspaces" and key == "restore":
            state["effects"][key] += 1
            return self.disconnect()
        if self.path == "/api/v1alpha1/workspace-operations/restore":
            return self.reply(200, dict(key="restore", workspaceId=OID, sandboxId=SID,
                                        intent=dict(action="restore"), state="Applied"))
        if self.path.startswith(f"{BOXES}/{SID}/reads"):
            if key == "cut":
                return self.disconnect()
            return self.reply(200, dict(requestId=OID, state="Succeeded", amount=42, private=TOKEN))
        if key and key in state["replays"]:
            previous = state["replays"][key]
            if previous[:2] != (self.path, data):
                return self.reply(409, {"error": "CONFLICT"})
            return self.reply(*previous[2:])

        path = self.path
        operation = None
        artifacts = f"{BOXES}/{SID}/artifacts"
        if path == BOXES and self.command == "POST":
            operation, result = "create", (202, {"sandboxId": SID, "operationId": OID})
        elif path == artifacts and self.command == "POST":
            operation = "artifact"
            manifest = json.loads(data)
            result = (200, {"artifactId": OID, "state": "Ready", "sha256": manifest["sha256"]})
        elif path == f"{artifacts}/{OID}/access":
            state["artifact_access"] = json.loads(data)
            return self.reply(204, b"")
        elif path == f"{artifacts}/{OID}/content":
            content = b"42\n"
            return self.reply(200, content, "application/octet-stream",
                              **{"X-Content-SHA256": hashlib.sha256(content).hexdigest()})
        elif path == BOXES + "/" + SID + "/connect":
            return self.reply(200, {"ready": True, "protocolVersion": 2})
        elif path.endswith("/files/utilization.csv"):
            if self.command == "GET":
                return self.reply(200, state["file"], "application/octet-stream",
                                  **{"X-Content-SHA256": hashlib.sha256(state["file"]).hexdigest()})
            operation, state["file"] = "write", data
            result = (200, {"sha256": hashlib.sha256(data).hexdigest()})
        elif "/python-sessions" in path:
            if state.get("session_unsupported"):
                return self.reply(501, {"error": "PYTHON_SESSION_UNSUPPORTED"})
            if path.endswith("/python-sessions"):
                operation, eid = "open", SID
            elif path.endswith("/executions"):
                if set(json.loads(data)) != {"source"}:
                    return self.reply(400, {"error": "INVALID_ARGUMENT"})
                operation, eid = "cell", OID
            else:
                operation, eid = "close", OID
            result = (200, {"executionId": eid, "state": "Exited", "exitCode": 0})
        elif path.endswith("/executions"):
            operation = "exec"
            eid = f"01900000-0000-7000-8000-{100 + state['effects']['exec']:012}"
            argv = json.loads(data)["argv"]
            if state["emulate_python"]:
                self.assert_guest_python(argv)
                guest_dir = state["guest_dir"]
                completed = subprocess.run([sys.executable, *argv[1:]], cwd=guest_dir,
                                           capture_output=True, text=True)
                exit_code, stdout, stderr = completed.returncode, completed.stdout, completed.stderr
            else:
                exit_code, stdout, stderr = 0, "42\n", ""
            result = (202, {"executionId": eid, "state": "Exited", "exitCode": exit_code,
                            "stdout": stdout, "stderr": stderr})
        elif path.endswith("/events"):
            cursor = self.headers.get("Last-Event-ID")
            first = b'id: 1\nevent: stdout\ndata: {"cursor":1,"type":"stdout","data":"NDIK"}\n\n'
            last = b'id: 2\nevent: exit\ndata: {"cursor":2,"type":"exit","exitCode":0}\n\nevent: end\ndata: {}\n\n'
            return self.reply(200, first if cursor == "0" else last, "text/event-stream")
        elif path == BOXES + "/" + SID:
            if self.command == "GET":
                reclaimed = state["effects"]["destroy"] > 0
                return self.reply(200, {"sandboxId": SID, "state": "Destroyed" if reclaimed else "Ready",
                                       "reclaimedAt": "2026-12-07T00:00:00Z" if reclaimed else None})
            operation, result = "destroy", (202, {"sandboxId": SID, "operationId": OID})
        if operation is None:
            return self.reply(404, {"error": "NOT_FOUND"})
        state["effects"][operation] += 1
        state["replays"][key] = (path, data, *result)
        if operation in state["drop"]:
            state["drop"].remove(operation)
            return self.disconnect()
        self.reply(*result)

    def assert_guest_python(self, argv):
        # This fixture evaluates only the two fixed scripts from the local example.
        columns = ("wrong", "utilization")
        allowed = [
            ["python3", "-c", "import csv; rows=csv.DictReader(open('utilization.csv', newline='')); "
             f"print(sum(int(r['{column}']) for r in rows))"] for column in columns
        ]
        if argv not in allowed:
            raise AssertionError("unexpected fixture program")
        root = self.server.fixture["guest_dir"]
        (root / "utilization.csv").write_bytes(self.server.fixture["file"])

    do_GET = do_POST = do_PUT = do_DELETE = handle_request


class ClientTests(unittest.TestCase):
    def setUp(self):
        self.state = dict(requests=[], effects=Counter(), replays={}, revoked=False, delay=0,
                          redirect=False, unknown=False, emulate_python=False, drop=set())
        server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
        server.fixture = self.state
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        self.endpoint = f"http://127.0.0.1:{server.server_port}"
        self.client = SandboxClient(self.endpoint, lambda: TOKEN)

    def test_old_guest_editor_rejection_is_definitive_only_for_501(self):
        self.state["editor_error"] = 501
        with self.assertRaises(SandboxError) as denied:
            self.client.start_execution(SID, ["pwd"], key="editor")
        self.assertEqual(denied.exception.code, "EDITOR_UNSUPPORTED")
        self.state["editor_error"] = 503
        with self.assertRaises(UnknownOutcome):
            self.client.start_execution(SID, ["pwd"], key="unavailable")

    def test_preview_not_created_is_distinct_from_missing_or_denied(self):
        command = dict(action="open", executionId=OID, port=8080, seconds=120)
        for status, code, expected in ((404, "PREVIEW_NOT_CREATED", "PREVIEW_NOT_CREATED"),
                                       (404, "NOT_FOUND", "NOT_FOUND"),
                                       (404, TOKEN, "HTTP_ERROR"),
                                       (403, "FORBIDDEN", "FORBIDDEN")):
            with self.subTest(status=status, code=expected):
                self.state["preview_error"] = status, code
                with self.assertRaises(SandboxError) as caught:
                    self.client.preview(SID, command, key="original")
                self.assertEqual((caught.exception.status, caught.exception.code), (status, expected))
        self.assertEqual(self.state["effects"]["original"], 4)

    def test_lookup_preview_stays_pending(self):
        self.state["preview_error"] = 409, "PREVIEW_UNCONFIRMED"
        with self.assertRaises(SandboxError) as caught:
            self.client.lookup_preview(SID, OID, 120, key="original")
        self.assertEqual(caught.exception.code, "PREVIEW_UNCONFIRMED")
        self.assertEqual(self.state["effects"]["original"], 1)

    def test_developer_input_is_not_replayed(self):
        with self.assertRaises(UnknownOutcome):
            self.client.developer(SID, dict(action="input", sequence=1, input=b"test", executionId=OID), key="input")
        self.assertEqual(self.state["effects"]["input"], 1)
        frame = dict(action="status", executionId=OID)
        self.assertEqual(self.client.developer(SID, frame, key="status")["state"], "Cancelled")
        with self.assertRaises(SandboxError) as legacy:
            self.client.developer(SID, frame, key="legacy")
        self.assertEqual(legacy.exception.code, "DEVELOPMENT_UNSUPPORTED")
        self.state["revoked"] = True
        with self.assertRaises(PermissionDenied):
            self.client.developer(SID, frame, key="revoked")

    def test_wake_refusals_keep_original_point(self):
        for state in (WorkspaceState.NO_CAPACITY, WorkspaceState.DISK_REQUIRED):
            result = self.client._workspace_operation(dict(key="wake", intent={"action": "wake"},
                state=state.value, mode="memory", workspaceId=OID, versionId=SID), "wake")
            self.assertIs(result["state"], state)
            self.assertEqual(result["versionId"], SID)

    def test_workspace_status_after_lost_response(self):
        with self.assertRaises(UnknownOutcome) as lost:
            self.client.submit_workspace(dict(action="restore", workspaceId=OID, versionId=SID,
                                              lease=2, ttlSeconds=300), key="restore")
        original = self.client.workspace_operation(lost.exception.request_key)
        self.assertIs(original["state"], WorkspaceState.APPLIED)
        self.assertEqual((original["workspaceId"], original["sandboxId"]), (OID, SID))
        self.assertEqual(self.state["effects"]["restore"], 1)

    def test_registered_read_calendar_dates(self):
        for day in ("2023-02-29", "2024-02-30", "2026-04-31", "2026-00-10", "2026-13-01", "2026-01-00"):
            with self.subTest(day=day), self.assertRaises(ValueError):
                self.client.submit_read(SID, "summary", day, key="invalid")
        self.assertEqual(self.state["requests"], [])
        for day in ("2000-02-29", "2024-02-29", "2099-12-31"):
            self.client.submit_read(SID, "summary", day, key=day)
        self.assertEqual(len(self.state["requests"]), 3)

    def test_registered_read_never_retries(self):
        for key, delay in (("cut", 0), ("slow", 0.2)):
            self.state["delay"] = delay
            with self.assertRaises(UnknownOutcome) as caught:
                self.client.submit_read(SID, "summary", "2026-12-15", key=key, timeout=0.05)
            self.assertEqual(caught.exception.request_key, key)
            self.assertEqual(caught.exception.timed_out, bool(delay))
        self.state.update(delay=0)
        self.assertEqual(self.client.read_status(SID, "cut"), dict(requestId=OID, state="Succeeded", amount=42))
        self.state["revoked"] = True
        with self.assertRaises(PermissionDenied) as caught:
            self.client.read_status(SID, "cut")
        self.assertNotIn(TOKEN, str(caught.exception))
        self.assertEqual([m for m, _ in self.state["requests"]], ["POST", "POST", "GET", "GET"])

    def test_publish_retained_artifact_and_manage_access(self):
        digest = hashlib.sha256(b"42\n").hexdigest()
        artifact = self.client.publish_artifact(SID, OID, "reports/result.csv", length=3,
                                                sha256=digest, content_type="text/csv", key="retain")
        self.assertEqual(artifact["artifactId"], OID)
        self.client.grant_artifact(SID, OID, SID, permission="content")
        self.assertEqual(self.state["artifact_access"]["permission"], "content")
        self.assertEqual(self.client.download_artifact(SID, OID), b"42\n")
        self.client.revoke_artifact(SID, OID, SID)
        self.assertEqual(self.state["artifact_access"], {"action": "revoke", "recipient": SID})

    def test_file_resume_uses_confirmed_remote_and_local_offsets(self):
        block = b"a" * (256 << 10)
        content = block + b"tail"
        expected = hashlib.sha256(content).hexdigest()
        batch = {"limits": {"chunkBytes": len(block)},
                 "files": [{"length": len(content), "sha256": expected, "confirmedOffset": len(block)}]}
        with patch.object(self.client, "file_transfer", return_value=batch), \
                patch.object(self.client, "upload_chunk", return_value={"confirmedOffset": len(content)}) as upload, \
                patch.object(self.client, "commit_file_upload", return_value={"state": "Committed"}):
            self.assertEqual(self.client.upload_file_from(SID, OID, 0, io.BytesIO(content))["state"], "Committed")
            upload.assert_called_once_with(SID, OID, 0, len(block), b"tail")
        staging = io.BytesIO(block + b"ta")
        with patch.object(self.client, "file_transfer", return_value=batch), \
                patch.object(self.client, "download_chunk", return_value=b"tail") as download:
            self.client.download_file_into(SID, OID, 0, staging)
            download.assert_called_once_with(SID, OID, 0, len(block))
        self.assertEqual(staging.getvalue(), content)

    def test_python_session_routes_and_uncertain_cell(self):
        self.state["session_unsupported"] = True
        with self.assertRaises(SandboxError) as unsupported:
            self.client.open_python_session(SID, key="old-image")
        self.assertEqual(unsupported.exception.code, "PYTHON_SESSION_UNSUPPORTED")
        self.state["session_unsupported"] = False
        session = self.client.open_python_session(SID, key="open")
        self.assertEqual(session, SID)
        self.state["drop"] = {"cell"}
        with self.assertRaises(UnknownOutcome) as cell:
            self.client.start_python_cell(SID, session, "total += 1", key="cell")
        self.assertEqual(cell.exception.request_key, "cell")
        self.assertEqual(self.state["effects"]["cell"], 1)
        self.assertEqual(self.client.evaluate_python_cell(SID, session, "total += 1", key="cell")["executionId"], OID)
        self.assertEqual(self.state["effects"]["cell"], 1)
        self.assertEqual(self.client.close_python_session(SID, session, key="close")["exitCode"], 0)
        self.assertEqual(self.state["requests"][-1], ("DELETE", f"{BOXES}/{SID}/python-sessions/{session}"))

    def test_lost_acknowledgements_are_recovered_under_same_keys(self):
        self.state["drop"] = {"create", "exec"}
        with self.assertRaises(UnknownOutcome) as create:
            self.client.create("agent-linux-v3", key="create-1")
        self.assertEqual(create.exception.request_key, "create-1")
        self.assertEqual(self.client.create("agent-linux-v3", key="create-1")["sandboxId"], SID)
        with self.assertRaises(RequestConflict):
            self.client.create("agent-linux-v3", key="create-1", ttl_seconds=100)
        with self.assertRaises(UnknownOutcome) as execution:
            self.client.start_execution(SID, ["echo", "42"], key="exec-1")
        self.assertEqual(execution.exception.request_key, "exec-1")
        self.assertEqual(self.client.start_execution(SID, ["echo", "42"], key="exec-1")["stdout"], "42\n")
        self.assertEqual(self.state["effects"], Counter(create=1, exec=1))
        self.assertEqual(len(self.state["requests"]), 5)

    def test_revoke_unknown_and_local_timeout_have_distinct_outcomes(self):
        self.state["revoked"] = True
        with self.assertRaises(PermissionDenied) as denied:
            self.client.connect(SID)
        self.assertNotIn(TOKEN, str(denied.exception))
        self.state.update(revoked=False, unknown=True)
        with self.assertRaises(UnknownOutcome) as unknown:
            self.client.start_execution(SID, ["echo", "42"], key="exec-1")
        self.assertEqual(unknown.exception.execution_id, OID)
        self.assertFalse(unknown.exception.timed_out)
        self.state["delay"] = 0.15
        with self.assertRaises(RequestTimeout):
            self.client.connect(SID, timeout=0.025)
        with self.assertRaises(UnknownOutcome) as slow_write:
            client = SandboxClient(self.endpoint, lambda: TOKEN, timeout=0.025)
            client.create("agent-linux-v3", key="slow")
        self.assertTrue(slow_write.exception.timed_out)

    def test_socket_timeout_classification(self):
        with patch("http.client.HTTPConnection.getresponse", side_effect=socket.timeout("deadline")):
            with self.assertRaises(RequestTimeout):
                self.client.connect(SID)
            with self.assertRaises(UnknownOutcome) as caught:
                self.client.create("agent-linux-v3", key="original-key")
        self.assertTrue(caught.exception.timed_out)
        self.assertEqual(caught.exception.request_key, "original-key")

    def test_connection_reset_is_not_a_timeout(self):
        with patch("http.client.HTTPConnection.getresponse", side_effect=ConnectionResetError()):
            with self.assertRaises(TransportError):
                self.client.connect(SID)
            with self.assertRaises(UnknownOutcome) as caught:
                self.client.create("agent-linux-v3", key="original-key")
        self.assertFalse(caught.exception.timed_out)
        self.assertEqual(caught.exception.request_key, "original-key")

    def test_cursor_resume_only_performs_reads(self):
        stream = self.client.events(SID, OID)
        self.assertEqual(next(stream).data, b"42\n")
        with self.assertRaises(TransportError) as interrupted:
            next(stream)
        self.assertEqual(interrupted.exception.cursor, 1)
        events = list(self.client.events(SID, OID, after=1))
        self.assertEqual([(event.cursor, event.type, event.exit_code) for event in events], [(2, "exit", 0)])
        self.assertEqual(self.state["effects"], Counter())
        self.assertEqual(len(self.state["requests"]), 2)

    def test_redirect_and_invalid_paths_are_not_followed(self):
        self.state["redirect"] = True
        with self.assertRaises(SandboxError) as response:
            self.client.connect(SID)
        self.assertEqual(response.exception.status, 302)
        for path in ("a/../b", "/root", "a//b", "a\\b", "a/%2f"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.client.read_file(SID, path)
        self.assertEqual(self.state["requests"], [("GET", BOXES + "/" + SID + "/connect")])

    def test_installed_example_recovers_in_independent_process(self):
        from tempfile import TemporaryDirectory

        with TemporaryDirectory() as guest:
            self.state.update(emulate_python=True, guest_dir=Path(guest))
            env = dict(os.environ, ZSVIRT_SANDBOX_ENDPOINT=self.endpoint, ZSVIRT_SANDBOX_TOKEN=TOKEN)
            example = [sys.executable, ROOT / "examples/repair.py", "test-run"]
            failed = subprocess.run([*example, "fail"], check=True, env=env, capture_output=True, text=True)
            first = json.loads(failed.stdout)
            repaired = subprocess.run([*example, "repair", first["sandboxId"], first["executionId"], first["inputDigest"]],
                                      check=True, env=env, capture_output=True, text=True)
            second = json.loads(repaired.stdout)
        self.assertEqual(first["exitCode"], 1)
        self.assertEqual(first["inputDigest"], second["inputDigest"])
        self.assertNotEqual(first["executionId"], second["executionId"])
        self.assertEqual(second["total"], 42)
        self.assertTrue(second["reclaimed"])
        self.assertEqual(self.state["effects"], Counter(create=1, write=1, exec=2, destroy=1))
        self.assertNotIn(TOKEN, failed.stdout + failed.stderr + repaired.stdout + repaired.stderr)
