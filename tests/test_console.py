import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from zsvirt_sandbox import PermissionDenied, ProtocolError, SandboxClient, SandboxError, UnknownOutcome

SID = "01900000-0000-7000-8000-000000000001"
AT = "2026-12-19T01:02:03Z"


class Capture(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        url = urlsplit(self.path)
        body = self.rfile.read(int(self.headers.get("content-length", 0)))
        self.server.calls.append((self.command, url.path, parse_qs(url.query),
                                  self.headers.get("Idempotency-Key"), json.loads(body) if body else None))
        self.send_response(self.server.status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(self.server.reply).encode())

    do_POST = do_GET


class ConsoleTests(unittest.TestCase):
    def setUp(self):
        server = self.server = ThreadingHTTPServer(("127.0.0.1", 0), Capture)
        self.addCleanup(server.server_close)
        server.calls = []
        server.status = 200
        server.reply = {}
        threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
        self.addCleanup(server.shutdown)
        self.client = SandboxClient(f"http://127.0.0.1:{server.server_port}", lambda: "synthetic")

    def test_inventory_assist(self):
        self.server.reply = dict(asOf=AT, items=[], hasMore=False, suggestions=["team=评审+b"])
        self.assertEqual(self.client.inventory(suggest="team=")["suggestions"], ["team=评审+b"])
        labels = [["team", "评审+b"], ["stage", "x=y"]]
        self.client.inventory(labels=labels)
        self.assertEqual(json.loads(self.server.calls[-1][2]["labels"][0]), labels)
        with self.assertRaises(ValueError):
            self.client.inventory(labels=labels, label_key="team", label_value="old")
        with self.assertRaises(ValueError):
            self.client.inventory(labels=labels, suggest="team")
        self.assertEqual(len(self.server.calls), 2)

    def test_conditional_write_fences(self):
        page = self.server.reply = dict(asOf=AT, items=[], hasMore=False, version="v", truncated=False)
        for editor, code in [(None, "EDITOR_UNSUPPORTED"),
                             (dict(sandboxId=SID, protocol=True, generation=1, createOnly=True), "EDITOR_UNSUPPORTED"),
                             (dict(sandboxId=SID, protocol=1, generation=2, createOnly=True), "STALE_GENERATION")]:
            if editor:
                page["editor"] = editor
            with self.assertRaises(SandboxError) as caught:
                self.client.create_file(SID, "x", b"x", key="stable", generation=1)
            self.assertEqual(caught.exception.code, code)
        self.assertEqual([r[0] for r in self.server.calls], ["GET"] * 3)

    def test_network_evidence(self):
        facts = dict(inbound=dict(direction="inbound"), outbound=dict(direction="outbound"),
                     lastDenial=dict(reason="READ_DENIED", generation=1), unavailable=["dns"])
        self.server.reply = dict(asOf=AT, controlledRead="denied", preview="disabled", facts=facts)
        self.assertEqual(self.client.network(SID)["facts"], facts)
        facts["operations"] = [dict(operation="query", target="docs", source="application-grant",
                                    version=1, status="idle", expiresAt=AT, reason="UNOBSERVED")]
        self.assertEqual(self.client.network(SID)["facts"]["operations"][0]["reason"], "UNOBSERVED")
        facts["operations"][0]["reason"] = 7
        with self.assertRaises(ProtocolError):
            self.client.network(SID)
        del facts["operations"]
        facts["outbound"]["observedAt"] = 7
        with self.assertRaises(ProtocolError):
            self.client.network(SID)
        facts["outbound"]["observedAt"] = AT
        facts["inbound"]["direction"] = "outbound"
        with self.assertRaises(ProtocolError):
            self.client.network(SID)

    def test_workspace_continuity(self):
        s, c = self.server, self.client
        row = dict(workspaceId=SID, phase="Idle", lease=1, versions=[dict(versionId=SID, sourceLease=0)])
        s.reply = row
        self.assertIsNone(c.workspace(SID).get("serverTime"))
        row["versions"][0]["recovery"] = {"disk":"RECHECK"}
        self.assertEqual(c.workspace(SID)["versions"][0]["recovery"]["disk"], "RECHECK")
        row["versions"][0]["recovery"]["disk"] = True
        with self.assertRaises(ProtocolError):
            c.workspace(SID)
        del row["versions"][0]["recovery"]
        row.update(serverTime=AT, renewable=False, renewalReason="QUOTA", lastLease=0)
        self.assertEqual(c.workspace(SID)["versions"][0]["sourceLease"], 0)
        row.update(templateVersion="v", versionCount=1)
        s.reply = dict(asOf=AT, items=[row], hasMore=False)
        item = c.workspaces()["items"][0]
        self.assertIs(item["renewable"], False)
        self.assertEqual(item["serverTime"], AT)
        self.assertEqual(item["lastLease"], 0)
        row["serverTime"] = "tomorrow"
        with self.assertRaises(ProtocolError):
            c.workspaces()
        s.reply = row
        with self.assertRaises(ProtocolError):
            c.workspace(SID)
        self.assertTrue(all(call[0] == "GET" for call in s.calls))

    def test_one_page_and_nullable_values(self):
        server, c = self.server, self.client
        server.reply = dict(revision="console-v1", serverTime=AT, features={"inventory": True})
        self.assertTrue(c.capabilities()["features"]["inventory"])
        server.status, server.reply = 202, dict(sandboxId=SID, operationId=SID)
        labels = {"team": "评审 + b"}
        self.assertEqual(c.create_labeled("agent-linux-v3", labels, key="k")["sandboxId"], SID)
        self.assertEqual(server.calls[-1][3:], ("k", dict(templateVersion="agent-linux-v3", metadata=labels)))
        server.status = 200
        server.reply = dict(asOf=AT, items=[dict(sandboxId=SID, metadata=labels, state="Future")],
                            nextCursor="next", hasMore=True)
        page = c.inventory(label_key="team", label_value=labels["team"], created_from=AT, memory_mib=128, cursor="+/=")
        self.assertEqual(server.calls[-1][2], dict(labelKey=["team"], labelValue=[labels["team"]],
                                                  createdFrom=[AT], memoryMiB=["128"], cursor=["+/="]))
        self.assertEqual(page["items"][0]["state"], "Future")
        self.assertEqual(page["nextCursor"], "next")
        server.reply = dict(asOf=AT, items=[dict(executionId=SID, exitCode=0)])
        self.assertEqual(c.executions(SID, state="Exited")["items"][0]["exitCode"], 0)
        server.reply = dict(asOf=AT, items=[], partial=True)
        self.assertTrue(c.lifecycle(SID, kind="created")["partial"])
        self.assertTrue(c.logs(SID, q="FAILED", source="execution")["partial"])
        self.assertEqual(server.calls[-1][2]["q"], ["FAILED"])
        server.reply = dict(asOf=AT, controlledRead="disabled", preview="denied")
        self.assertEqual(c.network(SID)["controlledRead"], "disabled")
        server.reply = dict(asOf=AT, step=60, items=[dict(sandboxId=SID, quality="partial", cpuPercent=None, diskBytes=0)])
        self.assertIsNone(c.metrics(SID, step=60)["items"][0]["cpuPercent"])
        self.assertEqual(c.latest_metrics([SID])["items"][0]["diskBytes"], 0)
        self.assertEqual(server.calls[-1][2], {"ids": [SID]})
        server.reply = dict(asOf=AT, project="demo", coverage=None, items=[], limits=[])
        self.assertIsNone(c.concurrency()["coverage"])
        self.assertEqual([v[1][len("/api/v1alpha1/"):] for v in server.calls],
                         ["capabilities", "sandboxes/inventory", "sandboxes/inventory"] +
                         [f"sandboxes/{SID}/{v}" for v in ("executions", "lifecycle", "logs", "network", "metrics")] +
                         ["sandboxes/metrics/latest", "governance/concurrency"])

    def test_inventory_identity_and_stable_order(self):
        c, s = self.client, self.server
        s.reply = dict(asOf=AT, items=[dict(sandboxId=SID, destroyAction=dict(state="unknown", reason="STALE"))],
                       createAction=dict(state="denied", reason="LIMIT", resource="vcpus"))
        page = c.inventory(sandbox_id=SID, sort="expiresAt", order="asc", cursor="c+=")
        self.assertEqual(s.calls[-1][2], dict(sandboxId=[SID], sort=["expiresAt"], order=["asc"], cursor=["c+="]))
        self.assertEqual(page["createAction"]["resource"], "vcpus")
        self.assertEqual(page["items"][0]["destroyAction"]["state"], "unknown")
        for invalid in [dict(sandbox_id="x"), dict(order="up"), dict(sort="q")]:
            with self.assertRaises(ValueError):
                c.inventory(**invalid)
        self.assertEqual(len(s.calls), 1)

    def test_diagnostic_tail_forward_only(self):
        c, s = self.client, self.server
        s.reply = dict(asOf=AT, items=[dict(sequence="9007199254740993")], watermark="next",
                       hasMore=True, truncated=True, expired=False)
        for read in (c.logs, c.executions, c.lifecycle):
            page = read(SID, generation=0, execution_id=SID, after="n+/=")
            self.assertEqual(s.calls[-1][2], dict(generation=["0"], executionId=[SID], after=["n+/="]))
            self.assertEqual(page["items"][0]["sequence"], "9007199254740993")
            self.assertEqual(page["watermark"], "next")
            for invalid in (dict(generation=-1), dict(execution_id="x"), dict(after="n", cursor="old")):
                with self.assertRaises(ValueError):
                    read(SID, **invalid)
        s.reply = dict(asOf=AT, items=[], hasMore=False)
        with self.assertRaises(ProtocolError):
            c.logs(SID, after="n")
        self.assertEqual(len(s.calls), 4)

    def test_denied_missing_and_unknown_write(self):
        with self.assertRaises(ValueError):
            self.client.inventory(cursor="next", offset=0)
        with self.assertRaises(ValueError):
            self.client.latest_metrics([SID, SID])
        with self.assertRaises(ProtocolError):
            self.client.metrics(SID)
        self.server.status = 403
        with self.assertRaises(PermissionDenied):
            self.client.network(SID)
        self.server.status = 404
        with self.assertRaises(SandboxError) as problem:
            self.client.capabilities()
        self.assertEqual(problem.exception.status, 404)
        self.server.status = 503
        with self.assertRaises(UnknownOutcome) as unknown:
            self.client.create_labeled("agent-linux-v3", {"k": "v"}, key="stable")
        self.assertEqual(unknown.exception.request_key, "stable")
        self.assertEqual(len(self.server.calls), 4)

    def test_diagnostic_anchor(self):
        anchor = "9007199254740993"
        stamp = "2026-12-19T00:00:00.12345Z"
        self.server.reply = dict(asOf=stamp, items=[dict(sequence=anchor)])
        query = dict(as_of=stamp, anchor=anchor, direction="older")
        self.assertEqual(self.client.lifecycle(SID, **query)["items"][0]["sequence"], anchor)
        self.assertEqual(self.server.calls[-1][2], {"asOf": [stamp], "anchor": [anchor], "direction": ["older"]})
        self.server.reply["asOf"] = "2026-12-19T00:00:00.123451Z"
        with self.assertRaises(ProtocolError):
            self.client.lifecycle(SID, **query)
        with self.assertRaises(ValueError):
            self.client.lifecycle(SID, after="live", **query)

    def test_directory_check(self):
        version = "a"*64
        self.server.reply = dict(asOf=AT, version=version, truncated=False, items=[], hasMore=False, change="unchanged")
        query = dict(check_version=version, generation=7)
        self.assertEqual(self.client.directory(SID, **query)["change"], "unchanged")
        self.assertEqual(self.server.calls[-1][2], {"checkVersion": [version], "generation": ["7"]})
        self.server.reply["truncated"] = True
        with self.assertRaises(ProtocolError):
            self.client.directory(SID, **query)
        with self.assertRaises(ValueError):
            self.client.directory(SID, limit=10, **query)

    def test_discovery_scoped_pages_and_filters(self):
        c, s = self.client, self.server
        version = "sandbox-tpl-00000000000000000000000000000001"
        tpl = dict(version=version, state="Published", available=False, protocol=2, vcpus=1,
                   memoryMiB=128, diskBytes=64, artifactDigest="a"*64)
        artifact = dict(artifactId=SID, executionId=SID, sandboxId=SID, contentType="text/plain",
                        state="Ready", length=0, guestGeneration=1, expiresAt=AT, cleanupAttempts=0,
                        permission="metadata", sha256="a"*64)
        base = dict(asOf=AT, hasMore=True, nextCursor="n")
        s.reply = dict(base, version="v", truncated=True, items=[dict(name="src", kind="directory", length=0)])
        self.assertTrue(c.directory(SID, path="a/b", cursor="+/=", limit=1)["truncated"])
        self.assertEqual(s.calls[-1][2], dict(path=["a/b"], cursor=["+/="], limit=["1"]))
        s.reply = dict(base, items=[artifact])
        self.assertEqual(c.artifacts(SID)["items"][0]["length"], 0)
        self.assertEqual(c.artifact_inbox()["items"][0]["permission"], "metadata")
        s.reply = dict(base, items=[dict(applicationId=SID, expiresAt=AT)])
        c.artifact_recipients(SID)
        s.reply = dict(base, items=[dict(workspaceId=SID, phase="Idle", lease=0, versionCount=0,
                                        templateVersion=version)])
        c.workspaces(name="工作 +", sandbox_id=SID, template_version=version, phase="Idle")
        self.assertEqual(s.calls[-1][2], dict(name=["工作 +"], sandboxId=[SID], templateVersion=[version], phase=["Idle"]))
        s.reply = dict(base, items=[tpl])
        c.templates(q="dev", capability="files")
        s.reply = tpl
        self.assertFalse(c.template(version)["available"])
        s.reply = dict(base, items=[dict(buildId=SID, state="Unconfirmed", createdAt=AT)])
        c.template_builds(version=version, start=AT, state="Unconfirmed")
        self.assertEqual(s.calls[-1][2], dict(version=[version], start=[AT], state=["Unconfirmed"]))
        s.reply = dict(base, evidenceMissing=False, redacted=True, items=[dict(stage="build", reason="OK", at=AT)])
        c.template_build_logs(SID)
        s.reply = dict(base, items=[dict(tag="dev", version="", previous=version, revision=2, reason="remove", at=AT)])
        c.template_tags(version, tag="dev")
        self.assertEqual([call[1].removeprefix("/api/v1alpha1/") for call in s.calls], [
            f"sandboxes/{SID}/directory", f"sandboxes/{SID}/artifacts", "artifact-inbox",
            f"sandboxes/{SID}/artifact-recipients", "workspaces", "templates", f"templates/{version}",
            "template-builds", f"template-builds/{SID}/logs", f"templates/{version}/tags"])
        self.assertTrue(all(req[0] == "GET" and req[3] is None for req in s.calls))

    def test_discovery_bad_page_or_access_does_not_retry(self):
        c, s = self.client, self.server
        with self.assertRaises(ValueError):
            c.template("../admin")
        with self.assertRaises(ValueError):
            c.templates(limit=101)
        with self.assertRaises(ValueError):
            c.submit_workspace({"action": "bind", "displayName": "invalid"}, key="k")
        self.assertFalse(s.calls)
        for invalid in [dict(asOf=AT, items=[]), dict(asOf=AT, items=[], hasMore=True),
                        dict(asOf=AT, items=[dict(phase="Mystery")], hasMore=False)]:
            s.reply = invalid
            with self.assertRaises(ProtocolError):
                c.workspaces()
        s.status = 403
        with self.assertRaises(PermissionDenied):
            c.artifact_inbox()
        s.status = 404
        with self.assertRaises(SandboxError) as missing:
            c.template("legacy")
        self.assertEqual(missing.exception.status, 404)
        self.assertEqual(len(s.calls), 5)

    def test_deployment_errors_keep_reason_without_replaying(self):
        from zsvirt_sandbox import RequestConflict
        c, s = self.client, self.server
        wake = dict(action="wake", workspaceId=SID, versionId=SID, lease=1, mode="memory", ttlSeconds=60)
        for reason, status, send in [
                ("DISK_REQUIRED", 409, lambda: c.submit_workspace(wake, key="wake-1")),
                ("WORKSPACE_FENCED", 409, lambda: c.submit_workspace(wake, key="wake-2")),
                ("WORKSPACE_CONFLICT", 409, lambda: c.submit_workspace(wake, key="wake-3")),
                ("TEMPLATE_UNAVAILABLE", 409, lambda: c.create("agent-linux-v3", key="create-1")),
                ("DIRECTORY_UNSUPPORTED", 501, lambda: c.directory(SID))]:
            with self.subTest(reason=reason):
                s.status, s.reply = status, dict(error=reason)
                with self.assertRaises(RequestConflict if status == 409 else SandboxError) as raised:
                    send()
                self.assertEqual((raised.exception.status, raised.exception.code), (status, reason))
        self.assertEqual([request[3] for request in s.calls], ["wake-1", "wake-2", "wake-3", "create-1", None])
