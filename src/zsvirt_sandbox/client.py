"""Server-side client for the Sandbox tenant API."""
from enum import Enum

import base64
import datetime
import hashlib
import http.client
import ipaddress
import json
import math
import re
import socket
import ssl
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from urllib.parse import quote, urlencode, urlsplit

from . import _discovery
from ._operations import OPERATIONS

FILE_LIMIT = 8 << 20
JSON_LIMIT = 1 << 20
EVENT_LIMIT = 64 << 10
KNOWN_CODES = frozenset("""
    STALE_GENERATION EDITOR_UNSUPPORTED DEVELOPMENT_UNSUPPORTED PREVIEW_UNSUPPORTED WORKSPACE_CONFLICT WORKSPACE_FENCED UNSUPPORTED ACCESS_DENIED ARTIFACT_GONE ARTIFACT_QUOTA_EXCEEDED ARTIFACT_SOURCE_CHANGED ARTIFACTS_UNSUPPORTED
    BUSY CAPABILITY_DISABLED CONFLICT CURSOR_EXPIRED CURSOR_GAP DIRECTORY_UNSUPPORTED DISK_REQUIRED TEMPLATE_UNAVAILABLE EXPIRED FILE_TRANSFER_UNSUPPORTED FORBIDDEN GUEST_UNAVAILABLE
    INTEGRITY INVALID_ARGUMENT INVALID_ARGV INVALID_CONTENT INVALID_CURSOR INVALID_KEY INVALID_PATH
    INVALID_OR_UNKNOWN INVALID_REPLY LIMIT METRICS_UNSUPPORTED NO_ELIGIBLE_HOST_CAPACITY
    NOT_FOUND NO_SPACE OFFSET_MISMATCH OUTCOME_UNKNOWN PYTHON_SESSION_UNSUPPORTED RECLAIMING
    SESSION_GONE TENANT_QUOTA_EXCEEDED TRANSFER_GONE TRANSFER_IO UNAUTHENTICATED
    UNAVAILABLE UNKNOWN_TEMPLATE UNSUPPORTED_VERSION
""".split())
IDENTIFIER = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
WORKSPACE_SEGMENT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
REQUEST_KEY = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
BEARER_TOKEN = re.compile(r"[\x21-\x7e]+")


def _diagnostic_instant(value):
    if not _discovery._time(value):
        return None
    fraction = re.search(r"\.(\d+)", value)
    whole = re.sub(r"\.\d+", "", value).replace("Z", "+00:00")
    return datetime.datetime.fromisoformat(whole), fraction[1].rstrip("0") if fraction else ""


class SandboxError(Exception):
    code = "REQUEST_FAILED"

    def __init__(self, code=None, *, status=None, execution_id=None, cursor=None):
        self.code = code or self.code
        self.status = status
        self.execution_id = execution_id
        self.cursor = cursor
        detail = f" (HTTP {status})" if status is not None else ""
        super().__init__(f"{self.code}{detail}")

    def recovery(self, *, write: bool) -> str:
        """Advice only. Never change the key or replay an uncertain write."""
        if self.status in (401, 403, 501):
            return "stop"
        if self.status == 404 and self.code == "PREVIEW_NOT_CREATED":
            return "not_created"
        if self.status == 409 and self.code == "PREVIEW_UNCONFIRMED":
            return "check_original"
        if (self.status in (408, 429) or (self.status or 0) >= 500 or
                self.code in ("OUTCOME_UNKNOWN", "REQUEST_TIMEOUT", "TRANSPORT_ERROR", "INVALID_REPLY")):
            return "check_original" if write else "retry_read"
        return "stop"


class PermissionDenied(SandboxError):
    code = "PERMISSION_DENIED"


class RequestConflict(SandboxError):
    code = "CONFLICT"


class RequestTimeout(SandboxError):
    code = "REQUEST_TIMEOUT"


class TransportError(SandboxError):
    code = "TRANSPORT_ERROR"


class ProtocolError(SandboxError):
    code = "INVALID_REPLY"


class UnknownOutcome(SandboxError):
    code = "OUTCOME_UNKNOWN"

    def __init__(self, *, request_key=None, execution_id=None, status=None, timed_out=False):
        self.request_key = request_key
        self.timed_out = timed_out
        super().__init__(status=status, execution_id=execution_id)


@dataclass(frozen=True)
class ExecutionEvent:
    cursor: int
    type: str
    data: bytes
    state: str = ""
    exit_code: int = None


def _token_from(provider):
    try:
        token = provider()
    except Exception:
        raise PermissionDenied("CREDENTIAL_UNAVAILABLE") from None
    if not isinstance(token, str) or not BEARER_TOKEN.fullmatch(token):
        raise PermissionDenied("CREDENTIAL_UNAVAILABLE")
    return token


def _identifier(value):
    if not isinstance(value, str) or not IDENTIFIER.fullmatch(value):
        raise ValueError("expected a Sandbox identifier")
    return value


def _version(value):
    if not isinstance(value, str) or not WORKSPACE_SEGMENT.fullmatch(value):
        raise ValueError("expected a template version")
    return value


def _workspace(value):
    if not isinstance(value, str):
        raise ValueError("expected a relative workspace path")
    parts = value.split("/")
    if len(parts) > 16 or not all(WORKSPACE_SEGMENT.fullmatch(part) for part in parts):
        raise ValueError("expected a relative workspace path")
    return "/".join(quote(part, safe="") for part in parts)


def _loopback(host):
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _duration(value):
    if not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
        raise ValueError("timeout must be a positive number of seconds")
    return value


def _read(response, limit):
    data = response.read(limit + 1)
    if len(data) > limit or response.length not in (None, 0):
        raise ProtocolError()
    return data


def _object(data):
    try:
        value = json.loads(data)
    except (UnicodeError, ValueError):
        raise ProtocolError() from None
    if not isinstance(value, dict):
        raise ProtocolError()
    return value


def _error(response, key, eid, *, registered=False, preview_open=False, preview_lookup=False):
    try:
        body = _object(_read(response, 8192))
    except ProtocolError:
        body = {}
    candidate = body.get("error")
    code = candidate if isinstance(candidate, str) and candidate in KNOWN_CODES else "HTTP_ERROR"
    if preview_lookup and response.status == 409 and candidate == "PREVIEW_UNCONFIRMED":
        code = candidate
    if (preview_lookup or preview_open) and response.status == 404 and candidate == "PREVIEW_NOT_CREATED":
        code = candidate
    if not registered and not eid:
        candidate = body.get("executionId")
        if isinstance(candidate, str) and IDENTIFIER.fullmatch(candidate):
            eid = candidate
    status = response.status
    details = {"status": status, "execution_id": eid}
    if status in (401, 403):
        return PermissionDenied(code, **details)
    if status == 409 and code in ("CONFLICT", "STALE_GENERATION", "WORKSPACE_CONFLICT", "WORKSPACE_FENCED",
                                  "DISK_REQUIRED", "TEMPLATE_UNAVAILABLE"):
        return RequestConflict(code, **details)
    if status == 501 and code == "EDITOR_UNSUPPORTED":
        return SandboxError(code, **details)
    if code == "OUTCOME_UNKNOWN" or (key is not None and (status >= 500 or status == 408)
                                      and code not in {"ARTIFACTS_UNSUPPORTED", "FILE_TRANSFER_UNSUPPORTED",
                                                       "NO_SPACE", "PYTHON_SESSION_UNSUPPORTED","DEVELOPMENT_UNSUPPORTED","PREVIEW_UNSUPPORTED"}):
        return UnknownOutcome(request_key=key, timed_out=status in (408, 504), **details)
    if status in (408, 504):
        return RequestTimeout(**details)
    return SandboxError(code, **details)


class WorkspaceState(str, Enum):
    APPLIED = "Applied"
    PENDING = "Pending"
    CONFLICT = "Conflict"
    EXPIRED = "Expired"
    NO_CAPACITY = "NoCapacity"
    DISK_REQUIRED = "DiskRequired"


class SandboxClient:
    """Use a fresh bearer credential per request and explicit keys for all writes."""

    def __init__(self, endpoint, credential, *, timeout=15, tls_context=None):
        try:
            origin = urlsplit(endpoint)
            host, port = origin.hostname, origin.port
        except ValueError:
            raise ValueError("invalid Sandbox endpoint") from None
        if (not host or not callable(credential) or origin.username is not None
                or origin.query or origin.fragment or origin.path not in ("", "/")
                or (origin.scheme != "https" and not (origin.scheme == "http" and _loopback(host)))):
            raise ValueError("provide a Sandbox HTTPS origin and a credential provider")
        if tls_context is not None and (tls_context.verify_mode != ssl.CERT_REQUIRED
                                        or not tls_context.check_hostname):
            raise ValueError("Sandbox TLS requires certificate and hostname verification")
        self._host, self._port, self._tls = host, port, origin.scheme == "https"
        self._credential = credential
        self._timeout = _duration(timeout)
        self._tls_context = tls_context

    @contextmanager
    def _response(self, operation, *, path=None, key=None, query=None, headers=None,
                  body=None, accept="application/json", timeout=None):
        verb, template, params, allowed_headers, allowed_query, success = OPERATIONS[operation]
        path = path or {}
        headers = dict(headers or {})
        query = dict(query or {})
        if set(path) != set(params) or set(query) - set(allowed_query):
            raise ValueError("invalid SDK operation parameters")
        target = template.format_map(path)
        if query:
            target += "?" + urlencode(query)
        if "Idempotency-Key" in allowed_headers:
            if not isinstance(key, str) or not REQUEST_KEY.fullmatch(key):
                raise ValueError("an explicit valid idempotency key is required")
            headers["Idempotency-Key"] = key
        if set(headers) - set(allowed_headers):
            raise ValueError("invalid SDK operation headers")
        preview_lookup = operation == "developerPreview" and isinstance(body, dict) and body.get("action") == "lookup"
        preview_open = operation == "developerPreview" and isinstance(body, dict) and body.get("action") == "open"
        if isinstance(body, dict):
            body = json.dumps(body, ensure_ascii=False).encode()
            headers["Content-Type"] = "application/json"
        elif body is not None:
            headers["Content-Type"] = "application/octet-stream"
        headers.update(Accept=accept, Authorization="Bearer " + _token_from(self._credential))

        kwargs = {"timeout": self._timeout if timeout is None else _duration(timeout)}
        if self._tls:
            conn = http.client.HTTPSConnection(self._host, self._port, context=self._tls_context, **kwargs)
        else:
            conn = http.client.HTTPConnection(self._host, self._port, **kwargs)
        eid = path.get("eid")
        try:
            conn.request(verb, target, body=body, headers=headers)
            with conn.getresponse() as response:
                candidate = response.getheader("X-Execution-ID", "")
                registered = operation in ("submitAgentSandboxRead", "getAgentSandboxRead")
                if not registered and IDENTIFIER.fullmatch(candidate):
                    eid = candidate
                if response.status not in success:
                    raise _error(response, key, eid, registered=registered, preview_open=preview_open, preview_lookup=preview_lookup)
                if response.status != 204 and response.headers.get_content_type() != accept:
                    raise ProtocolError()
                yield response
        except ProtocolError:
            if key is not None:
                raise UnknownOutcome(request_key=key, execution_id=eid) from None
            raise
        except (OSError, http.client.HTTPException) as exc:
            timed_out = isinstance(exc, (TimeoutError, socket.timeout))
            if key is not None:
                raise UnknownOutcome(request_key=key, execution_id=eid, timed_out=timed_out) from None
            error = RequestTimeout if timed_out else TransportError
            raise error(execution_id=eid) from None
        finally:
            conn.close()

    def _json(self, operation, *, required=(), **options):
        with self._response(operation, **options) as response:
            result = _object(_read(response, JSON_LIMIT))
            if not set(required) <= result.keys():
                raise ProtocolError()
            for name in {"artifactId", "sandboxId", "operationId", "executionId"} & set(required):
                if not isinstance(result[name], str) or not IDENTIFIER.fullmatch(result[name]):
                    raise ProtocolError()
            if result.get("state") == "Unknown" and "executionId" in required:
                raise UnknownOutcome(request_key=options.get("key"), execution_id=result["executionId"])
            return result

    @staticmethod
    def _read_result(result):
        state = result.get("state")
        if not isinstance(result.get("requestId"), str) or not re.fullmatch(
                r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", result["requestId"]):
            raise ProtocolError()
        safe = {"requestId": result["requestId"], "state": state}
        if state == "Succeeded":
            amount = result.get("amount")
            if type(amount) is not int or not 0 <= amount <= 2147483647:
                raise ProtocolError()
            safe["amount"] = amount
        elif state not in ("Failed", "Unknown", "Cancelled", "Revoked"):
            raise ProtocolError()
        return safe

    @staticmethod
    def _workspace_operation(doc, key):
        if doc.get("key") != key or not isinstance(doc.get("intent"), dict) or not doc.get("workspaceId"):
            raise ProtocolError()
        try:
            doc["state"] = WorkspaceState(doc.get("state"))
        except ValueError:
            raise ProtocolError() from None
        return doc

    def import_source(self, sandbox_id, repository, commit, *, key, timeout=None):
        if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}", repository) or not re.fullmatch(
                r"[0-9a-f]{40}(?:[0-9a-f]{24})?", commit):
            raise ValueError("expected an approved alias and full commit")
        doc = self._json("importSource", path={"id": _identifier(sandbox_id)},
                         body=dict(repository=repository, commit=commit), key=key, timeout=timeout)
        if (doc.get("sandboxId") != sandbox_id or doc.get("repository") != repository or
                doc.get("commit") != commit or not re.fullmatch("[0-9a-f]{64}", str(doc.get("sha256")))):
            raise ProtocolError()
        return doc

    def developer(self, sandbox_id, command, *, key, timeout=None):
        """Submit once. Use status after a lost acknowledgement, never replay input."""
        body = dict(command)
        if isinstance(body.get("input"), bytes):
            body["input"] = base64.b64encode(body["input"]).decode("ascii")
        doc = self._json("developerSession", path={"id": _identifier(sandbox_id)}, body=body,
                         key=key, timeout=timeout, required=("executionId", "state", "sequence", "events"))
        if (not isinstance(doc["executionId"], str) or not IDENTIFIER.fullmatch(doc["executionId"])
                or doc["executionId"] != body.get("executionId", doc["executionId"])
                or doc["state"] not in ("Running", "Exited", "TimedOut", "Cancelled", "Unknown")
                or not isinstance(doc["events"], list) or len(doc["events"]) > 16):
            raise ProtocolError()
        for cursor, event in enumerate(doc["events"], body.get("after", 0) + 1):
            if not isinstance(event, dict) or event.get("cursor") != cursor or body.get("action") != "poll":
                raise ProtocolError()
        return doc

    def lookup_preview(self, sandbox_id, execution_id, seconds, *, key, timeout=None):
        """Check one preview request without replaying the opening."""
        if type(seconds) is not int or not 1 <= seconds <= 600:
            raise ValueError("expected original seconds in 1..600")
        return self.preview(sandbox_id, dict(action="lookup", executionId=_identifier(execution_id),
                                             port=8080, seconds=seconds, originalKey=key),
                            key=key, timeout=timeout)

    def preview(self, sandbox_id, command, *, key, timeout=None):
        doc = self._json("developerPreview", path={"id": _identifier(sandbox_id)}, body=command,
                         key=key, timeout=timeout, required=("previewId", "executionId", "url", "closed"))
        if (not isinstance(doc["url"], str) or not isinstance(doc["previewId"], str) or
                not IDENTIFIER.fullmatch(doc["previewId"]) or type(doc["closed"]) is not bool):
            raise ProtocolError()
        if command.get("action") == "lookup":
            for name in ("observedAt", "expiresAt"):
                stamp = doc.get(name)
                if not isinstance(stamp, str) or not re.fullmatch(
                        r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:\d\d)", stamp):
                    raise ProtocolError()
                try:
                    datetime.datetime.fromisoformat(stamp[:19])
                except ValueError:
                    raise ProtocolError() from None
        origin = urlsplit(doc["url"])
        if (doc["executionId"] != command.get("executionId") or
                doc["previewId"] != command.get("previewId", doc["previewId"]) or
                origin.scheme != "https" or origin.username is not None or origin.path != "/" or
                origin.query or origin.fragment or not (origin.hostname or "").startswith(doc["previewId"] + ".")):
            raise ProtocolError()
        return doc

    def governance_page(self, query, *, key, timeout=None):
        """Query one immutable page, preserving decimal strings and missing reasons."""
        if query.get("csv"):
            raise ValueError("request JSON for verified export")
        doc = self._json("queryGovernance", body=query, key=key, timeout=timeout,
                         required=("snapshot", "rows", "hash", "count", "columns",
                                   "totals", "precision", "rounding", "quota"))
        if (not isinstance(doc["rows"], list) or not isinstance(doc["count"], int)
                or doc["count"] < 0 or doc["precision"] != 6
                or doc["rounding"] != "half-away-from-zero"
                or not doc["snapshot"] or query.get("snapshot", doc["snapshot"]) != doc["snapshot"]
                or len(doc["rows"]) != min(query["limit"], max(0, doc["count"] - query["offset"]))):
            raise ProtocolError()
        return doc

    def governance(self, query, *, key, timeout=None):
        """Return the full verified export. No partial report is returned on failure."""
        q = dict(query, offset=0)
        if not 1 <= q["limit"] <= 100:
            raise ValueError("invalid page size")
        report = self.governance_page(q, key=key, timeout=timeout)
        q["snapshot"] = report["snapshot"]
        rows = report["rows"]
        while len(rows) < report["count"]:
            q["offset"] = len(rows)
            page = self.governance_page(q, key=key, timeout=timeout)
            if any(page[k] != report[k] for k in ("hash", "count", "columns", "quota", "totals")):
                raise ProtocolError()
            rows.extend(page["rows"])
        rows.sort()
        digest, totals = hashlib.sha256(), {}
        for row in rows:
            digest.update((row + "\n").encode())
            fields = json.loads(row)
            if len(fields) != 22:
                raise ProtocolError()
            currency, amount = fields[17], fields[19]
            if amount:
                if not re.fullmatch(r"-?[0-9]+\.[0-9]{6}", amount):
                    raise ProtocolError()
                totals[currency] = totals.get(currency, 0) + int(amount.replace(".", ""))
        formatted = {k: ("-" if n < 0 else "") + f"{abs(n)//1000000}.{abs(n)%1000000:06d}"
                     for k, n in totals.items()}
        if digest.hexdigest() != report["hash"] or formatted != report["totals"]:
            raise ProtocolError()
        return report

    def submit_workspace(self, intent, *, key, timeout=None):
        """Send once. Resolve Pending or a lost response using workspace_operation."""
        if "displayName" in intent and (intent.get("action") != "create" or not isinstance(intent["displayName"], str)):
            raise ValueError("displayName is a string accepted only on create")
        try:
            result = self._json("submitWorkspace", body=intent, key=key, timeout=timeout)
            return self._workspace_operation(result, key)
        except ProtocolError:
            raise UnknownOutcome(request_key=key) from None

    def workspace_operation(self, key, *, timeout=None):
        if not REQUEST_KEY.fullmatch(key):
            raise ValueError("invalid request key")
        return self._workspace_operation(self._json("getWorkspaceOperation",
            path={"key": key}, timeout=timeout), key)

    def workspace(self, workspace_id, *, timeout=None):
        doc = self._json("getWorkspace", path={"id": _identifier(workspace_id)},
                         headers={"X-Console-Facts": "v1"},
                         required=("workspaceId", "lease", "versions", "phase"), timeout=timeout)
        if (doc["workspaceId"] != workspace_id or not isinstance(doc["versions"], list)
                or not _discovery.continuity(doc)
                or not all(isinstance(v, dict) and isinstance(v.get("versionId"), str)
                           and ("recovery" not in v or (isinstance(v["recovery"], dict)
                                and all(isinstance(reason, str) and reason for reason in v["recovery"].values())))
                           and (v.get("sourceLease") is None
                                or (type(v["sourceLease"]) is int and v["sourceLease"] >= 0))
                           for v in doc["versions"])):
            raise ProtocolError()
        return doc

    def submit_read(self, sandbox_id, operation, date, *, key, timeout=None):
        if not re.fullmatch(r"[a-z][a-z0-9-]{0,47}", operation) or not re.fullmatch(r"20[0-9]{2}-[0-9]{2}-[0-9]{2}", date):
            raise ValueError("invalid registered read")
        datetime.date.fromisoformat(date)
        try:
            return self._read_result(self._json("submitAgentSandboxRead", path={"id": _identifier(sandbox_id)},
                body={"operation": operation, "date": date}, key=key, timeout=timeout))
        except ProtocolError:
            raise UnknownOutcome(request_key=key) from None

    def read_status(self, sandbox_id, key, *, timeout=None):
        if not REQUEST_KEY.fullmatch(key):
            raise ValueError("invalid registered read key")
        return self._read_result(self._json("getAgentSandboxRead",
            path={"id": _identifier(sandbox_id), "key": key}, timeout=timeout))

    def create(self, template, *, key, ttl_seconds=None, reference=None):
        body = {"templateVersion": template}
        if ttl_seconds is not None:
            body["ttlSeconds"] = ttl_seconds
        if reference is not None:
            body["reference"] = reference
        return self._json("createAgentSandbox", required=("sandboxId", "operationId"), key=key, body=body)

    def get(self, sandbox_id, *, timeout=None):
        return self._json("getAgentSandbox", required=("sandboxId", "state"),
                          path={"id": _identifier(sandbox_id)}, timeout=timeout)

    def list(self, *, reference=None, state=None, template=None, limit=None, offset=None):
        query = {"reference": reference, "state": state, "templateVersion": template,
                 "limit": limit, "offset": offset}
        return self._json("listAgentSandboxes", required=("items",),
                          query={k: v for k, v in query.items() if v is not None})

    def capabilities(self, *, timeout=None):
        doc = self._json("getSandboxCapabilities", required=("revision", "serverTime", "features"),
                         timeout=timeout)
        if (not doc["revision"] or not doc["serverTime"] or not isinstance(doc["features"], dict)
                or any(type(v) is not bool for v in doc["features"].values())):
            raise ProtocolError()
        return doc

    def create_labeled(self, template, metadata, *, key, ttl_seconds=None, reference=None, timeout=None):
        if (not isinstance(metadata, dict) or not 1 <= len(metadata) <= 16
                or not all(isinstance(k, str) and isinstance(v, str) for k, v in metadata.items())):
            raise ValueError("expected 1 to 16 string labels")
        body = {"templateVersion": template, "metadata": metadata}
        if ttl_seconds is not None:
            body["ttlSeconds"] = ttl_seconds
        if reference is not None:
            body["reference"] = reference
        return self._json("createLabeledSandbox", required=("sandboxId", "operationId"),
                          key=key, body=body, timeout=timeout)

    def _discovery_page(self, operation, resource, timeout, **query):
        limit = query.get("limit")
        if limit is not None and (type(limit) is not int or not 1 <= limit <= 100):
            raise ValueError("limit must be in 1..100")
        doc = self._json(operation, path=resource, required=("asOf", "items", "hasMore"), timeout=timeout,
                         query={k: v for k, v in query.items() if v is not None})
        if not _discovery.page(operation, doc, limit or 100):
            raise ProtocolError()
        return doc

    def directory(self, sandbox_id, *, path=None, cursor=None, limit=None, timeout=None,
                  check_version=None, generation=None):
        """Read a page or compare a version without paging. Unknown proves no equality."""
        checking = check_version is not None or generation is not None
        if checking and (not isinstance(check_version, str) or not re.fullmatch("[a-f0-9]{64}", check_version)
                         or type(generation) is not int or not 1 <= generation < 2**63
                         or cursor is not None or limit is not None):
            raise ValueError("expected version and generation without paging")
        doc = self._discovery_page("listAgentSandboxDirectory", {"id": _identifier(sandbox_id)}, timeout,
                                   path=path, cursor=cursor, limit=limit, checkVersion=check_version,
                                   generation=generation)
        if checking:
            expected = "unchanged" if doc["version"] == check_version else "changed"
            if doc["items"] or doc["hasMore"] or (doc.get("change") != "unknown" and (
                    doc["truncated"] or not re.fullmatch("[a-f0-9]{64}", doc["version"])
                    or doc.get("change") != expected)):
                raise ProtocolError()
        return doc

    def artifacts(self, sandbox_id, *, cursor=None, limit=None, timeout=None):
        return self._discovery_page("listAgentSandboxArtifacts", {"id": _identifier(sandbox_id)}, timeout,
                                    cursor=cursor, limit=limit)

    def artifact_recipients(self, sandbox_id, *, cursor=None, limit=None, timeout=None):
        return self._discovery_page("listArtifactRecipients", {"id": _identifier(sandbox_id)}, timeout,
                                    cursor=cursor, limit=limit)

    def artifact_inbox(self, *, cursor=None, limit=None, timeout=None):
        return self._discovery_page("listArtifactInbox", {}, timeout, cursor=cursor, limit=limit)

    def workspaces(self, *, sandbox_id=None, name=None, template_version=None, phase=None,
                   cursor=None, limit=None, timeout=None):
        return self._discovery_page("listWorkspaces", {}, timeout, sandboxId=sandbox_id, name=name,
                                    templateVersion=template_version, phase=phase, cursor=cursor, limit=limit)

    def templates(self, *, q=None, capability=None, cursor=None, limit=None, timeout=None):
        return self._discovery_page("listTemplates", {}, timeout, q=q, capability=capability,
                                    cursor=cursor, limit=limit)

    def template(self, version, *, timeout=None):
        doc = self._json("getTemplate", path={"version": _version(version)}, timeout=timeout)
        if not _discovery.template(doc) or doc["version"] != version:
            raise ProtocolError()
        return doc

    def template_builds(self, *, state=None, version=None, start=None, end=None,
                        cursor=None, limit=None, timeout=None):
        return self._discovery_page("listTemplateBuilds", {}, timeout, state=state, version=version,
                                    start=start, end=end, cursor=cursor, limit=limit)

    def template_build_logs(self, build_id, *, cursor=None, limit=None, timeout=None):
        return self._discovery_page("listTemplateBuildLogs", {"id": _identifier(build_id)}, timeout,
                                    cursor=cursor, limit=limit)

    def template_tags(self, version, *, tag=None, cursor=None, limit=None, timeout=None):
        return self._discovery_page("listTemplateTags", {"version": _version(version)}, timeout,
                                    tag=tag, cursor=cursor, limit=limit)

    def _console_page(self, operation, sandbox_id, timeout, **query):
        path = {"id": _identifier(sandbox_id)} if sandbox_id is not None else {}
        after, generation = query.get("after"), query.get("generation")
        anchor, direction, as_of = query.get("anchor"), query.get("direction"), query.get("asOf")
        if anchor is not None or direction is not None:
            if (not isinstance(anchor, str) or not re.fullmatch("[1-9][0-9]{0,18}", anchor)
                    or int(anchor) >= 2**63 or direction not in ("older", "newer") or after is not None):
                raise ValueError("expected sequence and older or newer direction without after")
        if as_of is not None and (not _discovery._time(as_of) or after is not None):
            raise ValueError("expected server asOf without after")
        if after is not None and (query.get("cursor") is not None or not isinstance(after, str) or not after):
            raise ValueError("after requires a watermark and excludes cursor")
        if generation is not None and (type(generation) is not int or generation < 0):
            raise ValueError("invalid sandbox generation")
        if query.get("executionId") is not None:
            _identifier(query["executionId"])
        page = self._json(operation, path=path, required=("items", "asOf"), timeout=timeout,
                          query={k: v for k, v in query.items() if v is not None})
        if (not isinstance(page["asOf"], str) or not page["asOf"]
                or not isinstance(page["items"], list)
                or not all(isinstance(row, dict) for row in page["items"])
                or type(page.get("partial", False)) is not bool
                or type(page.get("hasMore", False)) is not bool
                or not isinstance(page.get("nextCursor", ""), str)
                or not isinstance(page.get("watermark", ""), str)
                or type(page.get("expired", False)) is not bool
                or type(page.get("truncated", False)) is not bool
                or (after is not None and (page.get("nextCursor") or not page.get("watermark")))
                or (after is None and page.get("hasMore", False) != bool(page.get("nextCursor")))):
            raise ProtocolError()
        if anchor is not None and query.get("cursor") is None and (
                not page["items"] or page["items"][0].get("sequence") != anchor):
            raise ProtocolError()
        if as_of is not None and _diagnostic_instant(page["asOf"]) != _diagnostic_instant(as_of):
            raise ProtocolError()
        return page

    def inventory(self, *, reference=None, state=None, template=None, limit=None, offset=None,
                  created_from=None, created_to=None, vcpus=None, memory_mib=None, disk_bytes=None,
                  label_key=None, label_value=None, cursor=None, sandbox_id=None, sort=None,
                  order=None, labels=None, suggest=None, timeout=None):
        """Read one page. Retain the exact filters when passing nextCursor."""
        if cursor is not None and offset is not None:
            raise ValueError("cursor and offset are mutually exclusive")
        if sort not in (None, "createdAt", "expiresAt") or order not in (None, "asc", "desc"):
            raise ValueError("invalid inventory ordering")
        if (label_key is None) != (label_value is None):
            raise ValueError("provide both label_key and label_value")
        if labels is not None and (not isinstance(labels, (list, tuple)) or not labels):
            raise ValueError("provide nonempty label pairs")
        seen = set()
        for pair in ([(label_key, label_value)] if label_key is not None else []) + list(labels or []):
            if (not isinstance(pair, (list, tuple)) or len(pair) != 2 or
                    not all(isinstance(item, str) for item in pair) or
                    not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}", pair[0]) or
                    pair[0].lower().startswith(("system.", "zsandbox.")) or pair[0] in seen or
                    len(pair[1].encode()) > 256 or re.search(r"[\x00-\x1f\x7f-\x9f]", pair[1])):
                raise ValueError("invalid inventory label")
            seen.add(pair[0])
        if labels is not None:
            labels = json.dumps(labels, ensure_ascii=False, separators=(",", ":"))
            if len(seen) > 5 or len(labels.encode()) > 2048:
                raise ValueError("too many inventory labels")
        if suggest is not None and (not isinstance(suggest, str) or not 1 <= len(suggest.encode()) <= 128
                or re.search(r"[\x00-\x1f\x7f-\x9f]", suggest) or any(x is not None for x in (
                    reference, state, template, limit, offset, created_from, created_to, vcpus, memory_mib,
                    disk_bytes, label_key, labels, cursor, sandbox_id, sort, order))):
            raise ValueError("use only a label prefix to request suggestions")
        page = self._console_page("queryAgentSandboxes", None, timeout, reference=reference,
                                  labels=labels, suggest=suggest,
                                  sandboxId=_identifier(sandbox_id) if sandbox_id is not None else None,
                                  sort=sort, order=order,
                                  state=state, templateVersion=template, limit=limit, offset=offset,
                                  createdFrom=created_from, createdTo=created_to, vcpus=vcpus,
                                  memoryMiB=memory_mib, diskBytes=disk_bytes,
                                  labelKey=label_key, labelValue=label_value, cursor=cursor)
        if suggest is not None:
            values = page.get("suggestions")
            if (page["items"] or page.get("hasMore") or not isinstance(values, list) or len(values) > 10
                    or not all(isinstance(v, str) and re.fullmatch(
                        r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}=[^\x00-\x1f\x7f-\x9f]*", v)
                        and not v.lower().startswith(("system.", "zsandbox."))
                        and len(v.partition("=")[2].encode()) <= 256 for v in values)):
                raise ProtocolError()
        return page

    def executions(self, sandbox_id, *, kind=None, state=None, start=None, end=None, cursor=None,
                   limit=None, after=None, generation=None, execution_id=None, timeout=None,
                   anchor=None, direction=None, as_of=None):
        return self._console_page("listAgentSandboxExecutions", sandbox_id, timeout, kind=kind,
                                  state=state, start=start, end=end, cursor=cursor, limit=limit,
                                  after=after, generation=generation, executionId=execution_id,
                                  anchor=anchor, direction=direction, asOf=as_of)

    def lifecycle(self, sandbox_id, *, kind=None, start=None, end=None, cursor=None,
                  limit=None, after=None, generation=None, execution_id=None, timeout=None,
                   anchor=None, direction=None, as_of=None):
        return self._console_page("listAgentSandboxLifecycle", sandbox_id, timeout,
                                  kind=kind, start=start, end=end, cursor=cursor, limit=limit,
                                  after=after, generation=generation, executionId=execution_id,
                                  anchor=anchor, direction=direction, asOf=as_of)

    def logs(self, sandbox_id, *, source=None, level=None, q=None, start=None, end=None,
             cursor=None, limit=None, after=None, generation=None, execution_id=None, timeout=None,
                   anchor=None, direction=None, as_of=None):
        return self._console_page("listAgentSandboxLogs", sandbox_id, timeout, source=source,
                                  level=level, q=q, start=start, end=end, cursor=cursor, limit=limit,
                                  after=after, generation=generation, executionId=execution_id,
                                  anchor=anchor, direction=direction, asOf=as_of)

    def network(self, sandbox_id, *, timeout=None):
        doc = self._json("getAgentSandboxNetwork", headers={"Prefer": 'include="operations"', "X-Console-Facts": "v1"},
                         path={"id": _identifier(sandbox_id)}, timeout=timeout)
        if not all(isinstance(doc.get(k), str) and doc[k] for k in ("asOf", "controlledRead", "preview")):
            raise ProtocolError()
        if "facts" in doc and not _discovery.network_facts(doc["facts"]):
            raise ProtocolError()
        return doc

    def metrics(self, sandbox_id, *, start=None, end=None, step=None, limit=None, cursor=None, timeout=None):
        if step is not None and step not in (15, 60, 300):
            raise ValueError("metric step must be 15, 60 or 300 seconds")
        return self._console_page("listAgentSandboxMetrics", sandbox_id, timeout, step=step,
                                  start=start, end=end, cursor=cursor, limit=limit)

    def latest_metrics(self, sandbox_ids, *, timeout=None):
        if not isinstance(sandbox_ids, (list, tuple)) or not 1 <= len(sandbox_ids) <= 50:
            raise ValueError("expected 1 to 50 distinct IDs")
        ids = [_identifier(v) for v in sandbox_ids]
        remaining = set(ids)
        if len(remaining) != len(ids):
            raise ValueError("duplicate Sandbox ID")
        doc = self._console_page("getLatestSandboxMetrics", None, timeout, ids=",".join(ids))
        for row in doc["items"]:
            sid = row.get("sandboxId")
            if not isinstance(sid, str) or sid not in remaining or not row.get("quality"):
                raise ProtocolError()
            remaining.remove(sid)
        return doc

    def concurrency(self, *, timeout=None):
        doc = self._json("getProjectConcurrency", required=("asOf", "project", "items", "limits"),
                         timeout=timeout)
        coverage = doc.get("coverage")
        if (not doc["project"] or not doc["asOf"] or not isinstance(doc["items"], list)
                or not isinstance(doc["limits"], list)
                or coverage is not None and (type(coverage) not in (int, float) or not 0 <= coverage <= 1)):
            raise ProtocolError()
        return doc

    def connect(self, sandbox_id, *, timeout=None):
        return self._json("connectAgentSandbox", required=("ready", "protocolVersion"),
                          path={"id": _identifier(sandbox_id)}, timeout=timeout)

    def _poll(self, call, pending, timeout, execution_id=None):
        deadline = time.monotonic() + _duration(timeout)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RequestTimeout(execution_id=execution_id)
            result = call(min(remaining, self._timeout))
            if not pending(result):
                return result
            time.sleep(max(0, min(0.25, deadline - time.monotonic())))

    def wait_ready(self, sandbox_id, *, timeout=60):
        def check(remaining):
            try:
                return self.connect(sandbox_id, timeout=remaining)
            except SandboxError as exc:
                if (exc.status, exc.code) != (503, "GUEST_UNAVAILABLE"):
                    raise
                return {"ready": False}

        def pending(result):
            if result["ready"] is True and result["protocolVersion"] != 2:
                raise ProtocolError("UNSUPPORTED_VERSION")
            return result["ready"] is not True

        return self._poll(check, pending, timeout)

    def create_file(self, sandbox_id, name, data, *, generation, key, timeout=165):
        """Create an absent path. Never replace or automatically retry a lost receipt."""
        if type(generation) is not int or not 0 < generation <= 2**53 - 1:
            raise ValueError("expected a positive safe generation")
        if not isinstance(data, bytes) or len(data) > 65536:
            raise ValueError("expected at most 65536 bytes")
        path = {"id": _identifier(sandbox_id), "name": _workspace(name)}
        deadline = time.monotonic() + _duration(timeout)
        editor = self.directory(sandbox_id, timeout=min(timeout, 15)).get("editor")
        if (not isinstance(editor, dict) or type(editor.get("protocol")) is not int
                or editor["protocol"] != 1 or editor.get("sandboxId") != sandbox_id
                or editor.get("createOnly") is not True):
            raise SandboxError("EDITOR_UNSUPPORTED", status=501)
        if type(editor.get("generation")) is not int or editor["generation"] != generation:
            raise RequestConflict("STALE_GENERATION", status=409)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RequestTimeout()
        receipt = self._json("writeAgentSandboxFile", path=path, key=key, timeout=remaining,
                             body={"content": base64.b64encode(data).decode(), "createAtGeneration": generation})
        digest = hashlib.sha256(data).hexdigest()
        if receipt.get("sha256") != digest:
            raise ProtocolError("INTEGRITY")
        return digest

    def write_file(self, sandbox_id, name, data, *, key, timeout=165):
        if not isinstance(data, bytes) or len(data) > FILE_LIMIT:
            raise ValueError("file content must be bytes within the 8 MiB limit")
        digest = hashlib.sha256(data).hexdigest()
        options = dict(path={"id": _identifier(sandbox_id), "name": _workspace(name)},
                       key=key, headers={"X-Content-SHA256": digest}, body=data, timeout=timeout)
        with self._response("writeAgentSandboxFile", **options) as response:
            if _object(_read(response, JSON_LIMIT)).get("sha256") != digest:
                raise ProtocolError("INTEGRITY")
        return digest

    def read_file(self, sandbox_id, name, *, timeout=165):
        with self._response("readAgentSandboxFile", path={"id": _identifier(sandbox_id), "name": _workspace(name)},
                            accept="application/octet-stream", timeout=timeout) as response:
            content = _read(response, FILE_LIMIT)
            if hashlib.sha256(content).hexdigest() != response.getheader("X-Content-SHA256"):
                raise ProtocolError("INTEGRITY")
            return content

    def publish_artifact(self, sandbox_id, execution_id, name, *, length, sha256,
                         content_type, key, retention_seconds=None):
        """Explicitly retain one execution file with the expected digest."""
        payload = dict(executionId=_identifier(execution_id), path=_workspace(name),
                       length=length, sha256=sha256, contentType=content_type)
        if retention_seconds is not None:
            payload["retentionSeconds"] = retention_seconds
        return self._json("publishAgentSandboxArtifact", required=("artifactId", "state", "sha256"),
                          path={"id": _identifier(sandbox_id)}, key=key, body=payload, timeout=80)

    def artifact(self, sandbox_id, artifact_id):
        return self._json("getAgentSandboxArtifact", required=("artifactId", "state", "sha256"),
                          path={"id": _identifier(sandbox_id), "aid": _identifier(artifact_id)})

    def download_artifact(self, sandbox_id, artifact_id, *, timeout=65):
        """Download an authorized artifact and verify the complete response digest."""
        with self._response("downloadAgentSandboxArtifact", accept="application/octet-stream",
                            path={"id": _identifier(sandbox_id), "aid": _identifier(artifact_id)},
                            timeout=timeout) as response:
            content = _read(response, 16 << 20)
            if hashlib.sha256(content).hexdigest() != response.getheader("X-Content-SHA256"):
                raise ProtocolError("INTEGRITY")
            return content

    def grant_artifact(self, sandbox_id, artifact_id, recipient, *, permission):
        if permission not in ("metadata", "content"):
            raise ValueError("invalid artifact access permission")
        self._artifact_access(sandbox_id, artifact_id, recipient, action="grant", permission=permission)

    def revoke_artifact(self, sandbox_id, artifact_id, recipient):
        self._artifact_access(sandbox_id, artifact_id, recipient, action="revoke")

    def _artifact_access(self, sandbox_id, artifact_id, recipient, **payload):
        with self._response("changeAgentSandboxArtifactAccess",
                            path={"id": _identifier(sandbox_id), "aid": _identifier(artifact_id)},
                            body=dict(payload, recipient=recipient)):
            pass

    def _transfer(self, sandbox_id, direction, transfer_id, action, **payload):
        if direction not in ("upload", "download"):
            raise ValueError("invalid file transfer direction")
        return self._json("operateAgentSandboxFileTransfer",
                          path={"id": _identifier(sandbox_id), "direction": direction,
                                "tid": _identifier(transfer_id)},
                          key=transfer_id, body={"action": action, **payload})

    def begin_upload(self, sandbox_id, files, *, transfer_id=None):
        """Start a batch with ordered path, byte length and SHA-256 entries."""
        return self._transfer(sandbox_id, "upload", transfer_id or str(uuid.uuid4()), "begin", files=files)

    def begin_download(self, sandbox_id, paths, *, transfer_id=None):
        """Open a batch for the current versions of the ordered workspace paths."""
        files = [{"path": path} for path in paths]
        return self._transfer(sandbox_id, "download", transfer_id or str(uuid.uuid4()), "begin", files=files)

    def file_transfer(self, sandbox_id, direction, transfer_id):
        return self._transfer(sandbox_id, direction, transfer_id, "status")

    def abort_file_transfer(self, sandbox_id, direction, transfer_id):
        return self._transfer(sandbox_id, direction, transfer_id, "abort")

    def upload_chunk(self, sandbox_id, transfer_id, file, offset, data):
        if not isinstance(data, bytes) or not 0 < len(data) <= 256 << 10:
            raise ValueError("invalid upload chunk length")
        return self._transfer(sandbox_id, "upload", transfer_id, "chunk", file=file, offset=offset,
                              content=base64.b64encode(data).decode(), sha256=hashlib.sha256(data).hexdigest())

    def commit_file_upload(self, sandbox_id, transfer_id, file):
        return self._transfer(sandbox_id, "upload", transfer_id, "commit", file=file)

    def download_chunk(self, sandbox_id, transfer_id, file, offset):
        chunk = self._transfer(sandbox_id, "download", transfer_id, "chunk", file=file, offset=offset)
        try:
            data = base64.b64decode(chunk["content"], validate=True)
        except (KeyError, ValueError, TypeError):
            raise ProtocolError() from None
        if (len(data) > 256 << 10 or chunk.get("offset") != offset or chunk.get("length") != len(data)
                or chunk.get("nextOffset") != offset + len(data)
                or chunk.get("sha256") != hashlib.sha256(data).hexdigest()):
            raise ProtocolError("INTEGRITY")
        return data

    def upload_file_from(self, sandbox_id, transfer_id, file, source):
        """Resume from the guest's confirmed offset in a seekable binary source."""
        batch = self.file_transfer(sandbox_id, "upload", transfer_id)
        item = batch["files"][file]
        if "error" in item:
            raise SandboxError(item["error"])
        limit = batch["limits"]["chunkBytes"]
        offset = item["confirmedOffset"]
        source.seek(offset)
        while offset < item["length"]:
            expected = min(limit, item["length"] - offset)
            data = source.read(expected)
            if len(data) != expected:
                raise ValueError("source is shorter than the manifest entry")
            receipt = self.upload_chunk(sandbox_id, transfer_id, file, offset, data)
            if receipt.get("confirmedOffset") != offset + len(data):
                raise ProtocolError()
            offset += len(data)
        return self.commit_file_upload(sandbox_id, transfer_id, file)

    def download_file_into(self, sandbox_id, transfer_id, file, staging):
        """Resume into a seekable, readable binary staging file and verify its full digest."""
        batch = self.file_transfer(sandbox_id, "download", transfer_id)
        item = batch["files"][file]
        if "error" in item:
            raise SandboxError(item["error"])
        limit = batch["limits"]["chunkBytes"]
        offset = staging.seek(0, 2)
        length = item["length"]
        if offset > length:
            raise ValueError("staging file is longer than the manifest entry")
        if offset < length and offset % limit:
            offset -= offset % limit
            staging.truncate(offset)
        staging.seek(offset)
        while offset < length:
            data = self.download_chunk(sandbox_id, transfer_id, file, offset)
            if len(data) != min(limit, length - offset):
                raise ProtocolError("INTEGRITY")
            if staging.write(data) != len(data):
                raise OSError("incomplete download staging write")
            staging.flush()
            offset += len(data)
        staging.seek(0)
        checksum = hashlib.sha256()
        for block in iter(lambda: staging.read(limit), b""):
            checksum.update(block)
        if checksum.hexdigest() != item["sha256"]:
            raise ProtocolError("INTEGRITY")
        return item

    def start_execution(self, sandbox_id, argv, *, key):
        if not isinstance(argv, (tuple, list)) or not 1 <= len(argv) <= 32:
            raise ValueError("expected one to 32 argv elements")
        if not all(isinstance(arg, str) and "\0" not in arg and len(arg.encode()) <= 2048 for arg in argv):
            raise ValueError("invalid argv element")
        return self._json("executeAgentSandboxCommand", required=("executionId", "state"),
                          path={"id": _identifier(sandbox_id)}, key=key, body={"argv": argv})

    def execution(self, sandbox_id, execution_id, *, timeout=None):
        return self._json("getAgentSandboxExecution", required=("executionId", "state"),
                          path={"id": _identifier(sandbox_id), "eid": _identifier(execution_id)}, timeout=timeout)

    def wait_execution(self, sandbox_id, execution_id, *, timeout=60):
        return self._poll(lambda remaining: self.execution(sandbox_id, execution_id, timeout=remaining),
                          lambda result: result["state"] == "Running", timeout, execution_id)

    def execute(self, sandbox_id, argv, *, key, timeout=60):
        _duration(timeout)
        return self._wait_started(sandbox_id, self.start_execution(sandbox_id, argv, key=key), timeout)

    def _wait_started(self, sandbox_id, result, timeout):
        if result["state"] == "Running":
            return self.wait_execution(sandbox_id, result["executionId"], timeout=timeout)
        return result

    def start_python_session(self, sandbox_id, *, key):
        """Start opening a session. Its opening execution ID is the session ID."""
        return self._json("openAgentSandboxPythonSession", required=("executionId", "state"),
                          path={"id": _identifier(sandbox_id)}, key=key)

    def open_python_session(self, sandbox_id, *, key, timeout=60):
        """Return the session ID after the interpreter is ready."""
        _duration(timeout)
        result = self._wait_started(sandbox_id, self.start_python_session(sandbox_id, key=key), timeout)
        if result["state"] == "Unknown":
            raise UnknownOutcome(request_key=key, execution_id=result["executionId"])
        if (result["state"], result.get("exitCode")) != ("Exited", 0):
            raise SandboxError(result["state"], execution_id=result["executionId"])
        return _identifier(result["executionId"])

    def start_python_cell(self, sandbox_id, session_id, source, *, key):
        if not isinstance(source, str) or "\0" in source or not 1 <= len(source.encode()) <= 8192:
            raise ValueError("expected 1 to 8192 UTF-8 source bytes")
        return self._json("evaluateAgentSandboxPythonSession", required=("executionId", "state"),
                          path={"id": _identifier(sandbox_id), "sid": _identifier(session_id)},
                          key=key, body={"source": source})

    def evaluate_python_cell(self, sandbox_id, session_id, source, *, key, timeout=65):
        _duration(timeout)
        return self._wait_started(sandbox_id, self.start_python_cell(sandbox_id, session_id, source, key=key), timeout)

    def close_python_session(self, sandbox_id, session_id, *, key, timeout=60):
        _duration(timeout)
        result = self._json("closeAgentSandboxPythonSession", required=("executionId", "state"),
                            path={"id": _identifier(sandbox_id), "sid": _identifier(session_id)}, key=key)
        return self._wait_started(sandbox_id, result, timeout)

    def cancel_execution(self, sandbox_id, execution_id, *, key):
        return self._json("cancelAgentSandboxExecution", required=("executionId", "state"),
                          path={"id": _identifier(sandbox_id), "eid": _identifier(execution_id)}, key=key)

    def destroy(self, sandbox_id, *, key):
        return self._json("destroyAgentSandbox", required=("sandboxId", "operationId"),
                          path={"id": _identifier(sandbox_id)}, key=key)

    def wait_reclaimed(self, sandbox_id, *, timeout=120):
        return self._poll(lambda remaining: self.get(sandbox_id, timeout=remaining),
                          lambda result: not result.get("reclaimedAt"), timeout)

    def events(self, sandbox_id, execution_id, *, after=0, timeout=None):
        """Yield a subscription. Resume from the last processed cursor after interruption."""
        if type(after) is not int or after < 0:
            raise ValueError("invalid event cursor")
        try:
            with self._response("subscribeAgentSandboxExecution",
                                path={"id": _identifier(sandbox_id), "eid": _identifier(execution_id)},
                                headers={"Last-Event-ID": str(after)}, accept="text/event-stream",
                                timeout=timeout) as response:
                for event in _event_frames(response, after):
                    yield event
                    after = event.cursor
        except SandboxError as exc:
            exc.cursor = after
            raise


def _event_frames(response, after):
    fields = {}
    while True:
        line = response.readline(EVENT_LIMIT + 1)
        if not line:
            raise TransportError("EVENTS_INTERRUPTED")
        if len(line) > EVENT_LIMIT or not line.endswith(b"\n"):
            raise ProtocolError()
        line = line.rstrip(b"\r\n")
        if line:
            name, sep, value = line.partition(b":")
            if sep and name in {b"id", b"event", b"data"}:
                if name in fields:
                    raise ProtocolError()
                fields[name] = value.removeprefix(b" ")
            continue
        if not fields:
            continue
        if fields == {b"event": b"end", b"data": b"{}"}:
            return
        event = _object(fields.get(b"data", b""))
        cursor, kind = event.get("cursor"), event.get("type")
        if (type(cursor) is not int or cursor != after + 1 or fields.get(b"id") != str(cursor).encode()
                or kind not in ("stdout", "stderr", "truncated", "exit") or fields.get(b"event") != kind.encode()):
            raise ProtocolError("CURSOR_GAP")
        try:
            data = base64.b64decode(event.get("data", ""), validate=True)
        except (TypeError, ValueError):
            raise ProtocolError() from None
        yield ExecutionEvent(cursor, kind, data, event.get("state", ""), event.get("exitCode"))
        after = cursor
        fields.clear()
