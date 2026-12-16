"""Plane B: Local HTTP/CONNECT tool egress DLP proxy for agent subprocesses."""

from __future__ import annotations

import asyncio
import json
import re
from typing import Callable, Iterable
from urllib.parse import urlparse

import aiohttp

from miniguard.detection.pipeline import DetectionPipeline
from miniguard.domain.models import FieldSegment, Mode
from miniguard.configuration import configured_policy
from miniguard.domain.policy import PolicySet
from miniguard.vault.session_vault import SessionVault


class _Rejected(Exception):
    def __init__(self, status: int, code: str) -> None:
        self.status = status
        self.code = code


_TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+\Z")
_HEAD_LIMIT = 64 * 1024
_IO_TIMEOUT = 30
_HOP_HEADERS = {
    "connection", "proxy-connection", "proxy-authorization", "proxy-authenticate",
    "keep-alive", "te", "trailer", "transfer-encoding", "upgrade",
    "content-length", "host", "expect",
}


class ToolEgressProxy:
    """Inspect plaintext HTTP; CONNECT is destination-audit-only, never content checked."""

    def __init__(
        self,
        *,
        session_id: str,
        policy: PolicySet | None = None,
        config_store: object | None = None,
        vault: SessionVault | None = None,
        accounts_provider: Callable[[], Iterable[str]] = lambda: (),
        customers_provider: Callable[[], Iterable[str]] = lambda: (),
        extra_scrub_values: Iterable[str] = (),
        project_store: object | None = None,
        on_block: Callable[..., None] | None = None,
    ) -> None:
        self.session_id = session_id
        self.project_store = project_store
        self.on_block = on_block
        self.policy = policy or PolicySet(mode=Mode.AUTO)
        if config_store is not None:
            from dataclasses import replace
            self.policy = replace(self.policy, config_store=config_store)
        self.vault = vault or SessionVault()
        self.accounts_provider = accounts_provider
        self.customers_provider = customers_provider
        self.extra_scrub_values = tuple(v for v in extra_scrub_values if v)
        self._server: asyncio.AbstractServer | None = None
        self.bound_port: int | None = None
        self.connect_audit_hosts: list[str] = []

    async def start(self, *, host: str = "127.0.0.1", port: int = 0) -> int:
        self._server = await asyncio.start_server(self._handle_client, host=host, port=port)
        sockets = self._server.sockets
        self.bound_port = int(sockets[0].getsockname()[1])
        return self.bound_port

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
            self.bound_port = None

    @staticmethod
    async def _error(writer: asyncio.StreamWriter, status: int, code: str) -> None:
        # Never include exception text or request material in diagnostics.
        body = json.dumps({"error": f"[MiniGuard Egress Blocked] {code}"}).encode("utf-8")
        reason = {400: "Bad Request", 403: "Forbidden", 408: "Request Timeout",
                  413: "Content Too Large", 415: "Unsupported Media Type",
                  417: "Expectation Failed", 431: "Request Header Fields Too Large",
                  500: "Internal Server Error", 502: "Bad Gateway"}[status]
        writer.write((f"HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\n"
                      f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode("ascii") + body)
        await writer.drain()

    async def _read_body(self, reader: asyncio.StreamReader, headers: dict[str, str]) -> bytes:
        length = headers.get("content-length")
        transfer = headers.get("transfer-encoding")
        if length is not None and transfer is not None:
            raise _Rejected(400, "ambiguous_framing")
        if "trailer" in headers:
            raise _Rejected(400, "trailers_not_supported")
        if "expect" in headers:
            raise _Rejected(417, "expect_not_supported")
        limit = self.policy.max_payload_bytes
        if transfer is not None:
            if transfer.lower() != "chunked":
                raise _Rejected(400, "unsupported_transfer_encoding")
            body = bytearray()
            overhead = 0
            while True:
                line = await reader.readuntil(b"\r\n")
                overhead += len(line) + 2
                if overhead > _HEAD_LIMIT:
                    raise _Rejected(413, "chunk_metadata_limit")
                # Extensions and trailers are deliberately rejected, not silently ignored.
                if not re.fullmatch(rb"[0-9A-Fa-f]{1,16}\r\n", line):
                    raise _Rejected(400, "invalid_or_unsupported_chunk")
                size = int(line[:-2], 16)
                if len(body) + size > limit:
                    raise _Rejected(413, "payload_limit")
                if size == 0:
                    if await reader.readexactly(2) != b"\r\n":
                        raise _Rejected(400, "trailers_not_supported")
                    return bytes(body)
                body.extend(await reader.readexactly(size))
                if await reader.readexactly(2) != b"\r\n":
                    raise _Rejected(400, "invalid_chunk_terminator")
        if length is None:
            return b""  # HTTP request bodies without framing have zero length.
        if not re.fullmatch(r"[0-9]{1,20}", length):
            raise _Rejected(400, "invalid_content_length")
        size = int(length)
        if size > limit:
            raise _Rejected(413, "payload_limit")
        return await reader.readexactly(size)

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            async with asyncio.timeout(_IO_TIMEOUT) as deadline:
                head = await reader.readuntil(b"\r\n\r\n")
                if len(head) > _HEAD_LIMIT:
                    raise _Rejected(431, "header_limit")
                lines = head[:-4].decode("iso-8859-1").split("\r\n")
                parts = lines[0].split(" ")
                if (len(parts) != 3 or not _TOKEN.fullmatch(parts[0])
                        or parts[2] not in {"HTTP/1.0", "HTTP/1.1"}
                        or any(ord(c) <= 32 or ord(c) >= 127 for c in parts[1])):
                    raise _Rejected(400, "invalid_request_line")
                method, target, _ = parts
                headers: dict[str, str] = {}
                for line in lines[1:]:
                    name, sep, value = line.partition(":")
                    if not sep or not _TOKEN.fullmatch(name):
                        raise _Rejected(400, "invalid_header")
                    if any(ord(c) < 32 and c != "\t" or ord(c) == 127 for c in value):
                        raise _Rejected(400, "invalid_header")
                    name = name.lower()
                    if name in headers:
                        raise _Rejected(400, "duplicate_header")
                    headers[name] = value.strip(" \t")
                body = await self._read_body(reader, headers)
                # Do not interpret queued bytes as another request or forward them upstream.
                if method.upper() == "CONNECT":
                    if body or "transfer-encoding" in headers:
                        raise _Rejected(400, "connect_body_not_supported")
                    deadline.reschedule(None)
                    await self._handle_connect(target, reader, writer)
                else:
                    await self._handle_http_forward(method, target, headers, body, writer)
        except _Rejected as exc:
            await self._error(writer, exc.status, exc.code)
        except asyncio.LimitOverrunError:
            await self._error(writer, 431, "header_or_chunk_line_limit")
        except asyncio.IncompleteReadError:
            await self._error(writer, 400, "incomplete_request")
        except TimeoutError:
            await self._error(writer, 408, "request_timeout")
        except (aiohttp.ClientError, OSError):
            # Upstream failures must not leak request data in exception messages.
            if not writer.is_closing():
                await self._error(writer, 502, "upstream_failure")
        except Exception:
            if not writer.is_closing():
                await self._error(writer, 500, "inspection_failure")
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

    def _destination_allowed(self, host: str, port: int) -> bool:
        host = host.lower().rstrip(".")
        authority = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        active_policy = configured_policy(self.policy, "tool_egress")
        return not active_policy.allowed_destinations or any(
            entry.lower().rstrip(".") in {host, authority}
            for entry in active_policy.allowed_destinations
        )

    async def _handle_connect(
        self,
        target: str,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        try:
            parsed = urlparse(f"//{target}")
            host, port = parsed.hostname, parsed.port
            if (not host or port is None or not 1 <= port <= 65535 or parsed.username
                    or parsed.password or parsed.path or parsed.query or parsed.fragment):
                raise ValueError
        except ValueError:
            raise _Rejected(400, "invalid_connect_authority") from None
        if not self._destination_allowed(host, port):
            raise _Rejected(403, "destination_not_allowed")
        self.connect_audit_hosts.append(f"{host}:{port}")
        remote_reader, remote_writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), _IO_TIMEOUT
        )
        try:
            client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await client_writer.drain()

            async def _pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
                while data := await src.read(8192):
                    dst.write(data)
                    await dst.drain()

            tasks = [asyncio.create_task(_pipe(client_reader, remote_writer)),
                     asyncio.create_task(_pipe(remote_reader, client_writer))]
            try:
                done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                for task in done:
                    try:
                        task.result()
                    except OSError:
                        pass  # An established tunnel can only close, not send HTTP errors.
            finally:
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
        finally:
            remote_writer.close()
            await remote_writer.wait_closed()

    async def _handle_http_forward(
        self,
        method: str,
        target_url: str,
        headers: dict[str, str],
        body_bytes: bytes,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        headers = {k.lower(): v for k, v in headers.items()}
        try:
            parsed = urlparse(target_url)
            if (parsed.scheme != "http" or not parsed.hostname or parsed.username
                    or parsed.password or parsed.fragment):
                raise ValueError
            port = parsed.port or 80
        except ValueError:
            raise _Rejected(400, "invalid_http_target") from None
        if not self._destination_allowed(parsed.hostname, port):
            raise _Rejected(403, "destination_not_allowed")
        if headers.get("content-encoding", "identity").lower() != "identity":
            raise _Rejected(415, "encoded_body_not_supported")
        media = headers.get("content-type", "").lower()
        if media.startswith(("multipart/", "application/octet-stream")):
            raise _Rejected(415, "binary_body_not_supported")
        if "charset=" in media and media.split("charset=", 1)[1].split(";", 1)[0].strip(' "') not in {"utf-8", "utf8"}:
            raise _Rejected(415, "body_charset_not_supported")
        try:
            body_text = body_bytes.decode("utf-8")
        except UnicodeDecodeError:
            raise _Rejected(415, "body_not_utf8") from None
        if any(ord(c) < 32 and c not in "\r\n\t" or ord(c) == 127 for c in body_text):
            raise _Rejected(415, "binary_body_not_supported")
        segments: list[FieldSegment] = [
            FieldSegment(field_path="url", channel="egress.http.url", text=target_url),
            FieldSegment(field_path="body", channel="egress.http.body", text=body_text),
        ]
        for name, value in headers.items():
            segments.extend((
                FieldSegment(field_path=f"header_name.{name}", channel="egress.http.header", text=name, mutable=False),
                FieldSegment(field_path=f"header.{name}", channel="egress.http.header", text=value),
            ))
        active_policy = configured_policy(self.policy, "tool_egress")
        accounts = tuple(self.accounts_provider())
        customers = tuple(self.customers_provider())
        pipeline = DetectionPipeline.default(
            accounts=accounts + self.extra_scrub_values,
            customers=customers,
            allow_evasion_decode=active_policy.allow_evasion_decode,
            user_rules=active_policy.user_rules,
            disabled_builtin_rules=active_policy.disabled_builtin_rules,
        )
        findings = pipeline.inspect_segments(tuple(segments))
        project = self.project_store.snapshot() if self.project_store is not None else None
        remaining = [finding for finding in findings if project is None or
                     not project.allows(finding, tuple(segments))]
        if remaining:
            if self.on_block is not None:
                import uuid
                try:
                    self.on_block("req_" + uuid.uuid4().hex[:12], tuple(segments), remaining)
                except Exception:
                    pass
            raise _Rejected(403, f"rule={remaining[0].rule_id}")
        checked_version = active_policy.version
        if (configured_policy(self.policy, "tool_egress").version != checked_version or
                tuple(self.accounts_provider()) != accounts or
                tuple(self.customers_provider()) != customers or
                (project is not None and self.project_store.snapshot().version != project.version)):
            raise _Rejected(403, "configuration_changed_retry")
        connection_headers = {v.strip().lower() for v in headers.get("connection", "").split(",")}
        out_headers = {
            name: value
            for name, value in headers.items()
            if name not in _HOP_HEADERS | connection_headers
        }
        async with aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=_IO_TIMEOUT), auto_decompress=False,
        ) as session:
            async with session.request(
                method, target_url, headers=out_headers, data=body_bytes,
                allow_redirects=False,
            ) as resp:
                response = bytearray()
                async for chunk in resp.content.iter_chunked(65536):
                    response.extend(chunk)
                    if len(response) > self.policy.max_payload_bytes:
                        raise _Rejected(502, "upstream_payload_limit")
                # Preserve encoding metadata because response bytes are not decompressed.
                response_headers = [f"HTTP/1.1 {resp.status} Upstream",
                                    f"Content-Length: {len(response)}", "Connection: close"]
                for name in ("Content-Type", "Content-Encoding"):
                    if name in resp.headers:
                        response_headers.append(f"{name}: {resp.headers[name]}")
                client_writer.write(("\r\n".join(response_headers) + "\r\n\r\n").encode("utf-8") + response)
                await client_writer.drain()
