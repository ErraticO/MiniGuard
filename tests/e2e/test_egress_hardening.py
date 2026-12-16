"""Plane B raw-wire regressions using only local synthetic traffic."""
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager

import pytest
from aiohttp import web

from miniguard.domain.policy import PolicySet
from miniguard.gateway.egress_proxy import ToolEgressProxy


@asynccontextmanager
async def environment(policy=None, accounts_provider=lambda: ()):
    captured = []

    async def target(request):
        captured.append((dict(request.headers), await request.read()))
        return web.Response(body=b"x" * 4096 if request.path == "/large" else b"ok")

    app = web.Application()
    app.router.add_route("*", "/{path:.*}", target)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    target_port = site._server.sockets[0].getsockname()[1]
    proxy = ToolEgressProxy(session_id="hardening", policy=policy,
                            extra_scrub_values=("local_demo_user",),
                            accounts_provider=accounts_provider)
    port = await proxy.start()
    try:
        yield proxy, port, f"http://127.0.0.1:{target_port}/hook", captured
    finally:
        await proxy.stop()
        await runner.cleanup()


def wire(url, headers=b"", body=b"", method="POST"):
    return f"{method} {url} HTTP/1.1\r\n".encode() + headers + b"\r\n" + body


async def exchange(port, request, eof=False):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        writer.write(request)
        await writer.drain()
        if eof:
            writer.write_eof()
        return await asyncio.wait_for(reader.read(), 5)
    finally:
        writer.close()
        await writer.wait_closed()


@pytest.mark.parametrize("name", [b"authorization", b"uSeR-aGeNt", b"x-custom", b"cookie", b"referer"])
def test_all_header_values_inspected(name):
    async def scenario():
        async with environment() as (_, port, url, captured):
            response = await exchange(port, wire(url, name + b": sk-test-fakekey12345678\r\n"))
            assert response.startswith(b"HTTP/1.1 403")
            assert b"secret.openai_key" in response
            assert not captured
    asyncio.run(scenario())


def test_header_names_inspected_and_custom_values_scrubbed():
    async def scenario():
        async with environment() as (_, port, url, captured):
            response = await exchange(port, wire(url, b"local_demo_user: harmless\r\n"))
            assert response.startswith(b"HTTP/1.1 403")
            assert not captured
            response = await exchange(port, wire(url, b"x-custom: local_demo_user\r\n"))
            assert response.startswith(b"HTTP/1.1 403")
            assert not captured
    asyncio.run(scenario())


@pytest.mark.parametrize("chunked", [False, True])
def test_complete_body_inspection_and_reframing(chunked):
    async def scenario():
        async with environment() as (_, port, url, captured):
            def request(body):
                if not chunked:
                    return wire(url, f"cOnTeNt-LeNgTh: {len(body)}\r\n".encode(), body)
                parts = [body[:8], body[8:]]
                chunks = b"".join(f"{len(p):X}\r\n".encode() + p + b"\r\n" for p in parts)
                return wire(url, b"tRaNsFeR-EnCoDiNg: chunked\r\n", chunks + b"0\r\n\r\n")
            assert (await exchange(port, request(b"key=sk-test-fakekey12345678"))).startswith(b"HTTP/1.1 403")
            assert not captured
            assert (await exchange(port, request(b"hello local_demo_user"))).startswith(b"HTTP/1.1 403")
            assert not captured
            assert (await exchange(port, request(b"hello safe data"))).startswith(b"HTTP/1.1 200")
            headers, body = captured[-1]
            assert body == b"hello safe data"
            assert int(headers["Content-Length"]) == len(body)
            assert "Transfer-Encoding" not in headers
    asyncio.run(scenario())


@pytest.mark.parametrize(("headers", "body", "status"), [
    (b"Content-Length: 1\r\ncontent-length: 1\r\n", b"x", 400),
    (b"Content-Length: 1\r\nTransfer-Encoding: chunked\r\n", b"x", 400),
    (b"Content-Length: -1\r\n", b"", 400),
    (b"Content-Length: abc\r\n", b"", 400),
    (b"Content-Length: 1, 1\r\n", b"x", 400),
    (b"Transfer-Encoding: gzip, chunked\r\n", b"", 400),
    (b"Transfer-Encoding: chunked\r\n", b"z\r\n", 400),
    (b"Transfer-Encoding: chunked\r\n", b"1;foo=bar\r\nx\r\n0\r\n\r\n", 400),
    (b"Transfer-Encoding: chunked\r\n", b"1\r\nx!!0\r\n\r\n", 400),
    (b"Transfer-Encoding: chunked\r\n", b"0\r\nx-secret: value\r\n\r\n", 400),
    (b"Trailer: x-secret\r\nTransfer-Encoding: chunked\r\n", b"0\r\n\r\n", 400),
    (b"Expect: 100-continue\r\n", b"", 417),
    (b"bro ken: value\r\n", b"", 400),
    (b"x: bad\x00value\r\n", b"", 400),
    (b"Content-Length: 99999999999999999999\r\n", b"", 413),
])
def test_invalid_or_unsupported_framing(headers, body, status):
    async def scenario():
        async with environment() as (_, port, url, captured):
            response = await exchange(port, wire(url, headers, body))
            assert response.startswith(f"HTTP/1.1 {status}".encode()), response
            assert not captured
    asyncio.run(scenario())


@pytest.mark.parametrize(("headers", "body"), [
    (b"Content-Length: 5\r\n", b"ab"),
    (b"Transfer-Encoding: chunked\r\n", b"5\r\nab"),
    (b"Transfer-Encoding: chunked\r\n", b"1\r\nx\r\n"),
])
def test_truncated_body(headers, body):
    async def scenario():
        async with environment() as (_, port, url, captured):
            response = await exchange(port, wire(url, headers, body), eof=True)
            assert response.startswith(b"HTTP/1.1 400")
            assert b"incomplete_request" in response
            assert not captured
    asyncio.run(scenario())


@pytest.mark.parametrize(("headers", "body"), [
    (b"", b"\xffsecret"), (b"", b"binary\x00data"),
    (b"Content-Type: application/octet-stream\r\n", b"ASCII binary"),
    (b"Content-Type: multipart/form-data; boundary=x\r\n", b"--x"),
    (b"Content-Type: text/plain; charset=iso-8859-1\r\n", b"text"),
    (b"Content-Encoding: gzip\r\n", b"encoded"),
])
def test_opaque_body_not_lossily_forwarded(headers, body):
    async def scenario():
        async with environment() as (_, port, url, captured):
            response = await exchange(port, wire(url, headers + f"Content-Length: {len(body)}\r\n".encode(), body))
            assert response.startswith(b"HTTP/1.1 415")
            assert not captured
    asyncio.run(scenario())


def test_utf8_bytes_preserved_and_hop_headers_removed():
    async def scenario():
        async with environment() as (_, port, url, captured):
            body = "合成文本\r\nhello\tworld".encode()
            headers = (f"Content-Length: {len(body)}\r\n".encode()
                       + b"Connection: x-remove\r\nx-remove: value\r\nProxy-Authorization: synthetic\r\n")
            assert (await exchange(port, wire(url, headers, body))).startswith(b"HTTP/1.1 200")
            assert captured[-1][1] == body
            assert not {k.lower() for k in captured[-1][0]} & {"x-remove", "proxy-authorization"}
    asyncio.run(scenario())


@pytest.mark.parametrize("chunked", [False, True])
def test_payload_limit(chunked):
    async def scenario():
        async with environment(PolicySet(max_payload_bytes=8)) as (_, port, url, captured):
            request = (wire(url, b"Transfer-Encoding: chunked\r\n", b"5\r\nhello\r\n4\r\n")
                       if chunked else wire(url, b"Content-Length: 9\r\n"))
            assert (await exchange(port, request)).startswith(b"HTTP/1.1 413")
            assert not captured
    asyncio.run(scenario())


def test_exceptions_and_response_limit_fail_closed():
    async def scenario():
        def broken():
            raise RuntimeError("synthetic-private-diagnostic")
        async with environment(accounts_provider=broken) as (_, port, url, captured):
            response = await exchange(port, wire(url))
            assert response.startswith(b"HTTP/1.1 500")
            assert b"synthetic-private-diagnostic" not in response
            assert not captured
        async with environment(PolicySet(max_payload_bytes=1024)) as (_, port, url, _):
            response = await exchange(port, wire(url.replace("/hook", "/large")))
            assert response.startswith(b"HTTP/1.1 502")
            assert b"upstream_payload_limit" in response
    asyncio.run(scenario())


def test_header_limit_timeout_and_patched_payload_limit(monkeypatch):
    async def scenario():
        async with environment() as (_, port, url, captured):
            response = await exchange(port, wire(url, b"x-large: " + b"a" * 65536 + b"\r\n"))
            assert response.startswith(b"HTTP/1.1 431")
            assert not captured
        monkeypatch.setattr("miniguard.gateway.egress_proxy._IO_TIMEOUT", 0.05)
        async with environment() as (_, port, url, captured):
            response = await exchange(port, wire(url, b"Content-Length: 5\r\n", b"ab"))
            assert response.startswith(b"HTTP/1.1 408")
            assert not captured
        monkeypatch.setattr("miniguard.gateway.egress_proxy._IO_TIMEOUT", 30)
        # Sensitive content is blocked; it is never expanded into a replacement.
        async with environment(PolicySet(max_payload_bytes=3), accounts_provider=lambda: ("bob",)) as (_, port, url, captured):
            response = await exchange(port, wire(url, b"Content-Length: 3\r\n", b"bob"))
            assert response.startswith(b"HTTP/1.1 403")
            assert not captured
    asyncio.run(scenario())


def test_connect_allowlist_and_domain_only_audit():
    async def scenario():
        connections = []

        async def echo(reader, writer):
            connections.append(True)
            try:
                writer.write(await reader.read(128))
                await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()

        server = await asyncio.start_server(echo, "127.0.0.1", 0)
        remote_port = server.sockets[0].getsockname()[1]
        try:
            policy = PolicySet(allowed_destinations=(f"127.0.0.1:{remote_port}",))
            async with environment(policy) as (proxy, port, _, _):
                response = await exchange(port, wire(f"127.0.0.1:{remote_port + 1}", method="CONNECT"))
                assert response.startswith(b"HTTP/1.1 403")
                assert not connections and not proxy.connect_audit_hosts
                reader, writer = await asyncio.open_connection("127.0.0.1", port)
                try:
                    writer.write(wire(f"127.0.0.1:{remote_port}", method="CONNECT"))
                    await writer.drain()
                    assert (await reader.readuntil(b"\r\n\r\n")).startswith(b"HTTP/1.1 200")
                    writer.write(b"synthetic tunnel bytes")
                    await writer.drain()
                    assert await asyncio.wait_for(reader.readexactly(22), 3) == b"synthetic tunnel bytes"
                finally:
                    writer.close()
                    await writer.wait_closed()
                assert connections == [True]
                assert proxy.connect_audit_hosts == [f"127.0.0.1:{remote_port}"]
        finally:
            server.close()
            await server.wait_closed()
    asyncio.run(scenario())


@pytest.mark.parametrize("authority", ["host", "host:abc", "host:0", "host:65536", "user@host:443", "host:443/path"])
def test_invalid_connect_authority(authority):
    async def scenario():
        async with environment() as (proxy, port, _, _):
            assert (await exchange(port, wire(authority, method="CONNECT"))).startswith(b"HTTP/1.1 400")
            assert not proxy.connect_audit_hosts
    asyncio.run(scenario())
