from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
import socket
from types import SimpleNamespace
import unittest
from unittest import mock

from asgi import DashboardHTTPASGI


class ASGIIdleStreamTests(unittest.TestCase):
    def test_idle_streams_leave_health_requests_responsive_with_a_small_executor(self) -> None:
        async def exercise() -> list[dict]:
            asyncio.get_running_loop().set_default_executor(ThreadPoolExecutor(max_workers=2))
            pairs = [socket.socketpair() for _ in range(2)]
            health_pair = socket.socketpair()
            started = [asyncio.Event(), asyncio.Event()]
            streams = []
            responses = []

            async def health_send(message: dict) -> None:
                responses.append(message)

            initial_request = True

            async def receive() -> dict:
                nonlocal initial_request
                if initial_request:
                    initial_request = False
                    return {"type": "http.request", "body": b"", "more_body": False}
                await asyncio.Future()

            try:
                for index, (client, producer) in enumerate(pairs):
                    producer.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n")

                    async def stream_send(message: dict, index: int = index) -> None:
                        if message["type"] == "http.response.start":
                            started[index].set()

                    response = DashboardHTTPASGI._stream_response(client, stream_send)
                    streams.append(asyncio.create_task(response))
                await asyncio.wait_for(asyncio.gather(*(event.wait() for event in started)), timeout=2)
                adapter = DashboardHTTPASGI(SimpleNamespace(context=SimpleNamespace()))
                scope = {"type": "http", "http_version": "1.1", "method": "GET",
                         "path": "/healthz", "raw_path": b"/healthz", "headers": []}
                with mock.patch("asgi.socket.socketpair", return_value=health_pair):
                    try:
                        await asyncio.wait_for(adapter(scope, receive, health_send), timeout=1)
                    except asyncio.TimeoutError:
                        pass
            finally:
                for stream in streams:
                    stream.cancel()
                await asyncio.gather(*streams, return_exceptions=True)
                for client, producer in [*pairs, health_pair]:
                    for endpoint in (client, producer):
                        try:
                            endpoint.shutdown(socket.SHUT_RDWR)
                        except OSError:
                            pass
                        endpoint.close()
            return responses

        responses = asyncio.run(exercise())
        self.assertTrue(responses, "idle live readers starved the ordinary health response")
        self.assertEqual(responses[0]["status"], 200)
        self.assertEqual(responses[-1], {"type": "http.response.body", "body": b""})

    def test_completed_stream_handler_delivers_eof_without_browser_disconnect(self) -> None:
        async def exercise() -> list[dict]:
            pair = socket.socketpair()
            messages = []
            first = True

            async def receive() -> dict:
                nonlocal first
                if first:
                    first = False
                    return {"type": "http.request", "body": b"", "more_body": False}
                await asyncio.Future()

            async def send(message: dict) -> None:
                messages.append(message)

            def completed_stream(connection, _address, _server) -> None:
                request = bytearray()
                while b"\r\n\r\n" not in request:
                    chunk = connection.recv(4096)
                    if not chunk:
                        return
                    request.extend(chunk)
                connection.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: example\n\n"
                )

            adapter = DashboardHTTPASGI(object())
            scope = {"type": "http", "http_version": "1.1", "method": "GET",
                     "path": "/stream-fixture", "raw_path": b"/stream-fixture", "headers": []}
            try:
                with mock.patch("asgi.socket.socketpair", return_value=pair), \
                     mock.patch("asgi.DashboardHandler", side_effect=completed_stream):
                    try:
                        await asyncio.wait_for(adapter(scope, receive, send), timeout=1)
                    except asyncio.TimeoutError:
                        pass
            finally:
                for endpoint in pair:
                    try:
                        endpoint.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                    endpoint.close()
            return messages

        messages = asyncio.run(exercise())
        self.assertEqual(messages[0]["status"], 200)
        self.assertEqual(b"".join(message.get("body", b"") for message in messages), b"data: example\n\n")
        self.assertEqual(messages[-1], {"type": "http.response.body", "body": b""})


if __name__ == "__main__":
    unittest.main()
