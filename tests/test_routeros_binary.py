import ssl
import threading
import unittest
from types import SimpleNamespace
from unittest import mock

from routeros import RouterOSError
from routeros_binary import (
    RouterOSBinaryError,
    RouterOSBinaryConnection,
    SentenceReader,
    decode_length,
    decode_words,
    encode_length,
    encode_sentence,
    parse_reply,
)


class RouterOSBinaryCodecTests(unittest.TestCase):
    def test_length_boundaries_round_trip(self) -> None:
        for length in (0, 1, 0x7F, 0x80, 0x3FFF, 0x4000, 0x1FFFFF, 0x200000, 0x0FFFFFFF, 0x10000000):
            encoded = encode_length(length)
            decoded, offset = decode_length(encoded)
            self.assertEqual(decoded, length)
            self.assertEqual(offset, len(encoded))

    def test_sentence_and_reply_records(self) -> None:
        encoded = encode_sentence(["/ppp/active/listen", ".tag=7"])
        self.assertEqual(
            decode_words(encoded),
            [b"/ppp/active/listen", b".tag=7"],
        )
        reply = parse_reply([b"!re", b"=.id=*1", b"=name=alice", b"=service=ovpn"])
        self.assertEqual(reply.kind, "re")
        self.assertEqual(reply.attributes[".id"], "*1")
        self.assertEqual(reply.attributes["name"], "alice")
        self.assertFalse(reply.dead)

    def test_dead_record_is_explicit(self) -> None:
        reply = parse_reply([b"!re", b"=.id=*1", b"=.dead=yes"])
        self.assertTrue(reply.dead)

    def test_duplicate_decoded_attributes_fail_without_disclosing_fields(self) -> None:
        for words in (
            [b"=name=first", b"=name=PRIVATE_SECRET_SENTINEL"],
            [b".tag=1", b"=.tag=PRIVATE_SECRET_SENTINEL"],
            [b"=.dead=yes", b"=.dead=no"],
            [b"=bad\xff=first", b"=bad\xfe=PRIVATE_SECRET_SENTINEL"],
        ):
            with self.subTest(words=words), self.assertRaises(RouterOSBinaryError) as error:
                parse_reply([b"!re", *words])
            self.assertEqual(error.exception.failure_kind, "invalid_response")
            self.assertNotIn("PRIVATE_SECRET_SENTINEL", str(error.exception))

    def test_incremental_reader_handles_split_words_and_sentences(self) -> None:
        payload = encode_sentence(["!re", "=.id=*1", "=name=alice"]) + encode_sentence(["!done"])
        reader = SentenceReader()
        results = []
        for byte in payload:
            results.extend(reader.feed(bytes((byte,))))
        self.assertEqual(results, [[b"!re", b"=.id=*1", b"=name=alice"], [b"!done"]])

    def test_reader_rejects_oversized_word(self) -> None:
        reader = SentenceReader(max_word_size=4)
        with self.assertRaises(RouterOSBinaryError):
            list(reader.feed(encode_sentence([b"!re", b"12345"])))

    def test_reader_rejects_sentence_with_too_many_words(self) -> None:
        reader = SentenceReader(max_words=3)
        with self.assertRaisesRegex(RouterOSBinaryError, "word limit"):
            list(reader.feed(encode_sentence([b"!re", b"=a=1", b"=b=2", b"=c=3"])))

    def test_parse_reply_rejects_too_many_words_without_copying_all_input(self) -> None:
        def words():
            yield b"!re"
            for index in range(4_097):
                yield f"=field{index}=value".encode()

        with self.assertRaisesRegex(RouterOSBinaryError, "word limit"):
            parse_reply(words())

    def test_connection_rejects_oversized_response_with_sanitized_routeros_error(self) -> None:
        private_payload = b"PRIVATE_SENTINEL_" + b"x" * 80

        class FakeSocket:
            def __init__(self, payload: bytes) -> None:
                self.payload = payload
                self.received = 0

            def recv(self, size: int) -> bytes:
                chunk = self.payload[:size]
                self.payload = self.payload[size:]
                self.received += len(chunk)
                return chunk

            def sendall(self, _payload: bytes) -> None:
                return None

            def close(self) -> None:
                return None

        connection = RouterOSBinaryConnection("router.example")
        fake = FakeSocket(encode_sentence([b"!re", b".tag=1", b"=detail=" + private_payload]))
        connection._socket = fake  # noqa: SLF001 - exercise bounded response handling

        with mock.patch("routeros_binary.MAX_RESPONSE_BYTES", 32):
            with self.assertRaises(RouterOSError) as raised:
                connection.execute("/interface/print")

        self.assertIn("configured safety limit", str(raised.exception))
        self.assertEqual(raised.exception.failure_kind, "invalid_response")
        self.assertNotIn("PRIVATE_SENTINEL", str(raised.exception))
        self.assertLessEqual(fake.received, 32)
        self.assertLessEqual(len(connection._reader._buffer), 32)  # noqa: SLF001
        self.assertIsNone(connection._socket)  # noqa: SLF001 - limit failures poison the socket

    def test_connection_rejects_reply_count_over_limit_before_accumulating_more(self) -> None:
        class FakeSocket:
            def __init__(self, payload: bytes) -> None:
                self.payload = payload
                self.recv_calls = 0

            def recv(self, size: int) -> bytes:
                self.recv_calls += 1
                chunk = self.payload[:size]
                self.payload = self.payload[size:]
                return chunk

            def sendall(self, _payload: bytes) -> None:
                return None

            def close(self) -> None:
                return None

        payload = encode_sentence(["!re", ".tag=1", "=name=ether1"]) + encode_sentence(["!done", ".tag=1"])
        connection = RouterOSBinaryConnection("router.example")
        fake = FakeSocket(payload)
        connection._socket = fake  # noqa: SLF001 - exercise reply count ceiling

        with mock.patch("routeros_binary.MAX_RESPONSE_REPLIES", 1):
            with self.assertRaisesRegex(RouterOSBinaryError, "configured reply limit"):
                connection.execute("/interface/print")

        self.assertEqual(fake.recv_calls, 1)

    def test_connection_rejects_aggregate_response_over_byte_limit(self) -> None:
        class FakeSocket:
            def __init__(self, payload: bytes) -> None:
                self.payload = payload
                self.received = 0

            def recv(self, size: int) -> bytes:
                chunk = self.payload[:size]
                self.payload = self.payload[size:]
                self.received += len(chunk)
                return chunk

            def sendall(self, _payload: bytes) -> None:
                return None

            def close(self) -> None:
                return None

        payload = encode_sentence(["!re", ".tag=1"]) + encode_sentence(["!done", ".tag=1"])
        connection = RouterOSBinaryConnection("router.example")
        fake = FakeSocket(payload)
        connection._socket = fake  # noqa: SLF001 - exercise aggregate response ceiling

        with mock.patch("routeros_binary.MAX_RESPONSE_BYTES", 15):
            with self.assertRaisesRegex(RouterOSError, "configured safety limit"):
                connection.execute("/interface/print")

        self.assertLessEqual(fake.received, 15)

    def test_connection_rejects_aggregate_word_limit_before_accumulating_replies(self) -> None:
        class FakeSocket:
            def __init__(self, payload: bytes) -> None:
                self.payload = payload
                self.closed = False

            def recv(self, size: int) -> bytes:
                chunk = self.payload[:size]
                self.payload = self.payload[size:]
                return chunk

            def sendall(self, _payload: bytes) -> None:
                return None

            def close(self) -> None:
                self.closed = True

        payload = encode_sentence(["!re", ".tag=1", "=name=ether1"]) + encode_sentence(["!done", ".tag=1"])
        connection = RouterOSBinaryConnection("router.example")
        fake = FakeSocket(payload)
        connection._socket = fake  # noqa: SLF001 - exercise aggregate decoded-word ceiling

        with mock.patch("routeros_binary.MAX_RESPONSE_WORDS", 4):
            with self.assertRaisesRegex(RouterOSBinaryError, "configured word limit"):
                connection.execute("/interface/print")

        self.assertTrue(fake.closed)
        self.assertIsNone(connection._socket)  # noqa: SLF001 - word-limit failures poison the socket

    def test_connection_accepts_normal_response_within_bounded_limits(self) -> None:
        class FakeSocket:
            def __init__(self, payload: bytes) -> None:
                self.payload = payload
                self.recv_calls = 0

            def recv(self, size: int) -> bytes:
                self.recv_calls += 1
                chunk = self.payload[:size]
                self.payload = self.payload[size:]
                return chunk

            def sendall(self, _payload: bytes) -> None:
                return None

            def close(self) -> None:
                return None

        payload = encode_sentence(["!re", ".tag=1", "=.id=*1", "=name=ether1"]) + encode_sentence(["!done", ".tag=1"])
        connection = RouterOSBinaryConnection("router.example")
        fake = FakeSocket(payload)
        connection._socket = fake  # noqa: SLF001 - exercise bounded normal response

        with (
            mock.patch("routeros_binary.MAX_RESPONSE_BYTES", 128),
            mock.patch("routeros_binary.MAX_RESPONSE_REPLIES", 2),
        ):
            replies = connection.execute("/interface/print")

        self.assertEqual([reply.kind for reply in replies], ["re", "done"])
        self.assertEqual(replies[0].attributes["name"], "ether1")
        self.assertEqual(fake.recv_calls, 1)

    def test_request_closes_connection_on_mismatched_reply_tag(self) -> None:
        class FakeSocket:
            def __init__(self) -> None:
                self.closed = False

            def sendall(self, _payload: bytes) -> None:
                return None

            def recv(self, _size: int) -> bytes:
                return encode_sentence(["!done", ".tag=other"])

            def close(self) -> None:
                self.closed = True

        connection = RouterOSBinaryConnection("router.example")
        fake = FakeSocket()
        connection._socket = fake  # noqa: SLF001 - exercise response-tag validation
        with self.assertRaisesRegex(RouterOSBinaryError, "tag did not match"):
            connection.execute("/interface/print")
        self.assertTrue(fake.closed)
        self.assertIsNone(connection._socket)  # noqa: SLF001

    def test_connection_preserves_multiple_sentences_in_one_read(self) -> None:
        class FakeSocket:
            def __init__(self, payload: bytes) -> None:
                self.payload = payload
                self.recv_calls = 0

            def recv(self, _size: int) -> bytes:
                self.recv_calls += 1
                if self.recv_calls == 1:
                    return self.payload
                return b""

            def close(self) -> None:
                return None

        connection = RouterOSBinaryConnection("router.example")
        fake = FakeSocket(encode_sentence(["!re", "=.id=*1"]) + encode_sentence(["!done"]))
        connection._socket = fake  # noqa: SLF001 - exercise buffered reader behavior
        self.assertEqual(connection._read_sentence(), [b"!re", b"=.id=*1"])  # noqa: SLF001
        self.assertEqual(connection._read_sentence(), [b"!done"])  # noqa: SLF001
        self.assertEqual(fake.recv_calls, 1)

    def test_concurrent_close_does_not_race_reader_state(self) -> None:
        class BlockingSocket:
            def __init__(self) -> None:
                self.recv_started = threading.Event()
                self.closed = threading.Event()

            def recv(self, _size: int) -> bytes:
                self.recv_started.set()
                self.closed.wait(1)
                return encode_sentence(["!re", "=.id=*1"])

            def close(self) -> None:
                self.closed.set()

        connection = RouterOSBinaryConnection("router.example")
        fake = BlockingSocket()
        connection._socket = fake  # noqa: SLF001 - exercise close/read concurrency
        failures = []

        def read() -> None:
            try:
                connection._read_sentence()  # noqa: SLF001 - exercise close/read concurrency
            except Exception as error:  # noqa: BLE001 - inspect concurrent close failure
                failures.append(error)

        worker = threading.Thread(target=read)
        worker.start()
        self.assertTrue(fake.recv_started.wait(1))
        connection.close()
        worker.join(1)

        self.assertFalse(worker.is_alive())
        self.assertEqual(len(failures), 1)
        self.assertIsInstance(failures[0], RouterOSBinaryError)
        self.assertEqual(connection._socket, None)  # noqa: SLF001

    def test_execute_is_read_only_and_returns_records(self) -> None:
        class FakeSocket:
            def __init__(self) -> None:
                self.sent = b""

            def sendall(self, payload: bytes) -> None:
                self.sent += payload

            def recv(self, _size: int) -> bytes:
                return encode_sentence(["!re", ".tag=1", "=.id=*1", "=name=ether1"]) + encode_sentence(["!done", ".tag=1"])

            def close(self) -> None:
                return None

        connection = RouterOSBinaryConnection("router.example")
        fake = FakeSocket()
        connection._socket = fake  # noqa: SLF001 - exercise the read-only command boundary
        replies = connection.execute("/interface/print", query=(".proplist=.id,name",))
        self.assertEqual(replies[0].attributes["name"], "ether1")
        self.assertFalse(replies[0].extra_fields_observed)
        self.assertIn(b"/interface/print", fake.sent)
        self.assertNotIn(b"/interface/add", fake.sent)
        self.assertEqual(decode_words(fake.sent), [b"/interface/print", b"=.proplist=.id,name", b".tag=1"])

    def test_listen_sends_only_validated_property_list_as_attribute(self) -> None:
        class FakeSocket:
            def __init__(self) -> None:
                self.sent = b""

            def sendall(self, payload: bytes) -> None:
                self.sent += payload

            def recv(self, _size: int) -> bytes:
                return encode_sentence(["!done", ".tag=1"])

            def close(self) -> None:
                pass

        connection = RouterOSBinaryConnection("router.example")
        fake = FakeSocket()
        connection._socket = fake  # noqa: SLF001 - exercise actual listen wire encoding
        self.assertEqual(list(connection.listen("/ppp/active", query=(".proplist=.id,name",))), [])
        self.assertEqual(decode_words(fake.sent), [b"/ppp/active/listen", b"=.proplist=.id,name", b".tag=1"])

        connection = RouterOSBinaryConnection("router.example")
        fake = FakeSocket()
        connection._socket = fake  # noqa: SLF001 - default listener must also request reviewed fields
        self.assertEqual(list(connection.listen("/ppp/active")), [])
        default = "=.proplist=" + ",".join(sorted(connection.READ_ONLY_LISTEN_QUERY_FIELDS["/ppp/active"]))
        self.assertEqual(decode_words(fake.sent), [b"/ppp/active/listen", default.encode(), b".tag=1"])

        connection = RouterOSBinaryConnection("router.example")
        fake = FakeSocket()
        connection._socket = fake  # noqa: SLF001 - rejected field must never cross transport
        with self.assertRaises(ValueError):
            list(connection.listen("/ppp/active", query=(".proplist=.id,password",)))
        self.assertEqual(fake.sent, b"")

    def test_extra_properties_are_removed_from_print_and_live_replies(self) -> None:
        class FakeSocket:
            def __init__(self) -> None:
                self.sent = b""
                self.response = (encode_sentence(["!re", ".tag=1", "=.id=*1", "=name=test", "=.dead=yes",
                                                  "=password=PRIVATE_SECRET_SENTINEL"])
                                 + encode_sentence(["!done", ".tag=1", "=extra=PRIVATE_SECRET_SENTINEL"]))

            def sendall(self, payload: bytes) -> None:
                self.sent += payload

            def recv(self, size: int) -> bytes:
                result, self.response = self.response[:size], self.response[size:]
                return result

            def close(self) -> None:
                pass

        for live in (False, True):
            with self.subTest(live=live):
                connection = RouterOSBinaryConnection("router.example")
                fake = FakeSocket()
                connection._socket = fake  # noqa: SLF001 - exercise unsolicited reply properties
                if live:
                    replies = list(connection.listen("/ppp/active", query=(".proplist=.id,name",)))
                else:
                    replies = connection.execute("/ppp/active/print", query=(".proplist=.id,name",))
                self.assertEqual(replies[0].attributes, {".tag": "1", ".id": "*1", "name": "test", ".dead": "yes"})
                self.assertTrue(replies[0].dead)
                self.assertTrue(replies[0].extra_fields_observed)
                self.assertNotIn("PRIVATE_SECRET_SENTINEL", repr(replies))

    def test_print_and_listen_reject_duplicate_properties_and_close_connection(self) -> None:
        class FakeSocket:
            def __init__(self, words: list[str]) -> None:
                self.response = encode_sentence(words)
                self.closed = False

            def sendall(self, _payload: bytes) -> None:
                pass

            def recv(self, size: int) -> bytes:
                result, self.response = self.response[:size], self.response[size:]
                return result

            def close(self) -> None:
                self.closed = True

        duplicate_records = (
            ["!re", ".tag=1", "=.id=*1", "=.id=*2"],
            ["!re", ".tag=1", ".tag=1", "=.id=*1"],
            ["!re", ".tag=1", "=.id=*1", "=.dead=yes", "=.dead=no"],
            ["!re", ".tag=1", "=.id=*1", "=name=x", "=name=PRIVATE_SECRET_SENTINEL"],
        )
        for live in (False, True):
            for record in duplicate_records:
                with self.subTest(live=live, field=record[-1].split("=")[1]):
                    connection = RouterOSBinaryConnection("router.example")
                    fake = FakeSocket(record)
                    connection._socket = fake  # noqa: SLF001 - exercise wire-reply rejection
                    with self.assertRaises(RouterOSBinaryError) as error:
                        if live:
                            list(connection.listen("/ppp/active", query=(".proplist=.id,name",)))
                        else:
                            connection.execute("/ppp/active/print", query=(".proplist=.id,name",))
                    self.assertEqual(error.exception.failure_kind, "invalid_response")
                    self.assertNotIn("PRIVATE_SECRET_SENTINEL", str(error.exception))
                    self.assertTrue(fake.closed)
                    self.assertIsNone(connection._socket)  # noqa: SLF001

    def test_server_trap_text_does_not_escape_print_or_listen(self) -> None:
        class FakeSocket:
            def sendall(self, payload: bytes) -> None:
                pass

            def recv(self, _size: int) -> bytes:
                return encode_sentence(["!trap", ".tag=1", "=message=PRIVATE_SECRET_SENTINEL"])

            def close(self) -> None:
                pass

        for live in (False, True):
            with self.subTest(live=live):
                connection = RouterOSBinaryConnection("router.example")
                connection._socket = FakeSocket()  # noqa: SLF001 - exercise server trap handling
                with self.assertRaises(RouterOSBinaryError) as error:
                    if live:
                        list(connection.listen("/ppp/active", query=(".proplist=.id,name",)))
                    else:
                        connection.execute("/ppp/active/print", query=(".proplist=.id,name",))
                self.assertNotIn("PRIVATE_SECRET_SENTINEL", str(error.exception))

    def test_user_role_prints_require_exact_name_filters_and_narrow_fields(self) -> None:
        class FakeSocket:
            def __init__(self) -> None:
                self.sent = b""

            def sendall(self, payload: bytes) -> None:
                self.sent += payload

            def recv(self, _size: int) -> bytes:
                return encode_sentence(["!done", ".tag=1"])

            def close(self) -> None:
                return None

        for path, proplist in (
            ("/user/print", ".proplist=name,group,disabled"),
            ("/user/group/print", ".proplist=name,policy"),
        ):
            with self.subTest(path=path):
                connection = RouterOSBinaryConnection("router.example")
                fake = FakeSocket()
                connection._socket = fake  # noqa: SLF001 - inspect exact read-only query words
                connection.execute(
                    path,
                    query=(proplist, "?name=operator-test"),
                )
                words = decode_words(fake.sent)
                self.assertEqual(
                    words,
                    [path.encode(), b"=" + proplist.encode(), b"?name=operator-test", b".tag=1"],
                )

    def test_user_role_prints_reject_broad_or_unreviewed_queries(self) -> None:
        class FakeSocket:
            def __init__(self) -> None:
                self.sent = b""

            def sendall(self, payload: bytes) -> None:
                self.sent += payload

            def recv(self, _size: int) -> bytes:
                return encode_sentence(["!done", ".tag=1"])

            def close(self) -> None:
                return None

        invalid_queries = (
            ("/user/print", ()),
            ("/user/group/print", ()),
            ("/user/print", (".proplist=name,group,disabled",)),
            ("/user/print", (".proplist=name,group,disabled", "?group=read")),
            ("/user/print", (".proplist=name,group,disabled", "?name=")),
            ("/user/print", (".proplist=name,group,disabled", "?name=" + "x" * 256)),
            ("/user/print", (".proplist=name,password", "?name=operator-test")),
            ("/user/print", ("=.proplist=name,group,disabled", "?name=operator-test")),
            ("/system/script/print", (".proplist=name", "?name=anything")),
        )
        for path, query in invalid_queries:
            with self.subTest(path=path, query=query):
                connection = RouterOSBinaryConnection("router.example")
                fake = FakeSocket()
                connection._socket = fake  # noqa: SLF001 - verify rejected queries are not sent
                with self.assertRaisesRegex(ValueError, "path-specific allowlist"):
                    connection.execute(path, query=query)
                self.assertEqual(fake.sent, b"")

    def test_acceptance_prints_allow_narrow_fields_and_reject_broad_queries(self) -> None:
        class FakeSocket:
            def __init__(self) -> None:
                self.sent = b""

            def sendall(self, payload: bytes) -> None:
                self.sent += payload

            def recv(self, _size: int) -> bytes:
                return encode_sentence(["!done", ".tag=1"])

            def close(self) -> None:
                return None

        allowed = (
            ("/system/resource/print", ".proplist=version,cpu-load,total-memory,free-memory,total-hdd-space,free-hdd-space,uptime"),
            ("/container/print", ".proplist=name,status,remote-image"),
            ("/container/print", ".proplist=name,running,stopped,starting,stopping,healthy,download/extract failed,remote-image"),
            ("/container/print", ".proplist=name,running,stopped,starting,stopping,healthy,healthcheck-status,download/extract failed,remote-image"),
            (
                "/container/print",
                ".proplist=name,running,stopped,starting,stopping,healthy,healthcheck-status,"
                "download/extract failed,remote-image,image-id,layers",
            ),
            ("/container/layers/print", ".proplist=name,type,containers"),
        )
        for path, proplist in allowed:
            with self.subTest(path=path, proplist=proplist):
                connection = RouterOSBinaryConnection("router.example")
                fake = FakeSocket()
                connection._socket = fake  # noqa: SLF001 - inspect the exact read-only command words
                connection.execute(path, query=(proplist,))
                self.assertEqual(decode_words(fake.sent), [path.encode(), b"=" + proplist.encode(), b".tag=1"])

        rejected = (
            ("/system/resource/print", ()),
            ("/container/print", ()),
            ("/container/print", (".proplist=name,envlist",)),
            ("/container/print", (".proplist=name,remote-image", "?name=canary")),
            ("/container/print", (".proplist=name,remote-image,source",)),
            ("/container/layers/print", ()),
            ("/container/layers/print", (".proplist=name,type,source",)),
            ("/container/layers/print", (".proplist=name,type,containers", "?name=layer")),
            ("/system/resource/print", (".proplist=version,password",)),
        )
        for path, query in rejected:
            with self.subTest(path=path, query=query):
                connection = RouterOSBinaryConnection("router.example")
                fake = FakeSocket()
                connection._socket = fake  # noqa: SLF001 - rejected requests must send no bytes
                with self.assertRaisesRegex(ValueError, "path-specific allowlist"):
                    connection.execute(path, query=query)
                self.assertEqual(fake.sent, b"")

    def test_execute_rejects_commands_outside_the_read_only_allowlist(self) -> None:
        class FakeSocket:
            def __init__(self) -> None:
                self.sent = b""

            def sendall(self, payload: bytes) -> None:
                self.sent += payload

            def close(self) -> None:
                return None

        connection = RouterOSBinaryConnection("router.example")
        fake = FakeSocket()
        connection._socket = fake  # noqa: SLF001 - verify rejected commands are not written

        with self.assertRaisesRegex(ValueError, "read-only allowlist"):
            connection.execute("/system/reboot")

        self.assertEqual(fake.sent, b"")

    def test_listen_rejects_paths_outside_the_read_only_allowlist(self) -> None:
        class FakeSocket:
            def __init__(self) -> None:
                self.sent = b""

            def sendall(self, payload: bytes) -> None:
                self.sent += payload

            def close(self) -> None:
                return None

        connection = RouterOSBinaryConnection("router.example")
        fake = FakeSocket()
        connection._socket = fake  # noqa: SLF001 - verify rejected listens are not written

        with self.assertRaisesRegex(ValueError, "read-only allowlist"):
            next(connection.listen("/system"))

        self.assertEqual(fake.sent, b"")

    def test_insecure_tls_cannot_be_enabled(self) -> None:
        with self.assertRaisesRegex(RouterOSBinaryError, "certificate verification cannot be disabled"):
            RouterOSBinaryConnection("router.example", insecure_tls=True)

    def test_connection_uses_verified_tls_with_tls12_minimum(self) -> None:
        connection = RouterOSBinaryConnection("router.example")
        raw_socket = mock.Mock()
        wrapped_socket = mock.Mock()
        context = mock.Mock()
        context.wrap_socket.return_value = wrapped_socket
        done = SimpleNamespace(kind="done", attributes={})

        with (
            mock.patch("routeros_binary.socket.create_connection", return_value=raw_socket),
            mock.patch("routeros_binary.ssl.create_default_context", return_value=context) as create_context,
            mock.patch.object(connection, "_request", return_value=[done]),
        ):
            connection.connect("admin", "password")

        create_context.assert_called_once_with(cafile=None)
        self.assertEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)
        context.wrap_socket.assert_called_once_with(raw_socket, server_hostname="router.example")
        connection.close()

    def test_legacy_routeros_challenge_fails_closed_without_downgrade(self) -> None:
        connection = RouterOSBinaryConnection("router.example")
        raw_socket = mock.Mock()
        wrapped_socket = mock.Mock()
        context = mock.Mock()
        context.wrap_socket.return_value = wrapped_socket
        challenge = SimpleNamespace(kind="done", attributes={"ret": "00112233445566778899aabbccddeeff"})

        with (
            mock.patch("routeros_binary.socket.create_connection", return_value=raw_socket),
            mock.patch("routeros_binary.ssl.create_default_context", return_value=context),
            mock.patch.object(connection, "_request", return_value=[challenge]) as request,
        ):
            with self.assertRaisesRegex(RouterOSBinaryError, "unsupported legacy login challenge"):
                connection.connect("admin", "password")

        request.assert_called_once()
        wrapped_socket.close.assert_called_once()
        self.assertIsNone(connection._socket)  # noqa: SLF001 - verify fail-closed cleanup


if __name__ == "__main__":
    unittest.main()
