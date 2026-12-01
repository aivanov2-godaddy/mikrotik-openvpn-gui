from __future__ import annotations

import contextlib
import io
import json
import os
from itertools import count
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from routeros_binary import RouterOSBinaryConnection, RouterOSReply, decode_words, encode_sentence
from scripts import collect_routeros_updater_inventory as inventory


class FakeConnection:
    def __init__(self, script_replies, scheduler_replies) -> None:
        self.script_replies = script_replies
        self.scheduler_replies = scheduler_replies
        self.calls: list[tuple[str, tuple[str, ...]]] = []
        self.closed = False

    def execute(self, path: str, *, query=()):
        self.calls.append((path, tuple(query)))
        if path == inventory.SCRIPT_PATH:
            return self.script_replies
        if path == inventory.SCHEDULER_PATH:
            return self.scheduler_replies
        raise AssertionError("unexpected RouterOS path")

    def connect(self, username: str, password: str) -> None:
        self.login = (username, password)

    def close(self) -> None:
        self.closed = True


_script_ids = count(1)


def _script(name: str, source: str, **extra: str) -> RouterOSReply:
    attributes = {".id": f"*{next(_script_ids):X}", "name": name, "source": source}
    attributes.update(extra)
    return RouterOSReply("re", attributes)


def _scheduler(name: str, event: str, disabled: str = "false", **extra: str) -> RouterOSReply:
    return RouterOSReply("re", {"name": name, "on-event": event, "disabled": disabled, **extra})


def _done() -> RouterOSReply:
    return RouterOSReply("done", {})


class CollectRouterOSUpdaterInventoryTests(unittest.TestCase):
    def test_real_binary_connection_collects_large_script_and_scheduler_rows(self) -> None:
        class FakeSocket:
            def __init__(self) -> None:
                self.response = b""

            def sendall(self, payload: bytes) -> None:
                words = decode_words(payload)
                path = words[0].decode()
                tag = next(word.decode().split("=", 1)[1] for word in words if word.startswith(b".tag="))
                if path == inventory.SCRIPT_PATH:
                    reply = encode_sentence(
                        [
                            b"!re",
                            f".tag={tag}".encode(),
                            b"=.id=*1",
                            b"=name=immutable-updater",
                            b"=source=" + inventory.TEMPLATE_PATH.read_bytes(),
                        ]
                    )
                elif path == inventory.SCHEDULER_PATH:
                    reply = encode_sentence(
                        [
                            b"!re",
                            f".tag={tag}".encode(),
                            b"=name=immutable-updater-schedule",
                            b"=on-event=immutable-updater",
                            b"=disabled=no",
                        ]
                    )
                else:
                    raise AssertionError(f"unexpected RouterOS path: {path}")
                self.response = reply + encode_sentence([b"!done", f".tag={tag}".encode()])

            def recv(self, size: int) -> bytes:
                chunk, self.response = self.response[:size], self.response[size:]
                return chunk

            def close(self) -> None:
                return None

        connection = RouterOSBinaryConnection("router.example")
        connection._socket = FakeSocket()  # noqa: SLF001 - exercise the collector through the Binary API parser
        reference = inventory.TEMPLATE_PATH.read_bytes()

        report = inventory.collect_inventory(connection, reference)

        self.assertEqual(report["script_count"], 1)
        self.assertEqual(report["exact_template_match_count"], 1)
        self.assertEqual(report["direct_scheduler_binding_count"], 1)
        self.assertNotIn("immutable-updater", json.dumps(report))
        self.assertNotIn(reference.decode(), json.dumps(report))

    def test_module_docstring_describes_the_actual_inventory_read_scope(self) -> None:
        docstring = inventory.__doc__ or ""

        self.assertIn("For every returned script", docstring)
        self.assertIn("for every returned scheduler", docstring)
        self.assertIn("compared with the reviewed local template", docstring)
        self.assertIn("omits raw source", docstring)
        self.assertIn("does not prove caller authorization", docstring)
        self.assertNotIn("Only the reviewed updater source", docstring)

    def test_reads_only_allowlisted_properties_and_redacts_private_values(self) -> None:
        reference = b":local updater \"reviewed\"\n"
        scripts = [
            _script("UPDATER-NAME-SENTINEL", reference.decode(), **{".id": "SCRIPT-ID-SENTINEL"}),
            _script("other-script", ':local password "SOURCE-SECRET-SENTINEL"\n'),
            _done(),
        ]
        schedulers = [
            _scheduler("SCHEDULER-NAME-SENTINEL", "UPDATER-NAME-SENTINEL"),
            _scheduler("inline", ':global token "EVENT-SECRET-SENTINEL"', "true"),
            _done(),
        ]
        connection = FakeConnection(scripts, schedulers)

        report = inventory.collect_inventory(connection, reference, collected_at="fixed")

        self.assertEqual(
            connection.calls,
            [
                (inventory.SCRIPT_PATH, (f".proplist={inventory.SCRIPT_PROPLIST}",)),
                (inventory.SCHEDULER_PATH, (f".proplist={inventory.SCHEDULER_PROPLIST}",)),
            ],
        )
        rendered = json.dumps(report)
        for secret in (
            "UPDATER-NAME-SENTINEL",
            "SCRIPT-ID-SENTINEL",
            "SOURCE-SECRET-SENTINEL",
            "SCHEDULER-NAME-SENTINEL",
            "EVENT-SECRET-SENTINEL",
        ):
            self.assertNotIn(secret, rendered)
        self.assertTrue(report["api_print_responses_complete"])
        self.assertEqual(report["script_count"], 2)
        self.assertEqual(report["exact_template_match_count"], 1)
        self.assertEqual(report["direct_scheduler_binding_count"], 1)
        self.assertEqual(report["script_id_candidate_scheduler_count"], 0)
        self.assertEqual(report["opaque_scheduler_count"], 1)
        self.assertEqual(report["schedulers"][0]["script_index"], 1)
        self.assertEqual(report["schedulers"][1]["target_kind"], "opaque")
        self.assertTrue(report["raw_script_source_written"] is False)
        self.assertTrue(report["raw_scheduler_event_written"] is False)
        self.assertTrue(report["credential_values_written"] is False)
        self.assertTrue(report["report_contains_source_fingerprints"])

    def test_routeros_extra_properties_are_ignored(self) -> None:
        connection = FakeConnection(
            [_script("copy", "safe\n", password="DO-NOT-REPORT"), _done()],
            [_scheduler("scheduler", "copy", comment="DO-NOT-REPORT"), _done()],
        )

        report = inventory.collect_inventory(connection, b"safe\n")

        self.assertNotIn("DO-NOT-REPORT", json.dumps(report))
        self.assertEqual(report["direct_scheduler_binding_count"], 1)

    def test_duplicate_script_names_make_scheduler_binding_opaque(self) -> None:
        connection = FakeConnection(
            [_script("duplicate", "one"), _script("duplicate", "two"), _done()],
            [_scheduler("scheduler", "duplicate"), _done()],
        )

        report = inventory.collect_inventory(connection, b"reviewed")

        self.assertEqual(report["ambiguous_script_name_count"], 1)
        self.assertEqual(report["opaque_scheduler_count"], 1)
        self.assertEqual(report["schedulers"][0]["target_kind"], "opaque")

    def test_script_run_by_internal_id_is_a_redacted_candidate(self) -> None:
        connection = FakeConnection(
            [_script("updater-private-name", "reviewed", **{".id": "*8"}), _done()],
            [_scheduler("scheduler-private-name", "/system/script/run *8"), _done()],
        )

        report = inventory.collect_inventory(connection, b"reviewed")

        self.assertEqual(report["direct_scheduler_binding_count"], 0)
        self.assertEqual(report["script_id_candidate_scheduler_count"], 1)
        self.assertEqual(report["opaque_scheduler_count"], 0)
        self.assertEqual(report["schedulers"][0]["target_kind"], "script_id_candidate")
        self.assertEqual(report["schedulers"][0]["script_index"], 1)
        self.assertIn("not confirmed bindings", report["scheduler_binding_scope"])
        for private_value in ("updater-private-name", "scheduler-private-name", "*8", "/system/script/run *8"):
            self.assertNotIn(private_value, json.dumps(report))

    def test_script_run_by_name_resolves_but_unknown_or_complex_targets_stay_opaque(self) -> None:
        connection = FakeConnection(
            [_script("named-updater", "reviewed", **{".id": "*8"}), _done()],
            [
                _scheduler("by-name", "/system script run named-updater use-script-permissions"),
                _scheduler("unknown-id", "/system/script/run *9"),
                _scheduler("complex", "/system/script/run *8; /system/reboot"),
                _done(),
            ],
        )

        report = inventory.collect_inventory(connection, b"reviewed")

        self.assertEqual(report["direct_scheduler_binding_count"], 1)
        self.assertEqual(report["script_id_candidate_scheduler_count"], 0)
        self.assertEqual(report["opaque_scheduler_count"], 2)
        self.assertEqual(report["schedulers"][0]["target_kind"], "listed_script")
        self.assertEqual(report["schedulers"][1]["target_kind"], "opaque")
        self.assertEqual(report["schedulers"][2]["target_kind"], "opaque")

    def test_duplicate_script_ids_are_not_resolved(self) -> None:
        connection = FakeConnection(
            [
                _script("one", "first", **{".id": "*8"}),
                _script("two", "second", **{".id": "*8"}),
                _done(),
            ],
            [_scheduler("scheduler", "/system/script/run *8"), _done()],
        )

        report = inventory.collect_inventory(connection, b"reviewed")

        self.assertEqual(report["ambiguous_script_id_count"], 1)
        self.assertEqual(report["script_id_candidate_scheduler_count"], 0)
        self.assertEqual(report["opaque_scheduler_count"], 1)
        self.assertEqual(report["schedulers"][0]["target_kind"], "opaque")

    def test_duplicate_id_shaped_names_remain_opaque_in_either_order(self) -> None:
        rows = [
            _script("*8", "PRIVATE-SOURCE-ONE", **{".id": "*8"}),
            _script("*8", "PRIVATE-SOURCE-TWO", **{".id": "*9"}),
        ]
        for scripts in (rows, list(reversed(rows))):
            with self.subTest(id_match_first=scripts[0].attributes[".id"] == "*8"):
                connection = FakeConnection(
                    [*scripts, _done()],
                    [_scheduler("PRIVATE-SCHEDULER", "/system script run *8"), _done()],
                )
                report = inventory.collect_inventory(connection, b"reviewed")
                self.assertEqual(report["ambiguous_script_name_count"], 1)
                self.assertEqual(report["script_id_candidate_scheduler_count"], 0)
                self.assertEqual(report["opaque_scheduler_count"], 1)
                self.assertEqual(report["schedulers"][0]["target_kind"], "opaque")
                self.assertNotIn("script_index", report["schedulers"][0])
                rendered = json.dumps(report)
                for private in ("PRIVATE-SOURCE-ONE", "PRIVATE-SOURCE-TWO", "PRIVATE-SCHEDULER", "*8", "*9"):
                    self.assertNotIn(private, rendered)

    def test_id_shaped_name_must_uniquely_match_the_id_candidate(self) -> None:
        for name_id, expected in (("*8", "script_id_candidate"), ("*9", "opaque")):
            with self.subTest(name_id=name_id):
                scripts = [_script("*8", "name", **{".id": name_id})]
                if name_id != "*8":
                    scripts.append(_script("other", "id", **{".id": "*8"}))
                connection = FakeConnection([*scripts, _done()], [_scheduler("scheduler", "/system/script/run *8"), _done()])
                result = inventory.collect_inventory(connection, b"reviewed")
                self.assertEqual(result["schedulers"][0]["target_kind"], expected)

    def test_script_inventory_requires_internal_id_for_safe_target_matching(self) -> None:
        connection = FakeConnection(
            [RouterOSReply("re", {"name": "missing-id", "source": "source"}), _done()],
            [_done()],
        )

        with self.assertRaises(ValueError):
            inventory.collect_inventory(connection, b"reviewed")

    def test_incomplete_or_malformed_routeros_responses_fail_closed(self) -> None:
        invalid_responses = [
            ([_script("copy", "source")], [_done()]),
            ([_script("copy", "source"), RouterOSReply("done", {}), _script("late", "source")], [_done()]),
            ([_script("copy", "source"), _done()], [_scheduler("schedule", "copy", "unknown"), _done()]),
            ([RouterOSReply("trap", {"message": "PRIVATE-ERROR-SENTINEL"})], [_done()]),
        ]
        for scripts, schedulers in invalid_responses:
            with self.subTest(scripts=scripts, schedulers=schedulers):
                with self.assertRaises(ValueError):
                    inventory.collect_inventory(FakeConnection(scripts, schedulers), b"reviewed")

    def test_bounds_on_record_counts_and_source_size(self) -> None:
        too_many_scripts = [_script(f"s{index}", "x") for index in range(inventory.MAX_SCRIPTS + 1)] + [_done()]
        with self.assertRaises(ValueError):
            inventory.collect_inventory(FakeConnection(too_many_scripts, [_done()]), b"reviewed")

        oversized_source = "x" * (inventory.MAX_SOURCE_BYTES + 1)
        with self.assertRaises(ValueError):
            inventory.collect_inventory(
                FakeConnection([_script("large", oversized_source), _done()], [_done()]), b"reviewed"
            )

    def test_report_writer_refuses_repository_paths(self) -> None:
        repository_report = inventory.TEMPLATE_PATH.resolve().parents[1] / "private-inventory.json"
        with self.assertRaises(ValueError):
            inventory._write_report(repository_report, {"collected": True})

    def test_report_writer_rejects_nonlocal_parent_before_resolving_path(self) -> None:
        with TemporaryDirectory() as directory:
            path = Path(directory) / "private-report.json"
            with (
                patch.object(inventory, "_is_local_filesystem", return_value=False),
                patch.object(Path, "resolve", side_effect=AssertionError("path must not be resolved")),
            ):
                with self.assertRaises(ValueError):
                    inventory._write_report(path, {"collected": True})

    def test_main_rejects_unsafe_output_before_constructing_router_connection(self) -> None:
        repository_report = inventory.TEMPLATE_PATH.resolve().parents[2] / "private-inventory.json"
        stdout = io.StringIO()
        environ = {
            "ROUTEROS_INVENTORY_HOST": "private-host.example",
            "ROUTEROS_INVENTORY_USERNAME": "private-user",
            "ROUTEROS_INVENTORY_PASSWORD": "PRIVATE-PASSWORD-SENTINEL",
        }
        with (
            patch.dict(os.environ, environ, clear=True),
            patch.object(inventory, "RouterOSBinaryConnection") as constructor,
            contextlib.redirect_stdout(stdout),
        ):
            exit_code = inventory.main(["--output", str(repository_report)])

        self.assertEqual(exit_code, 2)
        constructor.assert_not_called()
        self.assertEqual(json.loads(stdout.getvalue()), {"collected": False, "error": "ValueError"})

    def test_main_writes_private_report_and_closes_read_only_connection(self) -> None:
        reference = inventory.TEMPLATE_PATH.read_bytes()
        fake_connection = FakeConnection(
            [_script("private-name", reference.decode()), _done()],
            [_scheduler("private-scheduler", "private-name"), _done()],
        )
        with TemporaryDirectory() as directory:
            report_path = Path(directory) / "private-report.json"
            stdout = io.StringIO()
            environ = {
                "ROUTEROS_INVENTORY_HOST": "private-host.example",
                "ROUTEROS_INVENTORY_USERNAME": "private-user",
                "ROUTEROS_INVENTORY_PASSWORD": "PRIVATE-PASSWORD-SENTINEL",
            }
            with (
                patch.dict(os.environ, environ, clear=True),
                patch.object(inventory, "RouterOSBinaryConnection", return_value=fake_connection) as constructor,
                contextlib.redirect_stdout(stdout),
            ):
                exit_code = inventory.main(["--output", str(report_path)])

            report_text = report_path.read_text(encoding="utf-8")
            self.assertEqual(exit_code, 0)
            self.assertTrue(fake_connection.closed)
            self.assertEqual(fake_connection.login, ("private-user", "PRIVATE-PASSWORD-SENTINEL"))
            constructor.assert_called_once_with(
                "private-host.example", port=8729, ca_file=None, timeout=10
            )
            self.assertNotIn("private-host", report_text)
            self.assertNotIn("private-user", report_text)
            self.assertNotIn("PRIVATE-PASSWORD-SENTINEL", report_text)
            self.assertNotIn("private-name", report_text)
            self.assertNotIn("private-scheduler", report_text)
            self.assertNotIn("PRIVATE-PASSWORD-SENTINEL", stdout.getvalue())


if __name__ == "__main__":
    unittest.main()
