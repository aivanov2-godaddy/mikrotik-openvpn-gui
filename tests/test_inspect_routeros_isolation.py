from __future__ import annotations

from contextlib import redirect_stdout
from copy import deepcopy
from types import SimpleNamespace
import io
import json
import os
import unittest
from unittest.mock import patch

from routeros_binary import RouterOSBinaryConnection, RouterOSReply, decode_words, encode_sentence
from scripts import inspect_routeros_isolation as diagnostic


def fixture() -> dict[str, list[dict[str, str]]]:
    return {
        "container": [
            {".id": "*1", "name": "vpn-dashboard-canary", "interface": "veth-c", "root-dir": "disk/c/root",
             "layer-dir": "disk/c/layers", "mountlists": "c", "mount": ""},
            {".id": "*2", "name": "vpn-dashboard-production", "interface": "veth-p", "root-dir": "disk/p/root",
             "layer-dir": "disk/p/layers", "mountlists": "p", "mount": ""},
            {".id": "*3", "name": "other", "interface": "veth-o", "root-dir": "disk/o/root",
             "layer-dir": "disk/o/layers", "mountlists": "o", "mount": ""},
        ],
        "mounts": [
            {".id": "*4", "list": "c", "src": "disk/c/data", "dst": "/data", "mode": "rw", "disabled": "false"},
            {".id": "*5", "list": "p", "src": "disk/p/data", "dst": "/data", "mode": "rw", "disabled": "false"},
            {".id": "*6", "list": "o", "src": "disk/o/data", "dst": "/data", "mode": "ro", "disabled": "false"},
        ],
        "veth": [
            {".id": "*A", "name": "veth-c", "disabled": "false", "address": "10.1.1.2/24",
             "gateway": "10.1.1.1", "gateway6": "", "dhcp": "false", "dhcp-address": "",
             "mac-address": "02:00:00:00:00:01", "container-mac-address": "02:00:00:00:10:01"},
            {".id": "*B", "name": "veth-p", "disabled": "false", "address": "10.2.2.2/24",
             "gateway": "10.2.2.1", "gateway6": "", "dhcp": "false", "dhcp-address": "",
             "mac-address": "02:00:00:00:00:02", "container-mac-address": "02:00:00:00:10:02"},
            {".id": "*C", "name": "veth-o", "disabled": "false", "address": "10.3.3.2/24",
             "gateway": "10.3.3.1", "gateway6": "", "dhcp": "false", "dhcp-address": "",
             "mac-address": "02:00:00:00:00:03", "container-mac-address": "02:00:00:00:10:03"},
        ],
        "bridge_ports": [{".id": "*D", "interface": "veth-c", "bridge": "bridge-c", "disabled": "false"},
                         {".id": "*E", "interface": "veth-p", "bridge": "bridge-p", "disabled": "false"},
                         {".id": "*F", "interface": "veth-o", "bridge": "bridge-o", "disabled": "false"}],
        "filter_rules": [
            {".id": "*10", "chain": "forward", "action": "accept", "disabled": "false",
             "connection-state": "established,related", "src-address": "198.51.100.10/32"},
            {".id": "*11", "chain": "forward", "action": "accept", "disabled": "false",
             "in-interface-list": "LAN", "out-interface-list": "WAN", "dst-address": "203.0.113.10/32"},
        ],
    }


class FakeConnection:
    def __init__(self, before=None, after=None, *, version="7.25.2"):
        self.before = deepcopy(before if before is not None else fixture())
        self.after = deepcopy(after if after is not None else self.before)
        self.version = version
        self.calls = []
        self.counts = {}

    def execute(self, path, *, query):
        self.calls.append((path, query))
        if path == "/system/resource/print":
            return [RouterOSReply("re", {"version": self.version, ".tag": "1"}), RouterOSReply("done", {})]
        key = next(name for name, value in diagnostic.MENUS.items() if value[0] == path)
        index = self.counts.get(key, 0)
        self.counts[key] = index + 1
        data = self.before if index == 0 else self.after
        return [*(RouterOSReply("re", {**row, ".tag": "1"}) for row in deepcopy(data[key])), RouterOSReply("done", {})]


class IsolationObservationTests(unittest.TestCase):
    def test_disjoint_observation_is_not_isolation_approval(self):
        connection = FakeConnection()
        result = diagnostic.collect(connection)
        self.assertTrue(result["collected"])
        self.assertTrue(result["unknown_fields"])
        self.assertEqual(result["observed_drift"], [])
        for field in ("potential_lexical_overlap", "potential_other_container_overlap", "potential_shared_layer",
                      "potential_other_container_layer", "potential_shared_interface", "potential_other_container_interface",
                      "potential_shared_bridge", "potential_other_container_bridge"):
            self.assertFalse(result[field], field)
        for field in ("isolation_unverified", "visibility_unverified", "physical_path_identity_unverified",
                      "environment_values_unobserved", "environment_groups_unobserved", "network_policy_unobserved", "concurrent_changes_unexcluded",
                      "target_readiness_unverified", "duplicate_reply_fields_unverified"):
            self.assertTrue(result[field], field)
        self.assertTrue(result["forward_policy_projection_observed"])
        self.assertFalse(result["forward_policy_projection_drift"])
        self.assertFalse(result["potential_shared_veth_subnet"])
        self.assertFalse(result["potential_other_container_veth_subnet"])
        self.assertTrue(result["ipv6_neighbor_discovery_unassessed"])
        self.assertTrue(result["veth_addressing_unassessed"])
        self.assertLessEqual(len(json.dumps(result, separators=(",", ":")).encode()), diagnostic.MAX_REPORT_BYTES)
        expected = [("/system/resource/print", (".proplist=version",))]
        expected += [(path, (".proplist=" + ",".join(fields),)) for path, fields in diagnostic.MENUS.values()] * 2
        expected += [("/system/resource/print", (".proplist=version",))]
        self.assertEqual(connection.calls, expected)
        self.assertTrue(all(path.endswith("/print") for path, _ in connection.calls))
        self.assertTrue(all(path != "/container/envs/print" for path, _ in connection.calls))
        self.assertTrue(all("envlists" not in query[0] for _, query in connection.calls))

    def test_visible_production_and_other_overlaps_are_flagged(self):
        data = fixture()
        data["mounts"][1]["src"] = "disk/c/data/child"
        data["mounts"][2]["src"] = "/disk/c"
        data["container"][1]["layer-dir"] = "disk/c/layers"
        data["container"][2]["layer-dir"] = "disk/c/layers"
        data["container"][1]["interface"] = "veth-c"
        data["container"][2]["interface"] = "veth-c"
        result = diagnostic.collect(FakeConnection(data))
        self.assertTrue(result["collected"])
        for field in ("potential_lexical_overlap", "potential_other_container_overlap", "potential_shared_layer",
                      "potential_other_container_layer", "potential_shared_interface", "potential_other_container_interface",
                      "potential_shared_bridge", "potential_other_container_bridge"):
            self.assertTrue(result[field], field)
        self.assertTrue(result["isolation_unverified"])

    def test_same_id_dependency_change_is_reported_as_observed_drift(self):
        before, after = fixture(), fixture()
        after["mounts"][0]["src"] = "disk/changed"
        result = diagnostic.collect(FakeConnection(before, after))
        self.assertEqual(result["observed_drift"], ["mounts"])
        self.assertTrue(result["isolation_unverified"])

    def test_same_id_veth_address_and_gateway_drift_is_detected(self):
        before, after = fixture(), fixture()
        after["veth"][0]["address"] = "10.1.1.2/23"
        after["veth"][0]["gateway"] = "10.1.1.254"
        result = diagnostic.collect(FakeConnection(before, after))
        self.assertEqual(result["observed_drift"], ["veth"])
        self.assertTrue(result["ipv6_neighbor_discovery_unassessed"])
        self.assertTrue(result["veth_addressing_unassessed"])
        self.assertTrue(result["isolation_unverified"])

    def test_overlapping_veth_subnet_is_reported_without_claiming_isolation(self):
        data = fixture()
        data["veth"][1]["address"] = "10.1.1.3/24"
        result = diagnostic.collect(FakeConnection(data))
        self.assertTrue(result["potential_shared_veth_subnet"])
        self.assertFalse(result["potential_other_container_veth_subnet"])
        self.assertTrue(result["isolation_unverified"])
        encoded = json.dumps(result)
        self.assertNotIn("10.1.1", encoded)
        self.assertNotIn("02:00:00:00", encoded)

    def test_overlapping_ipv6_veth_prefix_is_reported(self):
        data = fixture()
        data["veth"][0]["address"] = "10.1.1.2/24,fd00:1::2/64"
        data["veth"][1]["address"] = "10.2.2.2/24,fd00:1::3/64"
        result = diagnostic.collect(FakeConnection(data))
        self.assertTrue(result["potential_shared_veth_subnet"])
        self.assertTrue(result["isolation_unverified"])

    def test_missing_veth_gateway_or_zero_mac_keeps_addressing_unassessed(self):
        for mutation in ("missing_gateway", "zero_mac"):
            with self.subTest(mutation=mutation):
                data = fixture()
                if mutation == "missing_gateway":
                    data["veth"][0].pop("gateway")
                else:
                    data["veth"][0]["container-mac-address"] = "00:00:00:00:00:00"
                result = diagnostic.collect(FakeConnection(data))
                self.assertTrue(result["veth_addressing_unassessed"])
                self.assertIsNone(result["potential_shared_veth_subnet"])
                self.assertTrue(result["isolation_unverified"])

    def test_dhcp_veth_without_a_readable_lease_remains_unassessed(self):
        data = fixture()
        data["veth"][0]["address"] = ""
        data["veth"][0]["dhcp"] = "true"
        result = diagnostic.collect(FakeConnection(data))
        self.assertTrue(result["collected"])
        self.assertTrue(result["veth_addressing_unassessed"])
        self.assertIsNone(result["potential_shared_veth_subnet"])
        self.assertTrue(result["isolation_unverified"])

    def test_filter_rule_changes_and_reordering_are_detected_without_reporting_rules(self):
        for mutation in ("action", "order"):
            with self.subTest(mutation=mutation):
                before, after = fixture(), fixture()
                if mutation == "action":
                    after["filter_rules"][1]["action"] = "drop"
                else:
                    after["filter_rules"].reverse()
                result = diagnostic.collect(FakeConnection(before, after))
                self.assertEqual(result["observed_drift"], ["filter_rules"])
                self.assertTrue(result["forward_policy_projection_observed"])
                self.assertTrue(result["forward_policy_projection_drift"])
                self.assertTrue(result["network_policy_unobserved"])
                self.assertTrue(result["isolation_unverified"])
                self.assertNotIn("LAN", json.dumps(result))
                self.assertNotIn("veth-c", json.dumps(result))
                self.assertNotIn("198.51.100.10", json.dumps(result))
                self.assertNotIn("203.0.113.10", json.dumps(result))

    def test_all_drift_categories_fit_the_fixed_output_bound(self):
        before, after = fixture(), fixture()
        for name in diagnostic.MENUS:
            after[name][0]['.id'] = '*FF'
        result = diagnostic.collect(FakeConnection(before, after))
        self.assertTrue(result['collected'])
        self.assertEqual(result['observed_drift'], list(diagnostic.MENUS))
        encoded = json.dumps(result, sort_keys=True, separators=(',', ':')).encode() + b'\n'
        self.assertLessEqual(len(encoded), diagnostic.MAX_REPORT_BYTES)

    def test_missing_direct_or_ambiguous_values_remain_unknown(self):
        for change in ("missing", "direct", "traversal", "disabled"):
            with self.subTest(change=change):
                data = fixture()
                if change == "missing":
                    data["container"][0].pop("mount")
                elif change == "direct":
                    data["container"][0]["mount"] = "unparsed-direct-mount"
                elif change == "traversal":
                    data["mounts"][0]["src"] = "disk/c/../private"
                elif change == "disabled":
                    data["mounts"][0]["disabled"] = "unknown"
                result = diagnostic.collect(FakeConnection(data))
                self.assertTrue(result["collected"])
                self.assertTrue(result["unknown_fields"])
                if change in {"missing", "direct"}:
                    self.assertTrue(result["direct_mounts_unassessed"])
                self.assertTrue(result["visibility_unverified"])

    def test_invalid_or_duplicate_records_are_redacted_failures(self):
        for change in ("duplicate", "missing_id", "unexpected", "invalid_text", "oversized"):
            with self.subTest(change=change):
                data = fixture()
                if change == "duplicate":
                    data["mounts"].append(deepcopy(data["mounts"][0]))
                elif change == "missing_id":
                    data["mounts"][0].pop(".id")
                elif change == "unexpected":
                    data["mounts"][0]["value"] = "PRIVATE_SECRET_SENTINEL"
                elif change == "invalid_text":
                    data["mounts"][0]["src"] = "bad\ufffdPRIVATE_SECRET_SENTINEL"
                else:
                    data["mounts"] = [{**data["mounts"][0], ".id": f"*{index + 100:X}"} for index in range(1025)]
                result = diagnostic.collect(FakeConnection(data))
                self.assertFalse(result["collected"])
                self.assertEqual(result["failure_category"], "collection_unavailable_or_ambiguous")
                self.assertTrue(result["unknown_fields"])
                self.assertIsNone(result["potential_lexical_overlap"])
                self.assertNotIn("PRIVATE_SECRET_SENTINEL", json.dumps(result))

    def test_unsupported_version_and_incomplete_reply_fail_closed(self):
        result = diagnostic.collect(FakeConnection(version="7.25.20"))
        self.assertFalse(result["collected"])
        connection = FakeConnection()
        connection.execute = lambda *args, **kwargs: [RouterOSReply("re", {"version": "7.25.2"})]
        self.assertFalse(diagnostic.collect(connection)["collected"])

    def test_each_read_failure_reports_only_its_fixed_stage(self):
        for fail_index, expected in enumerate(diagnostic.READ_STAGES):
            with self.subTest(stage=expected):
                connection = FakeConnection()
                original = connection.execute
                count = 0
                def execute(path, *, query):
                    nonlocal count
                    current, count = count, count + 1
                    if current == fail_index:
                        raise RuntimeError("PRIVATE_SECRET_SENTINEL PRIVATE_PATH_SENTINEL")
                    return original(path, query=query)
                connection.execute = execute
                result = diagnostic.collect(connection)
                self.assertFalse(result["collected"])
                self.assertEqual(result["failure_stage"], expected)
                self.assertTrue(result["unknown_fields"])
                self.assertTrue(result["isolation_unverified"])
                self.assertIsNone(result["observed_drift"])
                self.assertIsNone(result["potential_lexical_overlap"])
                encoded = json.dumps(result, separators=(",", ":"))
                self.assertNotIn("PRIVATE_", encoded)
                self.assertLessEqual(len(encoded.encode()) + 1, diagnostic.MAX_REPORT_BYTES)

    def test_analysis_failure_is_redacted_and_fail_closed(self):
        data = fixture()
        data["container"][0]["name"] = "PRIVATE_SECRET_SENTINEL"
        result = diagnostic.collect(FakeConnection(data))
        self.assertFalse(result["collected"])
        self.assertEqual(result["failure_stage"], "analysis")
        self.assertIsNone(result["observed_drift"])
        self.assertNotIn("PRIVATE_", json.dumps(result))

    def test_resource_failure_reasons_are_fixed_and_redacted(self):
        cases = {
            "request_failed": RuntimeError("PRIVATE_SECRET_SENTINEL"),
            "reply_shape": [RouterOSReply("re", {"version": "PRIVATE_SECRET_SENTINEL"})],
            "missing_requested_field": [RouterOSReply("re", {"unexpected": "PRIVATE_SECRET_SENTINEL"}), RouterOSReply("done", {})],
            "unexpected_field": [RouterOSReply("re", {"version": "7.25.2", "unexpected": "PRIVATE_SECRET_SENTINEL"}), RouterOSReply("done", {})],
            "invalid_field_type": [RouterOSReply("re", {"version": None}), RouterOSReply("done", {})],
            "unsupported_version": [RouterOSReply("re", {"version": "PRIVATE_SECRET_SENTINEL"}), RouterOSReply("done", {})],
        }
        for expected, response in cases.items():
            with self.subTest(reason=expected):
                connection = FakeConnection()
                def execute(path, *, query):
                    if isinstance(response, Exception):
                        raise response
                    return response
                connection.execute = execute
                result = diagnostic.collect(connection)
                self.assertFalse(result["collected"])
                self.assertEqual(result["failure_stage"], "initial_version")
                self.assertEqual(result["failure_reason"], expected)
                self.assertTrue(result["isolation_unverified"])
                self.assertIsNone(result["observed_drift"])
                encoded = json.dumps(result, separators=(",", ":"))
                self.assertNotIn("PRIVATE_", encoded)
                self.assertLessEqual(len(encoded.encode()) + 1, diagnostic.MAX_REPORT_BYTES)

    def test_stripped_or_unknown_extra_field_signal_fails_closed_for_all_replies(self):
        for fail_index, expected in enumerate(diagnostic.READ_STAGES):
            for terminal in (False, True):
                for signal in (True, None, "false"):
                    with self.subTest(stage=expected, terminal=terminal, signal=signal):
                        connection = FakeConnection()
                        original = connection.execute
                        count = 0
                        def execute(path, *, query):
                            nonlocal count
                            current, count = count, count + 1
                            replies = original(path, query=query)
                            if current == fail_index:
                                index = -1 if terminal else 0
                                old = replies[index]
                                replies[index] = SimpleNamespace(kind=old.kind, attributes=old.attributes,
                                                                 dead=old.dead, extra_fields_observed=signal)
                            return replies
                        connection.execute = execute
                        result = diagnostic.collect(connection)
                        self.assertFalse(result["collected"])
                        self.assertEqual(result["failure_stage"], expected)
                        self.assertIsNone(result["observed_drift"])
                        self.assertTrue(result["isolation_unverified"])

    def test_real_wire_strips_unsolicited_resource_field_and_fails_closed(self):
        class FakeSocket:
            def __init__(self):
                self.sent = b""
                self.response = (encode_sentence(["!re", ".tag=1", "=version=7.25.2",
                                                  "=private=PRIVATE_SECRET_SENTINEL"])
                                 + encode_sentence(["!done", ".tag=1"]))
            def sendall(self, value): self.sent += value
            def recv(self, size):
                value, self.response = self.response[:size], self.response[size:]
                return value
            def close(self): pass
        connection = RouterOSBinaryConnection("synthetic")
        fake = FakeSocket()
        connection._socket = fake
        result = diagnostic.collect(connection)
        self.assertFalse(result["collected"])
        self.assertEqual(result["failure_stage"], "initial_version")
        self.assertEqual(result["failure_reason"], "extra_fields_observed")
        self.assertNotIn("PRIVATE_SECRET_SENTINEL", json.dumps(result))
        self.assertEqual(decode_words(fake.sent), [b"/system/resource/print", b"=.proplist=version", b".tag=1"])

    def test_missing_extra_field_signal_is_not_treated_as_clean(self):
        connection = FakeConnection()
        connection.execute = lambda *args, **kwargs: [
            SimpleNamespace(kind="re", attributes={"version": "7.25.2"}, dead=False),
            RouterOSReply("done", {}),
        ]
        result = diagnostic.collect(connection)
        self.assertFalse(result["collected"])
        self.assertEqual(result["failure_reason"], "projection_status_unverified")
        self.assertTrue(result["visibility_unverified"])

    def test_version_change_during_observation_does_not_report_success(self):
        connection = FakeConnection()
        original = connection.execute
        versions = iter(("7.25.2", "7.25.3"))
        def execute(path, *, query):
            if path == "/system/resource/print":
                return [RouterOSReply("re", {"version": next(versions)}), RouterOSReply("done", {})]
            return original(path, query=query)
        connection.execute = execute
        result = diagnostic.collect(connection)
        self.assertFalse(result["collected"])
        self.assertTrue(result["unknown_fields"])
        self.assertIsNone(result["observed_drift"])

    def test_main_redacts_connection_and_close_errors(self):
        for failure in ("connect", "close"):
            with self.subTest(failure=failure):
                class Broken:
                    def __init__(self, *args, **kwargs): pass
                    def connect(self, *args):
                        if failure == "connect":
                            raise RuntimeError("PRIVATE_SECRET_SENTINEL")
                    def execute(self, *args, **kwargs): raise RuntimeError("PRIVATE_PATH_SENTINEL")
                    def close(self):
                        if failure == "close":
                            raise RuntimeError("PRIVATE_PATH_SENTINEL")
                output = io.StringIO()
                env = {"ROUTEROS_INVENTORY_HOST": "synthetic", "ROUTEROS_INVENTORY_USERNAME": "synthetic",
                       "ROUTEROS_INVENTORY_PASSWORD": "PRIVATE_SECRET_SENTINEL"}
                with patch.dict(os.environ, env, clear=True), patch.object(diagnostic, "RouterOSBinaryConnection", Broken), \
                     redirect_stdout(output):
                    self.assertEqual(diagnostic.main(), 2)
                self.assertNotIn("PRIVATE_", output.getvalue())
                self.assertLessEqual(len(output.getvalue().encode()), diagnostic.MAX_REPORT_BYTES)

    def test_each_projection_crosses_the_real_binary_send_boundary(self):
        class FakeSocket:
            def __init__(self): self.sent = b""
            def sendall(self, value): self.sent += value
            def recv(self, _size): return encode_sentence(["!done", ".tag=1"])
            def close(self): pass
        for path, fields in diagnostic.MENUS.values():
            with self.subTest(path=path):
                connection = RouterOSBinaryConnection("synthetic")
                fake = FakeSocket()
                connection._socket = fake
                proplist = ".proplist=" + ",".join(fields)
                connection.execute(path, query=(proplist,))
                self.assertEqual(decode_words(fake.sent), [path.encode(), b"=" + proplist.encode(), b".tag=1"])
                self.assertNotIn(b"envlists", fake.sent)

    def test_binary_allowlist_requires_proplist_and_rejects_env_values_and_writes(self):
        class FakeSocket:
            def __init__(self): self.sent = b""
            def sendall(self, value): self.sent += value
        for path, query in (("/container/envs/print", ()),
                            ("/container/envs/print", (".proplist=.id,list,disabled",)),
                            ("/container/print", (".proplist=.id,envlists",)),
                            ("/ip/firewall/filter/print", (".proplist=.id,password",)),
                            ("/container/mounts/set", (".proplist=.id",))):
            with self.subTest(path=path, query=query):
                connection = RouterOSBinaryConnection("synthetic")
                fake = FakeSocket()
                connection._socket = fake
                with self.assertRaises(ValueError):
                    connection.execute(path, query=query)
                self.assertEqual(fake.sent, b"")


if __name__ == "__main__":
    unittest.main()
