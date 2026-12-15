import copy
import datetime as dt
import importlib.util
import json
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("check_report", Path(__file__).with_name("check-report.py"))
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)


class ReleaseGateTests(unittest.TestCase):
    def setUp(self):
        self.today = dt.date(2026, 12, 13)
        self.report = {
            "SchemaVersion": 2,
            "Metadata": {"ImageID": "sha256:test-candidate", "OS": {"Family": "debian", "Name": "12.15"},
                         "ImageConfig": {"os": "linux", "architecture": "arm64", "config": {
                             "User": "10001:10001", "Entrypoint": ["/usr/local/bin/docker-entrypoint.sh"]}}},
            "Results": [{"Class": "os-pkgs", "Packages": [{"Name": "gzip"}], "Vulnerabilities": []},
                        {"Class": "lang-pkgs", "Type": "rustbinary", "Target": "usr/local/bin/vpn-portal",
                         "Packages": [{"Name": "axum"}, {"Name": "mikrotik-openvpn-portal"}]}],
        }
        self.finding = {"VulnerabilityID": "CVE-test", "PkgName": "gzip", "InstalledVersion": "1.12-1", "Severity": "HIGH"}
        self.exception = {"subject": "portal", "id": "CVE-test", "os": "debian", "os_version": "12.15",
                          "packages": {"gzip": "1.12-1"}, "status": "accepted_risk", "reason": "Reviewed CLI-only risk",
                          "reference": "https://example.org/advisory", "expires": "2027-01-12"}

    def evaluate(self, exceptions=None):
        return policy.evaluate("portal", self.report, exceptions or [], self.today, "sha256:test-candidate")

    def test_new_high_blocks_including_unfixed(self):
        self.report["Results"][0]["Vulnerabilities"].append(self.finding)
        self.assertFalse(self.evaluate()["passed"])

    def test_exception_is_exact_version_os_and_package(self):
        self.report["Results"][0]["Vulnerabilities"].append(self.finding)
        self.assertTrue(self.evaluate([self.exception])["passed"])
        for field, value in (("PkgName", "tar"), ("InstalledVersion", "1.12-2")):
            original = self.finding[field]
            self.finding[field] = value
            self.assertFalse(self.evaluate([self.exception])["passed"])
            self.finding[field] = original
        self.report["Metadata"]["OS"]["Name"] = "12.16"
        self.assertFalse(self.evaluate([self.exception])["passed"])

    def test_available_fix_cannot_hide_behind_risk_acceptance(self):
        self.finding["FixedVersion"] = "1.12-2"
        self.report["Results"][0]["Vulnerabilities"].append(self.finding)
        self.assertFalse(self.evaluate([self.exception])["passed"])

    def test_expired_exception_fails_even_without_findings(self):
        self.exception["expires"] = "2026-12-12"
        with self.assertRaisesRegex(ValueError, "Expired"):
            self.evaluate([self.exception])

    def test_unknown_exception_status_fails(self):
        self.exception["status"] = "typo"
        with self.assertRaisesRegex(ValueError, "Unknown exception"):
            self.evaluate([self.exception])

    def test_os_only_scan_is_not_a_complete_portal_gate(self):
        self.report["Results"].pop()
        with self.assertRaisesRegex(ValueError, "Rust binary"):
            self.evaluate()

    def test_unrelated_auditable_binary_does_not_cover_the_portal(self):
        self.report["Results"][1]["Target"] = "usr/local/bin/another-program"
        with self.assertRaisesRegex(ValueError, "Rust binary"):
            self.evaluate()

    def test_scanner_report_from_another_image_is_rejected(self):
        self.report["Metadata"]["ImageID"] = "sha256:other-candidate"
        with self.assertRaisesRegex(ValueError, "config digest"):
            self.evaluate()

    def test_changed_prerequisite_package_blocks(self):
        self.report["Results"][0]["Packages"].append({"Name": "perl-modules-5.36"})
        with self.assertRaisesRegex(ValueError, "prerequisites"):
            self.evaluate()

    def test_wrong_architecture_or_root_identity_blocks(self):
        self.report["Metadata"]["ImageConfig"]["architecture"] = "amd64"
        with self.assertRaisesRegex(ValueError, "ARM64"):
            self.evaluate()
        self.report["Metadata"]["ImageConfig"]["architecture"] = "arm64"
        self.report["Metadata"]["ImageConfig"]["config"]["User"] = "root"
        with self.assertRaisesRegex(ValueError, "identity"):
            self.evaluate()

    def test_source_package_assessment_requires_absent_development_packages(self):
        for package in ("dpkg-dev", "libdpkg-perl"):
            with self.subTest(package=package):
                original = copy.deepcopy(self.report)
                self.report["Results"][0]["Packages"].append({"Name": package})
                with self.assertRaisesRegex(ValueError, "prerequisites"):
                    self.evaluate()
                self.report = original

    def test_dpkg_source_assessment_is_exact_and_keeps_raw_high_visible(self):
        assessments = json.loads(Path(__file__).with_name("exceptions.json").read_text())
        assessment = next(item for item in assessments if item["id"] == "CVE-2026-91094")
        finding = {"VulnerabilityID": "CVE-2026-91094", "PkgName": "dpkg", "InstalledVersion": "1.21.23", "Severity": "HIGH"}
        self.report["Results"][0]["Packages"].append({"Name": "dpkg", "Version": "1.21.23"})
        self.report["Results"][0]["Vulnerabilities"].append(finding)
        result = self.evaluate([assessment])
        self.assertTrue(result["passed"])
        self.assertEqual(result["occurrences"], {"HIGH": 1})
        self.assertEqual(result["accepted"][0]["status"], "not_affected")
        for field, value in (("PkgName", "other-package"), ("InstalledVersion", "1.21.24"), ("VulnerabilityID", "CVE-unreviewed")):
            with self.subTest(field=field):
                original = finding[field]
                finding[field] = value
                self.assertFalse(self.evaluate([assessment])["passed"])
                finding[field] = original
        self.report["Metadata"]["OS"]["Name"] = "12.16"
        self.assertFalse(self.evaluate([assessment])["passed"])

    def test_medium_remains_visible_without_blocking(self):
        finding = copy.deepcopy(self.finding)
        finding["Severity"] = "MEDIUM"
        self.report["Results"][0]["Vulnerabilities"].append(finding)
        result = self.evaluate()
        self.assertTrue(result["passed"])
        self.assertEqual(result["occurrences"], {"MEDIUM": 1})


if __name__ == "__main__":
    unittest.main()
