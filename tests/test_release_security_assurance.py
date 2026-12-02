from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit
from unittest.mock import Mock
import unittest

from scripts.release_security_assurance import (
    ASVS_MATRIX_SHA256,
    SecurityAssuranceError,
    load_security_assurance_comments,
    verify_promotion_security_assurance,
    verify_security_assurance_comments,
)


NOW = datetime(2026, 11, 12, 12, 0, tzinfo=timezone.utc)
CANDIDATE_DIGEST = "sha256:" + "c" * 64
OTHER_DIGEST = "sha256:" + "d" * 64
REVIEW_MARKER = "<!-- vpn-gui-external-asvs-review:v2 -->"
OWNER_MARKER = "<!-- vpn-gui-owner-risk-decision:v2 -->"


def assurance_comments(
    *,
    digest: str = CANDIDATE_DIGEST,
    review_created: datetime | None = None,
    review_expiry: datetime | None = None,
    requirement_count: int = 43,
    findings: list[dict[str, str]] | None = None,
    accepted_findings: list[str] | None = None,
    reviewer_login: str = "independent-reviewer",
    reviewer_association: str = "NONE",
) -> list[dict[str, object]]:
    reviewed = review_created or (NOW - timedelta(minutes=2))
    expiry = review_expiry or (reviewed + timedelta(days=30))
    findings = findings if findings is not None else [{"id": "V8.3.2", "severity": "moderate"}]
    accepted_findings = accepted_findings if accepted_findings is not None else [item["id"] for item in findings]
    review = {
        "schema": "vpn-gui-external-asvs-review-v2",
        "candidate_digest": digest,
        "asvs_version": "5.0",
        "scope": "mikrotik-openvpn-gui-single-router",
        "review_status": "complete",
        "independent": True,
        "reviewed_requirement_count": requirement_count,
        "assurance_matrix_sha256": ASVS_MATRIX_SHA256,
        "reviewed_at": reviewed.isoformat(),
        "expires_at": expiry.isoformat(),
        "report_sha256": "sha256:" + "a" * 64,
        "report_reference": "https://review.example.test/reports/candidate-review.pdf",
        "unresolved_findings": findings,
    }
    owner_created = NOW - timedelta(minutes=1)
    owner = {
        "schema": "vpn-gui-owner-risk-decision-v2",
        "candidate_digest": digest,
        "decision": "accept",
        "decided_at": owner_created.isoformat(),
        "rationale": "Accepted the remaining documented moderate finding with the stated monitoring and remediation controls.",
        "assurance_matrix_sha256": ASVS_MATRIX_SHA256,
        "accepted_finding_ids": accepted_findings,
    }
    return [
        {
            "id": 1,
            "body": REVIEW_MARKER + "\n" + json.dumps(review),
            "body_length": len(REVIEW_MARKER + "\n" + json.dumps(review)),
            "created_at": reviewed.isoformat(),
            "updated_at": reviewed.isoformat(),
            "author_association": reviewer_association,
            "user": {"login": reviewer_login, "type": "User"},
        },
        {
            "id": 2,
            "body": OWNER_MARKER + "\n" + json.dumps(owner),
            "body_length": len(OWNER_MARKER + "\n" + json.dumps(owner)),
            "created_at": owner_created.isoformat(),
            "updated_at": owner_created.isoformat(),
            "author_association": "OWNER",
            "user": {"login": "aivanov2-godaddy", "type": "User"},
        },
    ]


def projected_comments(count: int) -> list[dict[str, object]]:
    return [
        {"id": index + 1, "created_at": NOW.isoformat(), "updated_at": NOW.isoformat(),
         "body_type": "string"}
        for index in range(count)
    ]


def project_assurance(row: dict[str, object], assurance: dict[str, object]) -> dict[str, object]:
    return {**assurance, "id": row["id"], "body_type": "string"}


def fake_github(rows: list[dict[str, object]]):
    def run(arguments, **_kwargs):
        endpoint = arguments[2]
        if "/comments?" not in endpoint:
            return SimpleNamespace(returncode=0, stdout=json.dumps(len(rows)))
        page = int(parse_qs(urlsplit(endpoint).query)["page"][0])
        return SimpleNamespace(returncode=0, stdout=json.dumps(rows[(page - 1) * 100:page * 100]))
    return Mock(side_effect=run)


class SecurityAssurancePaginationTests(unittest.TestCase):
    def test_scans_all_pages_and_finds_later_candidate_records(self) -> None:
        rows = projected_comments(255)
        review, owner = assurance_comments()
        rows[101] = project_assurance(rows[101], review)
        rows[254] = project_assurance(rows[254], owner)
        runner = fake_github(rows)
        comments = load_security_assurance_comments(runner=runner)
        self.assertEqual(len(comments), 2)
        self.assertEqual(verify_security_assurance_comments(
            comments, candidate_digest=CANDIDATE_DIGEST, now=NOW)["candidate_digest"], CANDIDATE_DIGEST)
        endpoints = [call.args[0][2] for call in runner.call_args_list]
        self.assertEqual(sum("page=3" in endpoint for endpoint in endpoints), 2)

    def test_later_duplicate_review_is_not_silently_ignored(self) -> None:
        rows = projected_comments(201)
        review, owner = assurance_comments()
        rows[0] = project_assurance(rows[0], review)
        rows[99] = project_assurance(rows[99], owner)
        rows[200] = project_assurance(rows[200], review)
        comments = load_security_assurance_comments(runner=fake_github(rows))
        with self.assertRaisesRegex(SecurityAssuranceError, "exactly one current"):
            verify_security_assurance_comments(comments, candidate_digest=CANDIDATE_DIGEST, now=NOW)

    def test_rejects_short_page_and_duplicate_ids(self) -> None:
        for duplicate in (False, True):
            with self.subTest(duplicate=duplicate):
                rows = projected_comments(101)
                base = fake_github(rows)
                def run(arguments, **kwargs):
                    result = base(arguments, **kwargs)
                    if "page=2" in arguments[2]:
                        result.stdout = json.dumps([rows[0]] if duplicate else [])
                    return result
                with self.assertRaises(SecurityAssuranceError):
                    load_security_assurance_comments(runner=run)

    def test_rejects_hidden_next_page_when_count_is_exactly_full(self) -> None:
        rows = projected_comments(101)
        runner = fake_github(rows)
        def run(arguments, **kwargs):
            if "/comments?" not in arguments[2]:
                return SimpleNamespace(returncode=0, stdout="100")
            return runner(arguments, **kwargs)
        with self.assertRaisesRegex(SecurityAssuranceError, "pagination is inconsistent"):
            load_security_assurance_comments(runner=run)

    def test_rejects_same_count_edit_between_scans(self) -> None:
        rows = projected_comments(101)
        runner = fake_github(rows)
        calls = 0
        def run(arguments, **kwargs):
            nonlocal calls
            if "page=1" in arguments[2]:
                calls += 1
                if calls == 2:
                    rows[0]["updated_at"] = (NOW + timedelta(seconds=1)).isoformat()
            return runner(arguments, **kwargs)
        with self.assertRaisesRegex(SecurityAssuranceError, "changed during"):
            load_security_assurance_comments(runner=run)

    def test_rejects_count_change_and_scan_limit(self) -> None:
        rows = projected_comments(2)
        runner = fake_github(rows)
        counts = 0
        def run(arguments, **kwargs):
            nonlocal counts
            if "/comments?" not in arguments[2]:
                counts += 1
                if counts == 2:
                    return SimpleNamespace(returncode=0, stdout="3")
            return runner(arguments, **kwargs)
        with self.assertRaisesRegex(SecurityAssuranceError, "changed during"):
            load_security_assurance_comments(runner=run)
        with self.assertRaisesRegex(SecurityAssuranceError, "scan limit"):
            load_security_assurance_comments(runner=fake_github(projected_comments(1001)))

    def test_rejects_api_failure_invalid_json_and_missing_body(self) -> None:
        for result in (SimpleNamespace(returncode=1, stdout="private sentinel"),
                       SimpleNamespace(returncode=0, stdout="not JSON")):
            with self.subTest(result=result.stdout):
                with self.assertRaises(SecurityAssuranceError) as caught:
                    load_security_assurance_comments(runner=Mock(return_value=result))
                self.assertNotIn("private sentinel", str(caught.exception))
        rows = projected_comments(1)
        rows[0]["body_type"] = "null"
        with self.assertRaisesRegex(SecurityAssuranceError, "body is unavailable"):
            load_security_assurance_comments(runner=fake_github(rows))


class SecurityAssuranceTests(unittest.TestCase):
    def test_pinned_matrix_digest_matches_the_published_table(self) -> None:
        document = (Path(__file__).resolve().parents[1] / "docs" / "SECURITY_ASSURANCE.md").read_text(
            encoding="utf-8"
        )
        header = "| ASVS 5.0.0 control | Status | Scoped finding and evidence |"
        lines = document.splitlines()
        self.assertEqual(lines.count(header), 1)
        start = lines.index(header)
        table = []
        for line in lines[start:]:
            if not line.startswith("|"):
                break
            table.append(line)
        digest = "sha256:" + hashlib.sha256("\n".join(table).encode("utf-8")).hexdigest()
        self.assertEqual(digest, ASVS_MATRIX_SHA256)

    def test_published_review_and_owner_templates_bind_the_pinned_matrix(self) -> None:
        document = (Path(__file__).resolve().parents[1] / "docs" / "SECURITY_PROMOTION_EVIDENCE.md").read_text(
            encoding="utf-8"
        )
        for marker in (REVIEW_MARKER, OWNER_MARKER):
            encoded = document.split(marker, 1)[1].split("```", 1)[0].strip()
            record = json.loads(encoded)
            self.assertEqual(record["assurance_matrix_sha256"], ASVS_MATRIX_SHA256)

    def test_candidate_bound_complete_review_and_owner_decision_pass(self) -> None:
        result = verify_security_assurance_comments(
            assurance_comments(), candidate_digest=CANDIDATE_DIGEST, now=NOW
        )
        self.assertEqual(result["candidate_digest"], CANDIDATE_DIGEST)
        self.assertEqual(result["assurance_matrix_sha256"], ASVS_MATRIX_SHA256)
        self.assertEqual(result["reviewer_login"], "independent-reviewer")
        self.assertEqual(result["risk_owner_login"], "aivanov2-godaddy")
        self.assertEqual(result["unresolved_finding_ids"], ["V8.3.2"])

    def test_missing_external_review_fails_closed(self) -> None:
        comments = assurance_comments()[1:]
        with self.assertRaisesRegex(SecurityAssuranceError, "exactly one current"):
            verify_security_assurance_comments(comments, candidate_digest=CANDIDATE_DIGEST, now=NOW)

    def test_review_for_a_different_digest_is_stale_for_this_candidate(self) -> None:
        with self.assertRaisesRegex(SecurityAssuranceError, "exactly one current"):
            verify_security_assurance_comments(
                assurance_comments(digest=OTHER_DIGEST), candidate_digest=CANDIDATE_DIGEST, now=NOW
            )

    def test_expired_review_fails_closed(self) -> None:
        comments = assurance_comments(review_expiry=NOW - timedelta(seconds=1))
        with self.assertRaisesRegex(SecurityAssuranceError, "expired"):
            verify_security_assurance_comments(comments, candidate_digest=CANDIDATE_DIGEST, now=NOW)

    def test_review_with_incomplete_requirement_coverage_fails_closed(self) -> None:
        comments = assurance_comments(requirement_count=42)
        with self.assertRaisesRegex(SecurityAssuranceError, "incomplete"):
            verify_security_assurance_comments(comments, candidate_digest=CANDIDATE_DIGEST, now=NOW)

    def test_external_review_must_bind_the_current_matrix_digest(self) -> None:
        comments = assurance_comments()
        record = json.loads(comments[0]["body"].split(REVIEW_MARKER, 1)[1])
        record["assurance_matrix_sha256"] = "sha256:" + "e" * 64
        comments[0]["body"] = REVIEW_MARKER + "\n" + json.dumps(record)
        comments[0]["body_length"] = len(comments[0]["body"])
        with self.assertRaisesRegex(SecurityAssuranceError, "different assurance matrix"):
            verify_security_assurance_comments(comments, candidate_digest=CANDIDATE_DIGEST, now=NOW)

    def test_external_review_without_matrix_digest_fails_closed(self) -> None:
        comments = assurance_comments()
        record = json.loads(comments[0]["body"].split(REVIEW_MARKER, 1)[1])
        del record["assurance_matrix_sha256"]
        comments[0]["body"] = REVIEW_MARKER + "\n" + json.dumps(record)
        comments[0]["body_length"] = len(comments[0]["body"])
        with self.assertRaisesRegex(SecurityAssuranceError, "incomplete or has unknown fields"):
            verify_security_assurance_comments(comments, candidate_digest=CANDIDATE_DIGEST, now=NOW)

    def test_owner_decision_must_bind_the_current_matrix_digest(self) -> None:
        comments = assurance_comments()
        record = json.loads(comments[1]["body"].split(OWNER_MARKER, 1)[1])
        record["assurance_matrix_sha256"] = "sha256:" + "e" * 64
        comments[1]["body"] = OWNER_MARKER + "\n" + json.dumps(record)
        comments[1]["body_length"] = len(comments[1]["body"])
        with self.assertRaisesRegex(SecurityAssuranceError, "different assurance matrix"):
            verify_security_assurance_comments(comments, candidate_digest=CANDIDATE_DIGEST, now=NOW)

    def test_owner_decision_without_matrix_digest_fails_closed(self) -> None:
        comments = assurance_comments()
        record = json.loads(comments[1]["body"].split(OWNER_MARKER, 1)[1])
        del record["assurance_matrix_sha256"]
        comments[1]["body"] = OWNER_MARKER + "\n" + json.dumps(record)
        comments[1]["body_length"] = len(comments[1]["body"])
        with self.assertRaisesRegex(SecurityAssuranceError, "incomplete or has unknown fields"):
            verify_security_assurance_comments(comments, candidate_digest=CANDIDATE_DIGEST, now=NOW)

    def test_malformed_matrix_digests_fail_closed_without_exposing_values(self) -> None:
        invalid_values = (None, True, 43, [], {}, "private-sentinel", ASVS_MATRIX_SHA256.upper())
        for index, marker in ((0, REVIEW_MARKER), (1, OWNER_MARKER)):
            for value in invalid_values:
                with self.subTest(record=index, value=value):
                    comments = assurance_comments()
                    record = json.loads(comments[index]["body"].split(marker, 1)[1])
                    record["assurance_matrix_sha256"] = value
                    comments[index]["body"] = marker + "\n" + json.dumps(record)
                    comments[index]["body_length"] = len(comments[index]["body"])
                    with self.assertRaisesRegex(SecurityAssuranceError, "matrix hash is invalid") as caught:
                        verify_security_assurance_comments(comments, candidate_digest=CANDIDATE_DIGEST, now=NOW)
                    self.assertNotIn("private-sentinel", str(caught.exception))

    def test_legacy_records_cannot_supply_matrix_bound_assurance(self) -> None:
        for index in (0, 1):
            with self.subTest(record=index):
                comments = assurance_comments()
                comments[index]["body"] = comments[index]["body"].replace(":v2 -->", ":v1 -->").replace(
                    '-v2"', '-v1"'
                )
                comments[index]["body_length"] = len(comments[index]["body"])
                with self.assertRaisesRegex(SecurityAssuranceError, "exactly one current"):
                    verify_security_assurance_comments(comments, candidate_digest=CANDIDATE_DIGEST, now=NOW)

    def test_unresolved_critical_or_high_finding_blocks_promotion(self) -> None:
        for severity in ("critical", "high"):
            with self.subTest(severity=severity):
                comments = assurance_comments(findings=[{"id": "V8.3.2", "severity": severity}])
                with self.assertRaisesRegex(SecurityAssuranceError, "block promotion"):
                    verify_security_assurance_comments(comments, candidate_digest=CANDIDATE_DIGEST, now=NOW)

    def test_owner_must_accept_exactly_the_unresolved_finding_ids(self) -> None:
        comments = assurance_comments(accepted_findings=[])
        with self.assertRaisesRegex(SecurityAssuranceError, "does not cover"):
            verify_security_assurance_comments(comments, candidate_digest=CANDIDATE_DIGEST, now=NOW)

    def test_reviewer_must_be_an_external_user(self) -> None:
        cases = (("aivanov2-godaddy", "NONE"), ("reviewer", "MEMBER"))
        for login, association in cases:
            with self.subTest(login=login, association=association):
                comments = assurance_comments(reviewer_login=login, reviewer_association=association)
                with self.assertRaisesRegex(SecurityAssuranceError, "external GitHub user"):
                    verify_security_assurance_comments(comments, candidate_digest=CANDIDATE_DIGEST, now=NOW)

    def test_edited_comment_fails_closed(self) -> None:
        comments = assurance_comments()
        comments[0]["updated_at"] = (NOW - timedelta(minutes=1)).isoformat()
        with self.assertRaisesRegex(SecurityAssuranceError, "must not be edited"):
            verify_security_assurance_comments(comments, candidate_digest=CANDIDATE_DIGEST, now=NOW)

    def test_invalid_remote_comment_length_fails_closed(self) -> None:
        comments = assurance_comments()
        comments[0]["body_length"] = "unbounded"
        with self.assertRaisesRegex(SecurityAssuranceError, "size limit"):
            verify_security_assurance_comments(comments, candidate_digest=CANDIDATE_DIGEST, now=NOW)

    def test_ambiguous_duplicate_review_fails_closed(self) -> None:
        comments = assurance_comments()
        comments.append(deepcopy(comments[0]))
        with self.assertRaisesRegex(SecurityAssuranceError, "exactly one current"):
            verify_security_assurance_comments(comments, candidate_digest=CANDIDATE_DIGEST, now=NOW)

    def test_owner_decision_must_be_candidate_bound(self) -> None:
        comments = assurance_comments()
        owner_record = json.loads(comments[1]["body"].split(OWNER_MARKER, 1)[1])
        owner_record["candidate_digest"] = OTHER_DIGEST
        comments[1]["body"] = OWNER_MARKER + "\n" + json.dumps(owner_record)
        with self.assertRaisesRegex(SecurityAssuranceError, "exactly one current"):
            verify_security_assurance_comments(comments, candidate_digest=CANDIDATE_DIGEST, now=NOW)

    def test_private_report_bytes_must_match_the_public_review_hash(self) -> None:
        report_bytes = b"candidate-bound external report fixture"
        expected_hash = "sha256:" + hashlib.sha256(report_bytes).hexdigest()
        comments = assurance_comments()
        review_record = json.loads(comments[0]["body"].split(REVIEW_MARKER, 1)[1])
        review_record["report_sha256"] = expected_hash
        comments[0]["body"] = REVIEW_MARKER + "\n" + json.dumps(review_record)
        comments[0]["body_length"] = len(comments[0]["body"])

        with tempfile.TemporaryDirectory() as directory:
            report_path = Path(directory) / "private-report.pdf"
            report_path.write_bytes(report_bytes)
            result = verify_promotion_security_assurance(
                CANDIDATE_DIGEST,
                now=NOW,
                report_path=str(report_path),
                comment_loader=lambda: comments,
            )

        self.assertEqual(result["report_sha256"], expected_hash)

    def test_missing_or_mismatched_private_report_fails_closed(self) -> None:
        comments = assurance_comments()
        with tempfile.TemporaryDirectory() as directory:
            report_path = Path(directory) / "private-report.pdf"
            report_path.write_bytes(b"different report")
            with self.assertRaisesRegex(SecurityAssuranceError, "hash does not match"):
                verify_promotion_security_assurance(
                    CANDIDATE_DIGEST,
                    now=NOW,
                    report_path=str(report_path),
                    comment_loader=lambda: comments,
                )
            with self.assertRaisesRegex(SecurityAssuranceError, "report is required"):
                verify_promotion_security_assurance(
                    CANDIDATE_DIGEST,
                    now=NOW,
                    report_path=None,
                    comment_loader=lambda: comments,
                )


    def test_duplicate_record_docs_match_fail_closed_behavior(self) -> None:
        document_path = (
            Path(__file__).resolve().parents[1]
            / "docs"
            / "SECURITY_PROMOTION_EVIDENCE.md"
        )
        document = document_path.read_text(encoding="utf-8")
        compact = " ".join(document.split())
        self.assertIn(
            "Duplicate candidate-bound records in the scanned comments are treated as ambiguous and block promotion.",
            compact,
        )
        self.assertNotIn(
            "Duplicate candidate-bound records are within the review's validity window.",
            compact,
        )


if __name__ == "__main__":
    unittest.main()
