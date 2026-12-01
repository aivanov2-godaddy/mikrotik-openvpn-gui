from __future__ import annotations

from dataclasses import replace
import unittest
from unittest.mock import patch

from scripts.deploy_routeros_release import DeploymentError
from scripts.promote_routeros_release import _distinct_ready_urls, promote
from scripts.recover_routeros_canary_baseline import CanaryRecoveryFailure, recover_canary_baseline
from scripts.stage_routeros_canary import CanaryStageFailure, stage_canary
from tests.test_promote_routeros_release import settings as promotion_settings
from tests.test_recover_routeros_canary_baseline import settings as recovery_settings
from tests.test_stage_routeros_canary import settings as stage_settings


class DistinctReadinessTests(unittest.TestCase):
    def test_equivalent_endpoints_are_rejected(self) -> None:
        pairs = (
            ("http://10.1.2.3:8080/readyz", "http://10.1.2.3:8080/readyz"),
            ("https://Example.Test/readyz", "https://example.test.:443/readyz"),
            ("https://[2001:db8::1]/readyz", "https://[2001:0db8:0:0:0:0:0:1]:443/readyz"),
            ("https://b\u00fccher.example/readyz", "https://xn--bcher-kva.example/readyz"),
            ("http://10.1.2.3:8080/readyz", "https://10.1.2.3:8080/readyz"),
        )
        for first, second in pairs:
            with self.subTest(first=first, second=second):
                with self.assertRaisesRegex(DeploymentError, "endpoints must differ"):
                    _distinct_ready_urls(first, second)

    def test_different_endpoints_remain_allowed_without_claiming_isolation(self) -> None:
        _distinct_ready_urls("https://canary.example/readyz", "https://prod.example/readyz")
        _distinct_ready_urls("http://10.1.2.3:8080/readyz", "http://10.1.2.4:8080/readyz")
        _distinct_ready_urls("https://example.test:8443/readyz", "https://example.test:443/readyz")

    def test_controllers_reject_identical_endpoints_before_any_router_interaction(self) -> None:
        url = "https://same.example/readyz"
        for check_only in (True, False):
            with self.subTest(controller="stage", check_only=check_only):
                client = unittest.mock.Mock()
                configured = replace(stage_settings(), canary_ready_url=url, production_ready_url=url)
                with self.assertRaises(CanaryStageFailure) as failure:
                    stage_canary(configured, client=client, check_only=check_only)
                self.assertEqual(failure.exception.diagnostic.code, "configuration_invalid")
                self.assertFalse(failure.exception.diagnostic.router_writes_may_have_started)
                self.assertEqual(client.mock_calls, [])
            with self.subTest(controller="recovery", check_only=check_only):
                client = unittest.mock.Mock()
                configured = replace(recovery_settings(), canary_ready_url=url, production_ready_url=url)
                with self.assertRaises(CanaryRecoveryFailure) as failure:
                    recover_canary_baseline(configured, client=client, check_only=check_only)
                self.assertEqual(failure.exception.diagnostic.code, "configuration_invalid")
                self.assertFalse(failure.exception.diagnostic.router_writes_may_have_started)
                self.assertEqual(client.mock_calls, [])
            with self.subTest(controller="promotion", check_only=check_only):
                client = unittest.mock.Mock()
                configured = replace(promotion_settings(), canary_ready_url=url, production_ready_url=url)
                with patch("scripts.promote_routeros_release._assert_isolation_verified"), \
                     patch("scripts.promote_routeros_release.evaluate") as evaluate:
                    with self.assertRaisesRegex(DeploymentError, "endpoints must differ"):
                        promote({}, configured, client=client, check_only=check_only)
                evaluate.assert_not_called()
                self.assertEqual(client.mock_calls, [])


if __name__ == "__main__":
    unittest.main()
