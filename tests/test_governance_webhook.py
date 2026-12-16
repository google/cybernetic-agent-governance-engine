# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Tests for src/compliance_bridge/governance_webhook.py — registration, dispatch, HMAC, region guard."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import unittest.mock as mock

import pytest

from src.compliance_bridge.governance_webhook import WebhookRegistry

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_registry(region: str = "US_FED") -> WebhookRegistry:
    """Create a fresh WebhookRegistry with the given region."""
    registry = WebhookRegistry()
    registry._region = region
    registry._registrations = {}
    return registry


def _make_event(event_type: str = "CBF_VIOLATION") -> dict:
    return {
        "type": event_type,
        "traceId": "trace-abc123",
        "controlId": "A.9.2",
        "result": "FAIL",
        "safetyRate": 0.87,
        "auditId": "audit-uuid-001",
        "timestamp": "2026-07-18T01:00:00Z",
    }


# ---------------------------------------------------------------------------
# Registration tests
# ---------------------------------------------------------------------------


class TestWebhookRegistration:
    def test_register_returns_webhook_id(self):
        registry = _make_registry()
        webhook_id = asyncio.run(
            registry.register(
                endpoint_url="https://governance.example.com/events",
                event_types=["CBF_VIOLATION"],
                secret="test-secret",
            )
        )
        assert webhook_id is not None
        assert len(webhook_id) > 0

    def test_register_stores_registration(self):
        registry = _make_registry()
        webhook_id = asyncio.run(
            registry.register(
                endpoint_url="https://governance.example.com/events",
                event_types=["CBF_VIOLATION"],
                secret="test-secret",
            )
        )
        assert webhook_id in registry._registrations

    def test_register_multiple_event_types(self):
        registry = _make_registry()
        webhook_id = asyncio.run(
            registry.register(
                endpoint_url="https://governance.example.com/events",
                event_types=["CBF_VIOLATION", "OPA_DENY", "HITL_INTERRUPT"],
                secret="test-secret",
            )
        )
        reg = registry._registrations[webhook_id]
        assert "CBF_VIOLATION" in reg.event_types
        assert "OPA_DENY" in reg.event_types
        assert "HITL_INTERRUPT" in reg.event_types

    def test_register_invalid_event_type_raises(self):
        registry = _make_registry()
        with pytest.raises(ValueError, match="unknown event types"):
            asyncio.run(
                registry.register(
                    endpoint_url="https://governance.example.com/events",
                    event_types=["INVALID_EVENT_TYPE"],
                    secret="test-secret",
                )
            )

    def test_deregister_removes_registration(self):
        registry = _make_registry()
        webhook_id = asyncio.run(
            registry.register(
                endpoint_url="https://governance.example.com/events",
                event_types=["CBF_VIOLATION"],
                secret="test-secret",
            )
        )
        removed = asyncio.run(registry.deregister(webhook_id))
        assert removed is True
        assert webhook_id not in registry._registrations

    def test_deregister_nonexistent_returns_false(self):
        registry = _make_registry()
        removed = asyncio.run(registry.deregister("nonexistent-id"))
        assert removed is False

    def test_list_registrations_returns_all(self):
        registry = _make_registry()
        asyncio.run(
            registry.register(
                endpoint_url="https://governance.example.com/events",
                event_types=["CBF_VIOLATION"],
                secret="test-secret",
            )
        )
        asyncio.run(
            registry.register(
                endpoint_url="https://other.example.com/events",
                event_types=["OPA_DENY"],
                secret="other-secret",
            )
        )
        registrations = asyncio.run(registry.list_registrations())
        assert len(registrations) == 2

    def test_list_registrations_does_not_include_secret(self):
        registry = _make_registry()
        asyncio.run(
            registry.register(
                endpoint_url="https://governance.example.com/events",
                event_types=["CBF_VIOLATION"],
                secret="super-secret-value",
            )
        )
        registrations = asyncio.run(registry.list_registrations())
        for reg in registrations:
            assert "secret" not in reg
            assert "super-secret-value" not in str(reg)


# ---------------------------------------------------------------------------
# HMAC signature tests
# ---------------------------------------------------------------------------


class TestHMACSignature:
    def test_sign_payload_produces_hex_string(self):
        payload = b'{"type": "CBF_VIOLATION"}'
        sig = WebhookRegistry._sign_payload(payload, "test-secret")
        assert isinstance(sig, str)
        assert len(sig) == 64  # SHA-256 hex digest is 64 chars

    def test_sign_payload_is_verifiable(self):
        payload = b'{"type": "CBF_VIOLATION", "traceId": "abc"}'
        secret = "my-signing-secret"
        sig = WebhookRegistry._sign_payload(payload, secret)
        expected = hmac.new(
            secret.encode("utf-8"),
            payload,
            hashlib.sha256,
        ).hexdigest()
        assert sig == expected

    def test_different_secrets_produce_different_signatures(self):
        payload = b'{"type": "CBF_VIOLATION"}'
        sig1 = WebhookRegistry._sign_payload(payload, "secret-1")
        sig2 = WebhookRegistry._sign_payload(payload, "secret-2")
        assert sig1 != sig2

    def test_different_payloads_produce_different_signatures(self):
        secret = "test-secret"
        sig1 = WebhookRegistry._sign_payload(b'{"type": "CBF_VIOLATION"}', secret)
        sig2 = WebhookRegistry._sign_payload(b'{"type": "OPA_DENY"}', secret)
        assert sig1 != sig2


# ---------------------------------------------------------------------------
# Dispatch tests
# ---------------------------------------------------------------------------


class TestWebhookDispatch:
    def test_dispatch_cbf_violation_calls_deliver(self):
        registry = _make_registry()
        asyncio.run(
            registry.register(
                endpoint_url="https://governance.example.com/events",
                event_types=["CBF_VIOLATION"],
                secret="test-secret",
            )
        )

        delivered_payloads = []

        async def mock_deliver(registration, payload):
            delivered_payloads.append(payload)
            return True

        with mock.patch.object(registry, "_deliver", side_effect=mock_deliver):
            asyncio.run(registry.dispatch(_make_event("CBF_VIOLATION")))

        assert len(delivered_payloads) == 1
        assert delivered_payloads[0]["type"] == "CBF_VIOLATION"

    def test_dispatch_adds_webhook_id_to_payload(self):
        registry = _make_registry()
        webhook_id = asyncio.run(
            registry.register(
                endpoint_url="https://governance.example.com/events",
                event_types=["CBF_VIOLATION"],
                secret="test-secret",
            )
        )

        delivered_payloads = []

        async def mock_deliver(registration, payload):
            delivered_payloads.append(payload)
            return True

        with mock.patch.object(registry, "_deliver", side_effect=mock_deliver):
            asyncio.run(registry.dispatch(_make_event("CBF_VIOLATION")))

        assert delivered_payloads[0]["webhook_id"] == webhook_id

    def test_dispatch_unregistered_event_type_not_dispatched(self):
        registry = _make_registry()
        asyncio.run(
            registry.register(
                endpoint_url="https://governance.example.com/events",
                event_types=["CBF_VIOLATION"],  # Only CBF_VIOLATION registered
                secret="test-secret",
            )
        )

        delivered_payloads = []

        async def mock_deliver(registration, payload):
            delivered_payloads.append(payload)
            return True

        with mock.patch.object(registry, "_deliver", side_effect=mock_deliver):
            asyncio.run(
                registry.dispatch(_make_event("OPA_DENY"))  # Different event type
            )

        assert len(delivered_payloads) == 0

    def test_dispatch_no_registrations_does_not_raise(self):
        registry = _make_registry()
        with mock.patch.object(registry, "_deliver") as mock_deliver:
            asyncio.run(registry.dispatch(_make_event("CBF_VIOLATION")))
            mock_deliver.assert_not_awaited()

    def test_dispatch_unknown_event_type_skipped(self):
        registry = _make_registry()
        asyncio.run(
            registry.register(
                endpoint_url="https://governance.example.com/events",
                event_types=["CBF_VIOLATION"],
                secret="test-secret",
            )
        )
        with mock.patch.object(registry, "_deliver") as mock_deliver:
            asyncio.run(registry.dispatch({"type": "AUDIT_FINDING", "traceId": "x"}))
            mock_deliver.assert_not_awaited()

    def test_dispatch_missing_type_field_logs_warning(self, caplog):
        registry = _make_registry()
        with mock.patch.object(registry, "_deliver") as mock_deliver:
            asyncio.run(registry.dispatch({"traceId": "x"}))
            mock_deliver.assert_not_awaited()
        assert any("type" in rec.message.lower() for rec in caplog.records)

    def test_dispatch_to_multiple_webhooks(self):
        registry = _make_registry()
        asyncio.run(
            registry.register(
                endpoint_url="https://governance-1.example.com/events",
                event_types=["CBF_VIOLATION"],
                secret="secret-1",
            )
        )
        asyncio.run(
            registry.register(
                endpoint_url="https://governance-2.example.com/events",
                event_types=["CBF_VIOLATION"],
                secret="secret-2",
            )
        )

        delivered_payloads = []

        async def mock_deliver(registration, payload):
            delivered_payloads.append(payload)
            return True

        with mock.patch.object(registry, "_deliver", side_effect=mock_deliver):
            asyncio.run(registry.dispatch(_make_event("CBF_VIOLATION")))

        assert len(delivered_payloads) == 2


# ---------------------------------------------------------------------------
# Region guard tests
# ---------------------------------------------------------------------------


class TestRegionGuard:
    def test_eu_ecb_cross_region_endpoint_raises(self, monkeypatch: pytest.MonkeyPatch):
        monkeypatch.setenv("CAGE_ENV", "production")  # Force production validation
        registry = _make_registry(region="EU_ECB")
        with pytest.raises(ValueError, match="region guard"):
            asyncio.run(
                registry.register(
                    endpoint_url="https://us-central1.example.com/events",
                    event_types=["CBF_VIOLATION"],
                    secret="test-secret",
                )
            )

    def test_us_fed_allows_any_endpoint(self):
        registry = _make_registry(region="US_FED")
        # US_FED has no geographic restriction
        webhook_id = asyncio.run(
            registry.register(
                endpoint_url="https://any-region.example.com/events",
                event_types=["CBF_VIOLATION"],
                secret="test-secret",
            )
        )
        assert webhook_id is not None

    def test_eu_ecb_allows_europe_west1_endpoint(self, monkeypatch: pytest.MonkeyPatch):
        monkeypatch.setenv("CAGE_ENV", "production")
        registry = _make_registry(region="EU_ECB")
        webhook_id = asyncio.run(
            registry.register(
                endpoint_url="https://svc.europe-west1.run.app/events",
                event_types=["CBF_VIOLATION"],
                secret="test-secret",
            )
        )
        assert webhook_id is not None

    def test_eu_ecb_allows_localhost_for_testing(self):
        registry = _make_registry(region="EU_ECB")
        webhook_id = asyncio.run(
            registry.register(
                endpoint_url="http://localhost:8080/events",
                event_types=["CBF_VIOLATION"],
                secret="test-secret",
            )
        )
        assert webhook_id is not None

    def test_apac_mas_cross_region_endpoint_raises(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        monkeypatch.setenv("CAGE_ENV", "production")  # Force production validation
        registry = _make_registry(region="APAC_MAS")
        with pytest.raises(ValueError, match="region guard"):
            asyncio.run(
                registry.register(
                    endpoint_url="https://svc.europe-west1.run.app/events",
                    event_types=["CBF_VIOLATION"],
                    secret="test-secret",
                )
            )

    def test_apac_mas_allows_asia_southeast1_endpoint(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        monkeypatch.setenv("CAGE_ENV", "production")
        registry = _make_registry(region="APAC_MAS")
        for loc in ("asia-southeast1", "asia-southeast2"):
            webhook_id = asyncio.run(
                registry.register(
                    endpoint_url=f"https://svc.{loc}.run.app/events",
                    event_types=["CBF_VIOLATION"],
                    secret="test-secret",
                )
            )
            assert webhook_id is not None

    @pytest.mark.parametrize("posture", ["production", "staging"])
    @pytest.mark.parametrize(
        "cold_store_only_loc",
        ["asia-east1", "ap-southeast-1", "ap-southeast-2"],
    )
    def test_apac_mas_rejects_cold_store_only_locations_for_webhook(
        self,
        monkeypatch: pytest.MonkeyPatch,
        posture: str,
        cold_store_only_loc: str,
    ) -> None:
        """Webhook allowlist stays strictly narrower than APAC_MAS cold-store locations."""
        from src.gateway.governance.evidence.residency import get_regional_rule

        assert cold_store_only_loc in get_regional_rule("APAC_MAS").allowed_locations
        monkeypatch.setenv("CAGE_ENV", posture)
        registry = _make_registry(region="APAC_MAS")
        with pytest.raises(ValueError, match="region guard"):
            asyncio.run(
                registry.register(
                    endpoint_url=f"https://svc.{cold_store_only_loc}.run.app/events",
                    event_types=["CBF_VIOLATION"],
                    secret="test-secret",
                )
            )

    @pytest.mark.parametrize("posture", ["production", "staging"])
    @pytest.mark.parametrize(
        "cold_store_only_loc",
        [
            "europe-central2",
            "eu-central-1",
            "eu-west-1",
            "eu-west-2",
            "eu-west-3",
        ],
    )
    def test_eu_ecb_rejects_cold_store_only_locations_for_webhook(
        self,
        monkeypatch: pytest.MonkeyPatch,
        posture: str,
        cold_store_only_loc: str,
    ) -> None:
        """Webhook allowlist stays strictly narrower than EU_ECB cold-store locations."""
        from src.gateway.governance.evidence.residency import get_regional_rule

        assert cold_store_only_loc in get_regional_rule("EU_ECB").allowed_locations
        monkeypatch.setenv("CAGE_ENV", posture)
        registry = _make_registry(region="EU_ECB")
        with pytest.raises(ValueError, match="region guard"):
            asyncio.run(
                registry.register(
                    endpoint_url=f"https://svc.{cold_store_only_loc}.run.app/events",
                    event_types=["CBF_VIOLATION"],
                    secret="test-secret",
                )
            )

    @pytest.mark.parametrize("posture", ["production", "staging"])
    @pytest.mark.parametrize(
        "cold_store_only_loc",
        [
            "us-west2",
            "us-west3",
            "us-west4",
            "us-east-1",
            "us-east-2",
            "us-west-1",
            "us-west-2",
        ],
    )
    def test_us_fed_rejects_cold_store_only_locations_for_webhook(
        self,
        monkeypatch: pytest.MonkeyPatch,
        posture: str,
        cold_store_only_loc: str,
    ) -> None:
        """Webhook allowlist stays strictly narrower than US_FED cold-store locations."""
        from src.gateway.governance.evidence.residency import get_regional_rule

        assert cold_store_only_loc in get_regional_rule("US_FED").allowed_locations
        monkeypatch.setenv("CAGE_ENV", posture)
        registry = _make_registry(region="US_FED")
        with pytest.raises(ValueError, match="region guard"):
            asyncio.run(
                registry.register(
                    endpoint_url=f"https://svc.{cold_store_only_loc}.run.app/events",
                    event_types=["CBF_VIOLATION"],
                    secret="test-secret",
                )
            )

    def test_eu_ecb_allows_region_as_subdomain_label_under_allowed_domain(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        monkeypatch.setenv("CAGE_ENV", "production")
        monkeypatch.setenv("CAGE_WEBHOOK_ALLOWED_DOMAINS", "example.com")
        registry = _make_registry(region="EU_ECB")
        webhook_id = asyncio.run(
            registry.register(
                endpoint_url="https://svc.europe-west1.example.com/events",
                event_types=["CBF_VIOLATION"],
                secret="test-secret",
            )
        )
        assert webhook_id is not None

    def test_eu_ecb_embedded_region_token_rejected(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        monkeypatch.setenv("CAGE_ENV", "production")  # Force production validation
        registry = _make_registry(region="EU_ECB")
        # "europe-west1" here is only part of a longer label, not a full label,
        # so the host is not in-region and must be rejected.
        with pytest.raises(ValueError, match="region guard"):
            asyncio.run(
                registry.register(
                    endpoint_url="https://europe-west1-attacker.com/events",
                    event_types=["CBF_VIOLATION"],
                    secret="test-secret",
                )
            )

    def test_apac_mas_embedded_region_token_rejected(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        monkeypatch.setenv("CAGE_ENV", "production")  # Force production validation
        registry = _make_registry(region="APAC_MAS")
        with pytest.raises(ValueError, match="region guard"):
            asyncio.run(
                registry.register(
                    endpoint_url="https://asia-southeast1x.attacker.com/events",
                    event_types=["CBF_VIOLATION"],
                    secret="test-secret",
                )
            )

    def test_staging_enforces_eu_ecb_cross_region_rejection(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        """Enforcing staging posture rejects cross-region webhook endpoints."""
        monkeypatch.setenv("CAGE_ENV", "staging")
        registry = _make_registry(region="EU_ECB")

        with pytest.raises(ValueError, match="region guard"):
            asyncio.run(
                registry.register(
                    endpoint_url="https://us-central1.run.app/events",
                    event_types=["CBF_VIOLATION"],
                    secret="test-secret",
                )
            )

    def test_dev_apac_mas_allows_cross_region_endpoint(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        """Dev environments allow cross-region webhooks for multi-jurisdiction testing."""
        monkeypatch.setenv("CAGE_ENV", "dev")  # Permissive posture
        registry = _make_registry(region="APAC_MAS")

        # Should NOT raise in dev - permissive posture
        webhook_id = asyncio.run(
            registry.register(
                endpoint_url="https://europe-west1.example.com/events",
                event_types=["CBF_VIOLATION"],
                secret="test-secret",
            )
        )
        assert webhook_id is not None

    def test_staging_enforces_us_fed_cross_region_rejection(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        """Enforcing staging posture enforces US_FED residency as well."""
        monkeypatch.setenv("CAGE_ENV", "staging")
        registry = _make_registry(region="US_FED")

        with pytest.raises(ValueError, match="region guard"):
            asyncio.run(
                registry.register(
                    endpoint_url="https://svc.asia-southeast1.run.app/events",
                    event_types=["CBF_VIOLATION"],
                    secret="test-secret",
                )
            )

    def test_test_env_all_jurisdictions_from_single_location(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        """Test environments allow all three jurisdictional postures from single us-central1 cluster."""
        monkeypatch.setenv("CAGE_ENV", "test")
        base_url = "https://us-central1.staging.example.com/events"

        # All three jurisdictions can register us-central1 endpoints in test mode
        for region in ["EU_ECB", "APAC_MAS", "US_FED"]:
            registry = _make_registry(region=region)
            webhook_id = asyncio.run(
                registry.register(
                    endpoint_url=base_url,
                    event_types=["CBF_VIOLATION"],
                    secret="test-secret",
                )
            )
            assert webhook_id is not None, (
                f"{region} failed to register us-central1 endpoint"
            )

    @pytest.mark.parametrize("posture", ["staging", "production", "local", None])
    def test_enforcing_posture_rejects_http_loopback_and_dns_spoofing(
        self, monkeypatch: pytest.MonkeyPatch, posture: str | None
    ) -> None:
        if posture is None:
            monkeypatch.delenv("CAGE_ENV", raising=False)
            monkeypatch.delenv("ENVIRONMENT", raising=False)
        else:
            monkeypatch.setenv("CAGE_ENV", posture)
        monkeypatch.setenv("CAGE_WEBHOOK_ALLOWED_DOMAINS", "example.com")
        registry = _make_registry(region="EU_ECB")

        for bad_url in (
            "http://svc.europe-west1.example.com/events",
            "https://localhost/events",
            "https://127.0.0.1/events",
            "https://europe-west1.attacker.com/events",
            "https://europe-west1.example.com.attacker.com/events",
        ):
            with pytest.raises(ValueError):
                asyncio.run(
                    registry.register(
                        endpoint_url=bad_url,
                        event_types=["CBF_VIOLATION"],
                        secret="test-secret",
                    )
                )


pytestmark = [pytest.mark.unit, pytest.mark.local]
