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
# Closure regression guard for: POAM-2026-035

"""Tests for PII audit log — AI 600-1 §2.4 (Data Privacy).

POAM: AI600-002
Phase: 1 (quick wins)
"""

import json
import logging
import re

import pytest

from src.gateway.governance.pii_sanitizer import PIISanitizer, pii_audit_log


class TestPiiAuditLog:
    """pii_audit_log must return correct schema and enforce invariants."""

    def test_returns_correct_event_type(self):
        """pii_audit_log returns event='pii_detected'."""
        record = pii_audit_log(
            trace_id="trace-001",
            entity_types=["PERSON", "EMAIL_ADDRESS"],
            redacted=True,
        )
        assert record["event"] == "pii_detected"

    def test_trace_id_in_record(self):
        """pii_audit_log includes the trace_id in the record."""
        record = pii_audit_log(
            trace_id="trace-xyz-456",
            entity_types=["PHONE_NUMBER"],
            redacted=True,
        )
        assert record["trace_id"] == "trace-xyz-456"

    def test_entity_types_preserved(self):
        """pii_audit_log preserves the entity_types list."""
        entity_types = ["PERSON", "EMAIL_ADDRESS", "PHONE_NUMBER"]
        record = pii_audit_log(
            trace_id="trace-002",
            entity_types=entity_types,
            redacted=True,
        )
        assert record["entity_types"] == entity_types

    def test_redacted_flag_true(self):
        """pii_audit_log records redacted=True correctly."""
        record = pii_audit_log(
            trace_id="trace-003",
            entity_types=["SSN"],
            redacted=True,
        )
        assert record["redacted"] is True

    def test_redacted_flag_false(self):
        """pii_audit_log records redacted=False correctly (detection without redaction)."""
        record = pii_audit_log(
            trace_id="trace-004",
            entity_types=["CREDIT_CARD"],
            redacted=False,
        )
        assert record["redacted"] is False

    def test_timestamp_is_iso8601_utc(self):
        """pii_audit_log timestamp is ISO 8601 UTC format ending with Z."""
        record = pii_audit_log(
            trace_id="trace-005",
            entity_types=["EMAIL_ADDRESS"],
            redacted=True,
        )
        timestamp = record["timestamp"]
        # Must end with Z (UTC indicator)
        assert timestamp.endswith("Z"), f"Timestamp must end with Z: {timestamp!r}"
        # Must be parseable as ISO 8601
        # Format: YYYY-MM-DDTHH:MM:SS.ffffffZ
        iso8601_pattern = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$")
        assert iso8601_pattern.match(timestamp), (
            f"Timestamp does not match ISO 8601 UTC format: {timestamp!r}"
        )

    def test_schema_has_all_required_fields(self):
        """pii_audit_log record has all required schema fields."""
        record = pii_audit_log(
            trace_id="trace-006",
            entity_types=["PERSON"],
            redacted=True,
        )
        required_fields = {"event", "trace_id", "entity_types", "redacted", "timestamp"}
        assert required_fields.issubset(record.keys())

    def test_entity_types_not_empty_when_redacted(self):
        """pii_audit_log raises ValueError when redacted=True but entity_types is empty."""
        with pytest.raises(ValueError, match="entity_types must not be empty"):
            pii_audit_log(
                trace_id="trace-007",
                entity_types=[],
                redacted=True,
            )

    def test_empty_entity_types_allowed_when_not_redacted(self):
        """pii_audit_log allows empty entity_types when redacted=False."""
        # This represents a scan that found no PII
        record = pii_audit_log(
            trace_id="trace-008",
            entity_types=[],
            redacted=False,
        )
        assert record["entity_types"] == []
        assert record["redacted"] is False

    def test_multiple_entity_types(self):
        """pii_audit_log handles multiple entity types correctly."""
        entity_types = ["PERSON", "EMAIL_ADDRESS", "PHONE_NUMBER", "SSN", "CREDIT_CARD"]
        record = pii_audit_log(
            trace_id="trace-009",
            entity_types=entity_types,
            redacted=True,
        )
        assert len(record["entity_types"]) == 5
        assert "PERSON" in record["entity_types"]
        assert "SSN" in record["entity_types"]


class TestPiiAuditLogJurisdictionalRetentionAuthority:
    """FINDING-08 (MEDIUM): retention_authority citation must be jurisdiction-aware.

    pii_audit_log() previously cited "FISMA AU-11" unconditionally regardless
    of CAGE_DEPLOYMENT_REGION. These tests assert the correct regulatory
    citation is emitted per-region, with a universal ISO 42001 fallback.
    """

    def test_us_fed_cites_fisma_au11(self, monkeypatch):
        monkeypatch.setenv("CAGE_DEPLOYMENT_REGION", "US_FED")
        record = pii_audit_log(trace_id="trace-us", entity_types=["SSN"], redacted=True)
        assert "FISMA AU-11" in record["retention_authority"]

    def test_eu_ecb_cites_gdpr(self, monkeypatch):
        monkeypatch.setenv("CAGE_DEPLOYMENT_REGION", "EU_ECB")
        record = pii_audit_log(trace_id="trace-eu", entity_types=["SSN"], redacted=True)
        assert "GDPR" in record["retention_authority"]

    def test_apac_mas_cites_notice_655(self, monkeypatch):
        monkeypatch.setenv("CAGE_DEPLOYMENT_REGION", "APAC_MAS")
        record = pii_audit_log(
            trace_id="trace-apac", entity_types=["SSN"], redacted=True
        )
        assert "MAS Notice 655" in record["retention_authority"]

    def test_unset_or_unknown_region_follows_resolver_posture(self, monkeypatch):
        from src.gateway.governance.env_posture import DeploymentRegionError

        monkeypatch.setenv("CAGE_ENV", "test")
        monkeypatch.delenv("CAGE_DEPLOYMENT_REGION", raising=False)
        record = pii_audit_log(
            trace_id="trace-none", entity_types=["SSN"], redacted=True
        )
        assert "FISMA AU-11" in record["retention_authority"]

        monkeypatch.setenv("CAGE_ENV", "production")
        with pytest.raises(DeploymentRegionError, match="is not set"):
            pii_audit_log(trace_id="trace-prod", entity_types=["SSN"], redacted=True)

        monkeypatch.setenv("CAGE_DEPLOYMENT_REGION", "UNKNOWN_REGION")
        with pytest.raises(DeploymentRegionError, match="not a supported region"):
            pii_audit_log(trace_id="trace-bad", entity_types=["SSN"], redacted=True)

    def test_explicit_region_parameter_overrides_environment(self, monkeypatch):
        monkeypatch.setenv("CAGE_DEPLOYMENT_REGION", "US_FED")
        record = pii_audit_log(
            trace_id="trace-explicit",
            entity_types=["SSN"],
            redacted=True,
            region="EU_ECB",
        )
        assert "GDPR" in record["retention_authority"]

    def test_missing_loaded_authority_or_bad_explicit_region_fails_closed(
        self, monkeypatch
    ):
        from src.gateway.governance import constants as const_mod
        from src.gateway.governance.env_posture import DeploymentRegionError

        with pytest.raises(DeploymentRegionError, match="not a supported region"):
            pii_audit_log(
                trace_id="trace-bad",
                entity_types=["SSN"],
                redacted=True,
                region="UNKNOWN",
            )

        monkeypatch.delitem(const_mod.PII_RETENTION_AUTHORITY, "APAC_MAS")
        with pytest.raises(RuntimeError, match="APAC_MAS"):
            pii_audit_log(
                trace_id="trace-missing",
                entity_types=["SSN"],
                redacted=True,
                region="APAC_MAS",
            )


class TestPiiAuditLogRuntimeWiring:
    """POAM-2026-035 / POAM-2026-306: PIISanitizer and scrub_pii emit pii_audit_log records without leaking spans."""

    def _audit_records(self, caplog) -> list[dict]:
        records = []
        for entry in caplog.records:
            msg = entry.getMessage()
            if msg.startswith("PII_AUDIT "):
                records.append(json.loads(msg[len("PII_AUDIT ") :]))
        return records

    @pytest.mark.parametrize(
        "bad_detection",
        [
            {"pattern_type": "SSN", "offset": 4, "length": 11, "span": "123-45-6789"},
            {
                "pattern_type": "SSN",
                "offset": 4,
                "length": 11,
                "matched_text": "secret",
            },
            {"pattern_type": "SSN", "offset": 4, "length": 11, "raw": "123-45-6789"},
            {"pattern_type": "SSN", "offset": -1, "length": 11},
            {"pattern_type": "SSN", "offset": 0, "length": -1},
            {"pattern_type": "SSN", "offset": True, "length": 11},
            {"pattern_type": "", "offset": 0, "length": 1},
        ],
    )
    def test_pii_audit_log_rejects_raw_spans_and_invalid_detections(
        self, bad_detection
    ):
        with pytest.raises(ValueError):
            pii_audit_log(
                trace_id="trace-bad-det",
                entity_types=["SSN"],
                redacted=True,
                detections=[bad_detection],
            )

    def test_sanitizer_string_emits_audit_with_offsets_never_raw_pii(self, caplog):
        caplog.set_level(logging.INFO, logger="Gateway.Governance.PIISanitizer")
        raw_ssn = "123-45-6789"
        raw_email = "alice.leak@example.com"
        payload = f"user {raw_email} ssn {raw_ssn}"

        cleaned = PIISanitizer().sanitize(payload)
        assert cleaned == "user [REDACTED_EMAIL] ssn [REDACTED_SSN]"

        audits = self._audit_records(caplog)
        assert len(audits) == 1
        rec = audits[0]
        assert rec["event"] == "pii_detected"
        assert rec["redacted"] is True
        assert set(rec["entity_types"]) == {"SSN", "EMAIL"}
        assert len(rec["detections"]) == 2
        for det in rec["detections"]:
            assert set(det.keys()) == {"pattern_type", "offset", "length"}
            assert isinstance(det["offset"], int) and det["offset"] >= 0
            assert isinstance(det["length"], int) and det["length"] > 0
        serialized = json.dumps(rec)
        assert raw_ssn not in serialized
        assert raw_email not in serialized
        assert "alice.leak" not in serialized

    def test_sanitizer_dict_consolidates_and_tracks_key_denylist_and_bic(self, caplog):
        caplog.set_level(logging.INFO, logger="Gateway.Governance.PIISanitizer")
        raw_secret = "super-secret-jwt-value"
        raw_bic = "DEUTDEFF"
        raw_phone = "555-234-5678"

        out = PIISanitizer().sanitize_dict(
            {
                "token": raw_secret,
                "payee_bic": raw_bic,
                "nested": {"contact": f"call {raw_phone}"},
            }
        )
        assert out["token"] == "[REDACTED_TOKEN]"
        assert out["payee_bic"] == "[REDACTED_SWIFT]"
        assert out["nested"]["contact"] == "call [REDACTED_PHONE]"

        audits = self._audit_records(caplog)
        assert len(audits) == 1
        types = {d["pattern_type"] for d in audits[0]["detections"]}
        assert types == {"KEY_DENYLIST", "BIC", "PHONE"}
        serialized = json.dumps(audits[0])
        assert raw_secret not in serialized
        assert raw_bic not in serialized
        assert raw_phone not in serialized

    def test_noop_inputs_and_failed_luhn_do_not_emit_audit(self, caplog):
        caplog.set_level(logging.INFO, logger="Gateway.Governance.PIISanitizer")
        sanitizer = PIISanitizer()
        assert (
            sanitizer.sanitize("ordinary text without secrets")
            == "ordinary text without secrets"
        )
        non_luhn = "ref 4111.1111.1111.1112 ok"
        assert sanitizer.sanitize(non_luhn) == non_luhn
        assert self._audit_records(caplog) == []

    def test_scrub_pii_emits_audit_without_leaking_pii(self, caplog):
        from src.gateway.infrastructure.privacy import scrub_pii

        caplog.set_level(logging.INFO, logger="Gateway.Governance.PIISanitizer")
        raw_email = "bob.hidden@example.org"
        uuid = "84119661-6585-4371-ab77-f4f1ecb70374"
        out = scrub_pii(f"id={uuid} mail={raw_email}")
        assert uuid in out
        assert "[REDACTED-EMAIL-UCA-3]" in out

        audits = self._audit_records(caplog)
        assert len(audits) == 1
        det = audits[0]["detections"][0]
        assert det["pattern_type"] == "EMAIL"
        assert det["offset"] == len(f"id={uuid} mail=")
        assert det["length"] == len(raw_email)
        assert raw_email not in json.dumps(audits[0])

    def test_thresholds_flag_suppresses_runtime_pii_audit_emission(
        self, caplog, monkeypatch
    ):
        from src.gateway.governance.schemas import thresholds as thresholds_mod
        from src.gateway.infrastructure.privacy import scrub_pii

        caplog.set_level(logging.INFO, logger="Gateway.Governance.PIISanitizer")
        disabled = thresholds_mod.THRESHOLDS.model_copy(
            update={"pii_audit_log_enabled": False}
        )
        monkeypatch.setattr(thresholds_mod, "THRESHOLDS", disabled)

        assert PIISanitizer().sanitize("123-45-6789") == "[REDACTED_SSN]"
        assert scrub_pii("alice@example.com") == "[REDACTED-EMAIL-UCA-3]"
        assert self._audit_records(caplog) == []

    def test_scrub_pii_encoded_and_iban_emit_single_consolidated_audit(self, caplog):
        import base64

        from src.gateway.infrastructure.privacy import scrub_pii

        caplog.set_level(logging.INFO, logger="Gateway.Governance.PIISanitizer")
        b64_email = base64.b64encode(b"alice@example.com").decode("ascii")
        iban = "DE89370400440532013000"
        out = scrub_pii(f"mail={b64_email} iban={iban} tel=555-234-5678")
        assert "[REDACTED_ENCODED_PII]" in out
        assert "[REDACTED_IBAN]" in out
        assert "[REDACTED-PHONE-UCA-3]" in out

        audits = self._audit_records(caplog)
        assert len(audits) == 1
        assert set(audits[0]["entity_types"]) == {"IBAN", "PHONE", "ENCODED_PII"}
        serialized = json.dumps(audits[0])
        assert b64_email not in serialized
        assert iban not in serialized
        assert "555-234-5678" not in serialized


pytestmark = [pytest.mark.unit, pytest.mark.local]
