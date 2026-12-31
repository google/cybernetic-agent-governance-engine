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

"""Unit tests for scripts/verify_alert_delivery.py (POAM-2026-230 Properties 2-4)."""

from __future__ import annotations

import base64
import json
from datetime import datetime, timezone
from typing import Any
from unittest.mock import patch

import pytest

from scripts import verify_alert_delivery as verifier
from scripts.verify_alert_delivery import AlertVerificationError

pytestmark = [pytest.mark.unit, pytest.mark.local]

CHANNEL_ID = "projects/cage-test-01/notificationChannels/12345"
SUB_PATH = "projects/cage-test-01/subscriptions/cage-staging-alerts-verify"


def _make_policies(
    count: int = 9, include_heartbeat: bool = True
) -> list[dict[str, Any]]:
    policies: list[dict[str, Any]] = []
    for idx in range(count):
        is_hb = include_heartbeat and idx == count - 1
        policies.append(
            {
                "name": f"projects/cage-test-01/alertPolicies/{idx}",
                "displayName": (
                    "cage-staging - Alert Pipeline Synthetic Heartbeat (No Action Required)"
                    if is_hb
                    else f"cage-staging - Policy {idx}"
                ),
                "enabled": True,
                "notificationChannels": [CHANNEL_ID],
                "userLabels": (
                    {"alert_kind": "heartbeat", "owner": "secops"}
                    if is_hb
                    else {"owner": "secops"}
                ),
            }
        )
    return policies


def _b64_json(obj: dict[str, Any]) -> str:
    return base64.b64encode(json.dumps(obj).encode("utf-8")).decode("ascii")


class TestRuntimePolicyVerification:
    def test_valid_policies_and_enabled_channel_pass(self) -> None:
        def _fake_http(
            method: str,
            url: str,
            _token: str,
            payload: Any = None,
            timeout: float = 30.0,
        ) -> dict[str, Any]:
            assert method == "GET"
            if "/alertPolicies" in url:
                return {"alertPolicies": _make_policies(9, include_heartbeat=True)}
            if url.endswith(CHANNEL_ID):
                return {
                    "name": CHANNEL_ID,
                    "displayName": "cage-staging-alerts-pubsub",
                    "type": "pubsub",
                    "enabled": True,
                }
            raise AssertionError(f"Unexpected URL {url}")

        with patch.object(verifier, "_http_json", side_effect=_fake_http):
            report = verifier.verify_runtime_alert_policies(
                project="cage-test-01",
                cluster_name="cage-staging",
                token="tok",
                min_policies=9,
                expected_channels=[CHANNEL_ID],
            )
        assert report["policy_count"] == 9
        assert report["channels"][0]["enabled"] is True

    def test_channel_set_drift_or_disabled_channel_fails_closed(self) -> None:
        drifted = _make_policies(9)
        drifted[0]["notificationChannels"] = [
            "projects/cage-test-01/notificationChannels/99999"
        ]
        with patch.object(
            verifier,
            "_http_json",
            return_value={"alertPolicies": drifted},
        ):
            with pytest.raises(AlertVerificationError, match="Channel-set drift"):
                verifier.verify_runtime_alert_policies(
                    project="cage-test-01",
                    cluster_name="cage-staging",
                    token="tok",
                )

        # Disabled channel at runtime must also fail closed.
        def _disabled_ch(
            method: str, url: str, _tok: str, **_kw: Any
        ) -> dict[str, Any]:
            if "/alertPolicies" in url:
                return {"alertPolicies": _make_policies(9)}
            return {"name": CHANNEL_ID, "displayName": "ch", "enabled": False}

        with patch.object(verifier, "_http_json", side_effect=_disabled_ch):
            with pytest.raises(AlertVerificationError, match="enabled=False"):
                verifier.verify_runtime_alert_policies(
                    project="cage-test-01",
                    cluster_name="cage-staging",
                    token="tok",
                )


class TestNonDestructiveSubscriptionInspection:
    def test_preserves_operational_alerts_and_keeps_newest_periodic_bridge_heartbeat(
        self,
    ) -> None:
        now_epoch = 1_800_000_000.0
        now_iso = datetime.fromtimestamp(now_epoch, tz=timezone.utc).isoformat()
        older_iso = datetime.fromtimestamp(
            now_epoch - 3600.0, tz=timezone.utc
        ).isoformat()

        messages = [
            # 1. Real operational Cloud Monitoring incident -> MUST BE NACKED (preserved)
            {
                "ackId": "ack-real-mon",
                "message": {
                    "publishTime": now_iso,
                    "data": _b64_json(
                        {
                            "incident": {
                                "incident_id": "inc-real-1",
                                "policy_name": "cage-staging - Lula Compliance Audit Failure",
                                "policy_user_labels": {"owner": "secops"},
                                "state": "open",
                                "started_at": int(now_epoch),
                            }
                        }
                    ),
                },
            },
            # 2. Real operational compliance_bridge critical alert -> MUST BE NACKED (preserved)
            {
                "ackId": "ack-real-bridge",
                "message": {
                    "publishTime": now_iso,
                    "data": _b64_json(
                        {
                            "source": "compliance_bridge",
                            "alert_type": "critical_findings",
                            "severity": "critical",
                        }
                    ),
                },
            },
            # 3. Synthetic Cloud Monitoring heartbeat -> MUST BE ACKED + recorded
            {
                "ackId": "ack-synth-mon",
                "message": {
                    "publishTime": now_iso,
                    "data": _b64_json(
                        {
                            "incident": {
                                "incident_id": "inc-hb-1",
                                "policy_name": "cage-staging - Alert Pipeline Synthetic Heartbeat",
                                "policy_user_labels": {"alert_kind": "heartbeat"},
                                "state": "open",
                                "started_at": int(now_epoch),
                            }
                        }
                    ),
                },
            },
            # 4. Newer periodic bridge heartbeat -> MUST BE NACKED so repeated runs stay idempotent
            {
                "ackId": "ack-bridge-hb-newest",
                "message": {
                    "publishTime": now_iso,
                    "data": _b64_json(
                        {
                            "source": "compliance_bridge",
                            "alert_type": "heartbeat",
                            "timestamp": now_iso,
                        }
                    ),
                },
            },
            # 5. Older superseded periodic bridge heartbeat -> MUST BE ACKED (GC)
            {
                "ackId": "ack-bridge-hb-older",
                "message": {
                    "publishTime": older_iso,
                    "data": _b64_json(
                        {
                            "source": "compliance_bridge",
                            "alert_type": "heartbeat",
                            "timestamp": older_iso,
                        }
                    ),
                },
            },
        ]

        acked: list[str] = []
        nacked: list[str] = []
        leased: list[str] = []
        pulls = [0]

        def _fake_http(
            method: str,
            url: str,
            _token: str,
            payload: Any = None,
            timeout: float = 30.0,
        ) -> dict[str, Any]:
            assert method == "POST"
            if url.endswith(":pull"):
                pulls[0] += 1
                return {"receivedMessages": messages if pulls[0] == 1 else []}
            if url.endswith(":acknowledge"):
                acked.extend(payload["ackIds"])
                return {}
            if url.endswith(":modifyAckDeadline"):
                if payload["ackDeadlineSeconds"] > 0:
                    leased.extend(payload["ackIds"])
                else:
                    nacked.extend(payload["ackIds"])
                return {}
            raise AssertionError(f"Unexpected URL {url}")

        with patch.object(verifier, "_http_json", side_effect=_fake_http):
            res = verifier.inspect_subscription_batch(
                subscription_path=SUB_PATH,
                token="tok",
                trip_started_epoch=now_epoch - 5.0,
            )

        assert res["monitoring_heartbeat_observed"] is True
        assert res["monitoring_incident_id"] == "inc-hb-1"
        assert res["freshest_bridge_heartbeat_epoch"] == pytest.approx(now_epoch)
        assert res["operational_messages_preserved"] == 2
        assert len(leased) == 5
        assert set(acked) == {"ack-synth-mon", "ack-bridge-hb-older"}
        assert set(nacked) == {
            "ack-real-mon",
            "ack-real-bridge",
            "ack-bridge-hb-newest",
        }

    def test_multi_batch_drain_reaches_tail_heartbeat_behind_operational_backlog(
        self,
    ) -> None:
        now_epoch = 1795400500.0
        now_iso = datetime.fromtimestamp(now_epoch, tz=timezone.utc).isoformat()

        batch_1 = [
            {
                "ackId": f"ack-backlog-{i}",
                "message": {
                    "messageId": f"msg-backlog-{i}",
                    "publishTime": now_iso,
                    "data": _b64_json(
                        {
                            "incident": {
                                "incident_id": f"inc-op-{i}",
                                "policy_name": "cage-staging - Lula Compliance Audit Failure",
                                "policy_user_labels": {"control": "ca-7"},
                                "state": "open",
                                "started_at": int(now_epoch) - 3600,
                            }
                        }
                    ),
                },
            }
            for i in range(35)
        ]
        batch_2 = [
            {
                "ackId": "ack-tail-mon",
                "message": {
                    "messageId": "msg-tail-mon",
                    "publishTime": now_iso,
                    "data": _b64_json(
                        {
                            "incident": {
                                "incident_id": "0.ofc950vlgew1",
                                "policy_name": "cage-staging - Alert Pipeline Synthetic Heartbeat",
                                "policy_user_labels": {"alert_kind": "heartbeat"},
                                "state": "open",
                                "started_at": int(now_epoch),
                            }
                        }
                    ),
                },
            },
            {
                "ackId": "ack-tail-bridge",
                "message": {
                    "messageId": "msg-tail-bridge",
                    "publishTime": now_iso,
                    "data": _b64_json(
                        {
                            "source": "compliance-bridge",
                            "alert_type": "heartbeat",
                            "timestamp": now_iso,
                        }
                    ),
                },
            },
        ]

        pulls = [0]
        acked: list[str] = []
        released: list[str] = []

        def _fake_http(
            method: str,
            url: str,
            _token: str,
            payload: Any = None,
            timeout: float = 30.0,
        ) -> dict[str, Any]:
            if url.endswith(":pull"):
                pulls[0] += 1
                if pulls[0] == 1:
                    return {"receivedMessages": batch_1}
                if pulls[0] == 2:
                    return {"receivedMessages": batch_2}
                return {"receivedMessages": []}
            if url.endswith(":acknowledge"):
                acked.extend(payload["ackIds"])
                return {}
            if url.endswith(":modifyAckDeadline"):
                if payload["ackDeadlineSeconds"] == 0:
                    released.extend(payload["ackIds"])
                return {}
            raise AssertionError(f"Unexpected URL {url}")

        with patch.object(verifier, "_http_json", side_effect=_fake_http):
            res = verifier.inspect_subscription_batch(
                subscription_path=SUB_PATH,
                token="tok",
                trip_started_epoch=now_epoch - 5.0,
            )

        assert pulls[0] == 5
        assert res["monitoring_heartbeat_observed"] is True
        assert res["monitoring_incident_id"] == "0.ofc950vlgew1"
        assert res["freshest_bridge_heartbeat_epoch"] == pytest.approx(now_epoch)
        assert res["operational_messages_preserved"] == 35
        assert acked == ["ack-tail-mon"]
        assert len(released) == 36
        assert "ack-tail-bridge" in released

    def test_verify_end_to_end_resets_metric_in_finally_on_timeout(self) -> None:
        writes: list[int] = []
        clock = [100.0]

        def _advance_clock() -> float:
            val = clock[0]
            clock[0] += 8.0
            return val

        with (
            patch.object(
                verifier,
                "write_heartbeat_metric",
                side_effect=lambda **kw: writes.append(kw["value"]),
            ),
            patch.object(
                verifier,
                "inspect_subscription_batch",
                return_value={
                    "monitoring_heartbeat_observed": False,
                    "monitoring_incident_id": None,
                    "ondemand_bridge_probe_observed": False,
                    "freshest_bridge_heartbeat_epoch": None,
                    "operational_messages_preserved": 0,
                },
            ),
            patch.object(verifier.time, "sleep", return_value=None),
            patch.object(verifier.time, "time", side_effect=_advance_clock),
        ):
            with pytest.raises(AlertVerificationError, match="Timed out"):
                verifier.verify_end_to_end_delivery(
                    project="cage-test-01",
                    subscription="cage-staging-alerts-verify",
                    token="tok",
                    timeout_seconds=15,
                    poll_interval_seconds=1,
                )

        assert writes == [1, 0], "Metric must be tripped to 1 and reset to 0 in finally"

    def test_validate_https_url_rejects_non_https(self) -> None:
        with pytest.raises(AlertVerificationError, match="Refusing non-HTTPS"):
            verifier._validate_https_url(
                "http://monitoring.googleapis.com/v3/projects/x"
            )

    def test_reconciler_violation_preserved_and_heartbeat_deduped(self) -> None:
        now_epoch = 1795401000.0
        older_epoch = now_epoch - 7200.0
        now_iso = datetime.fromtimestamp(now_epoch, tz=timezone.utc).isoformat()
        older_iso = datetime.fromtimestamp(older_epoch, tz=timezone.utc).isoformat()

        messages = [
            {
                "ackId": "ack-reconciler-viol",
                "message": {
                    "messageId": "msg-reconciler-viol",
                    "publishTime": now_iso,
                    "data": _b64_json(
                        {
                            "source": "main_result_reconciler",
                            "alert_type": "main_check_violation",
                            "head_sha": "deadbeef1234567890abcdef",
                            "violations": [{"sha": "5ebee1edabcdef1234"}],
                        }
                    ),
                },
            },
            {
                "ackId": "ack-reconciler-hb-older",
                "message": {
                    "messageId": "msg-reconciler-hb-older",
                    "publishTime": older_iso,
                    "data": _b64_json(
                        {
                            "source": "main_result_reconciler",
                            "alert_type": "heartbeat",
                            "last_checked": older_iso,
                        }
                    ),
                },
            },
            {
                "ackId": "ack-reconciler-hb-newest",
                "message": {
                    "messageId": "msg-reconciler-hb-newest",
                    "publishTime": now_iso,
                    "data": _b64_json(
                        {
                            "source": "main_result_reconciler",
                            "alert_type": "heartbeat",
                            "last_checked": now_iso,
                        }
                    ),
                },
            },
        ]

        acked: list[str] = []
        nacked: list[str] = []
        pulls = [0]

        def _fake_http(
            method: str,
            url: str,
            _token: str,
            payload: Any = None,
            timeout: float = 30.0,
        ) -> dict[str, Any]:
            if url.endswith(":pull"):
                pulls[0] += 1
                return {"receivedMessages": messages if pulls[0] == 1 else []}
            if url.endswith(":acknowledge"):
                acked.extend(payload["ackIds"])
                return {}
            if url.endswith(":modifyAckDeadline"):
                if payload["ackDeadlineSeconds"] == 0:
                    nacked.extend(payload["ackIds"])
                return {}
            raise AssertionError(f"Unexpected URL {url}")

        with patch.object(verifier, "_http_json", side_effect=_fake_http):
            res = verifier.inspect_subscription_batch(
                subscription_path=SUB_PATH,
                token="tok",
                trip_started_epoch=now_epoch - 5.0,
                expected_violation_head_sha="5ebee1ed",
            )

        assert res["main_check_violation_observed"] is True
        assert res["main_check_violation_count"] == 1
        assert res["main_check_violation_head_shas"] == ["deadbeef1234567890abcdef"]
        assert res["expected_violation_observed"] is True
        assert res["freshest_reconciler_heartbeat_epoch"] == pytest.approx(now_epoch)
        assert res["operational_messages_preserved"] == 1
        assert acked == ["ack-reconciler-hb-older"]
        assert set(nacked) == {"ack-reconciler-viol", "ack-reconciler-hb-newest"}

    def test_verify_end_to_end_requires_expected_violation_sha(self) -> None:
        writes: list[int] = []
        clock = [200.0]

        def _advance_clock() -> float:
            val = clock[0]
            clock[0] += 8.0
            return val

        batch_without_expected = {
            "monitoring_heartbeat_observed": True,
            "monitoring_incident_id": "inc-1",
            "ondemand_bridge_probe_observed": False,
            "freshest_bridge_heartbeat_epoch": None,
            "freshest_reconciler_heartbeat_epoch": 195.0,
            "main_check_violation_observed": False,
            "main_check_violation_count": 0,
            "main_check_violation_head_shas": [],
            "expected_violation_observed": False,
            "operational_messages_preserved": 0,
        }

        with (
            patch.object(
                verifier,
                "write_heartbeat_metric",
                side_effect=lambda **kw: writes.append(kw["value"]),
            ),
            patch.object(
                verifier,
                "inspect_subscription_batch",
                return_value=batch_without_expected,
            ),
            patch.object(verifier.time, "sleep", return_value=None),
            patch.object(verifier.time, "time", side_effect=_advance_clock),
        ):
            with pytest.raises(
                AlertVerificationError, match="main_check_violation envelope"
            ):
                verifier.verify_end_to_end_delivery(
                    project="cage-test-01",
                    subscription="cage-staging-alerts-verify",
                    token="tok",
                    timeout_seconds=15,
                    poll_interval_seconds=1,
                    require_bridge_heartbeat=False,
                    expected_violation_head_sha="5ebee1ed",
                )

        assert writes == [1, 0]

        writes.clear()
        batch_with_expected = {
            **batch_without_expected,
            "main_check_violation_observed": True,
            "main_check_violation_count": 1,
            "main_check_violation_head_shas": ["5ebee1edabcdef"],
            "expected_violation_observed": True,
        }
        with (
            patch.object(
                verifier,
                "write_heartbeat_metric",
                side_effect=lambda **kw: writes.append(kw["value"]),
            ),
            patch.object(
                verifier,
                "inspect_subscription_batch",
                return_value=batch_with_expected,
            ),
            patch.object(verifier.time, "sleep", return_value=None),
            patch.object(verifier.time, "time", return_value=300.0),
        ):
            report = verifier.verify_end_to_end_delivery(
                project="cage-test-01",
                subscription="cage-staging-alerts-verify",
                token="tok",
                timeout_seconds=15,
                poll_interval_seconds=1,
                require_bridge_heartbeat=False,
                expected_violation_head_sha="5ebee1ed",
            )

        assert report["main_check_violation_observed"] is True
        assert report["main_check_violation_count"] == 1
        assert report["main_check_violation_head_shas"] == ["5ebee1edabcdef"]
        assert report["expected_main_check_violation_sha"] == "5ebee1ed"
        assert report["periodic_reconciler_heartbeat_age_seconds"] is not None
        assert writes == [1, 0]

    def test_cli_parses_expect_main_check_violation_sha(self) -> None:
        args = verifier._build_parser().parse_args(
            [
                "--project",
                "cage-test-01",
                "--subscription",
                "cage-staging-alerts-verify",
                "--expect-main-check-violation-sha",
                "5ebee1ed",
            ]
        )
        assert args.expect_main_check_violation_sha == "5ebee1ed"

    def test_default_max_batches_reaches_heartbeat_beyond_500_backlog_messages(
        self,
    ) -> None:
        now_epoch = 1795402000.0
        now_iso = datetime.fromtimestamp(now_epoch, tz=timezone.utc).isoformat()

        def _backlog_batch(batch_idx: int) -> list[dict[str, Any]]:
            return [
                {
                    "ackId": f"ack-op-{batch_idx}-{i}",
                    "message": {
                        "messageId": f"msg-op-{batch_idx}-{i}",
                        "publishTime": now_iso,
                        "data": _b64_json(
                            {
                                "source": "compliance_bridge",
                                "alert_type": "critical_failure",
                                "audit_id": f"lula-audit-deadman-{batch_idx}-{i}",
                            }
                        ),
                    },
                }
                for i in range(40)
            ]

        tail_batch = [
            {
                "ackId": "ack-deep-tail-hb",
                "message": {
                    "messageId": "msg-deep-tail-hb",
                    "publishTime": now_iso,
                    "data": _b64_json(
                        {
                            "source": "compliance-bridge",
                            "alert_type": "heartbeat",
                            "timestamp": now_iso,
                        }
                    ),
                },
            }
        ]
        pulls = [0]
        released: list[str] = []

        def _fake_http(
            method: str,
            url: str,
            _token: str,
            payload: Any = None,
            timeout: float = 30.0,
        ) -> dict[str, Any]:
            if url.endswith(":pull"):
                idx = pulls[0]
                pulls[0] += 1
                if idx < 15:
                    return {"receivedMessages": _backlog_batch(idx)}
                if idx == 15:
                    return {"receivedMessages": tail_batch}
                return {"receivedMessages": []}
            if url.endswith(":modifyAckDeadline"):
                if payload["ackDeadlineSeconds"] == 0:
                    released.extend(payload["ackIds"])
                return {}
            raise AssertionError(f"Unexpected URL {url}")

        with patch.object(verifier, "_http_json", side_effect=_fake_http):
            res = verifier.inspect_subscription_batch(
                subscription_path=SUB_PATH,
                token="tok",
                trip_started_epoch=now_epoch - 5.0,
            )

        assert pulls[0] == 19
        assert res["freshest_bridge_heartbeat_epoch"] == pytest.approx(now_epoch)
        assert res["operational_messages_preserved"] == 600
        assert len(released) == 601

    def test_scan_terminates_cleanly_at_max_batches_and_wall_time_budget(
        self,
    ) -> None:
        now_epoch = 1795403000.0
        now_iso = datetime.fromtimestamp(now_epoch, tz=timezone.utc).isoformat()
        counter = [0]

        def _make_one() -> list[dict[str, Any]]:
            idx = counter[0]
            counter[0] += 1
            return [
                {
                    "ackId": f"ack-cap-{idx}",
                    "message": {
                        "messageId": f"msg-cap-{idx}",
                        "publishTime": now_iso,
                        "data": _b64_json({"source": "other", "seq": idx}),
                    },
                }
            ]

        pulls = [0]
        released: list[str] = []

        def _fake_http(
            method: str,
            url: str,
            _token: str,
            payload: Any = None,
            timeout: float = 30.0,
        ) -> dict[str, Any]:
            if url.endswith(":pull"):
                pulls[0] += 1
                return {"receivedMessages": _make_one()}
            if url.endswith(":modifyAckDeadline"):
                if payload["ackDeadlineSeconds"] == 0:
                    released.extend(payload["ackIds"])
                return {}
            raise AssertionError(f"Unexpected URL {url}")

        with patch.object(verifier, "_http_json", side_effect=_fake_http):
            res_batches = verifier.inspect_subscription_batch(
                subscription_path=SUB_PATH,
                token="tok",
                trip_started_epoch=now_epoch - 5.0,
                max_batches=4,
            )
        assert pulls[0] == 4
        assert res_batches["operational_messages_preserved"] == 4
        assert len(released) == 4

        pulls[0] = 0
        released.clear()
        ticks = iter([100.0, 140.0])

        def _monotonic() -> float:
            try:
                return next(ticks)
            except StopIteration:
                return 140.0

        with (
            patch.object(verifier, "_http_json", side_effect=_fake_http),
            patch.object(verifier.time, "monotonic", side_effect=_monotonic),
        ):
            res_time = verifier.inspect_subscription_batch(
                subscription_path=SUB_PATH,
                token="tok",
                trip_started_epoch=now_epoch - 5.0,
                max_batches=100,
                max_scan_seconds=35.0,
            )
        assert pulls[0] == 1
        assert res_time["operational_messages_preserved"] == 1
        assert len(released) == 1

    def test_scan_tolerates_transient_empty_shards_and_duplicate_batches(
        self,
    ) -> None:
        now_epoch = 1795404000.0
        now_iso = datetime.fromtimestamp(now_epoch, tz=timezone.utc).isoformat()
        op_msg = {
            "ackId": "ack-op-1",
            "message": {
                "messageId": "msg-op-1",
                "publishTime": now_iso,
                "data": _b64_json(
                    {"source": "compliance-bridge", "alert_type": "critical_failure"}
                ),
            },
        }
        dup_op_msg = {
            "ackId": "ack-op-1-redelivery",
            "message": {
                "messageId": "msg-op-1",
                "publishTime": now_iso,
                "data": _b64_json(
                    {"source": "compliance-bridge", "alert_type": "critical_failure"}
                ),
            },
        }
        tail_hb = {
            "ackId": "ack-tail-hb",
            "message": {
                "messageId": "msg-tail-hb",
                "publishTime": now_iso,
                "data": _b64_json(
                    {
                        "source": "compliance-bridge",
                        "alert_type": "heartbeat",
                        "timestamp": now_iso,
                    }
                ),
            },
        }

        pulls = [0]
        released: list[str] = []

        def _fake_http(
            method: str,
            url: str,
            _token: str,
            payload: Any = None,
            timeout: float = 30.0,
        ) -> dict[str, Any]:
            if url.endswith(":pull"):
                idx = pulls[0]
                pulls[0] += 1
                assert payload["maxMessages"] == 200
                if idx == 0:
                    return {"receivedMessages": [op_msg]}
                if idx == 1:
                    return {"receivedMessages": []}
                if idx == 2:
                    return {"receivedMessages": [dup_op_msg]}
                if idx == 3:
                    return {"receivedMessages": [tail_hb]}
                return {"receivedMessages": []}
            if url.endswith(":modifyAckDeadline"):
                assert payload["ackDeadlineSeconds"] in (0, 120)
                if payload["ackDeadlineSeconds"] == 0:
                    released.extend(payload["ackIds"])
                return {}
            raise AssertionError(f"Unexpected URL {url}")

        with patch.object(verifier, "_http_json", side_effect=_fake_http):
            res = verifier.inspect_subscription_batch(
                subscription_path=SUB_PATH,
                token="tok",
                trip_started_epoch=now_epoch - 5.0,
            )

        assert pulls[0] == 7
        assert res["freshest_bridge_heartbeat_epoch"] == pytest.approx(now_epoch)
        assert res["operational_messages_preserved"] == 1
        assert set(released) == {"ack-op-1", "ack-op-1-redelivery", "ack-tail-hb"}

    def test_scan_treats_long_poll_timeout_as_drained_queue(self) -> None:
        import urllib.error

        now_epoch = 1795405000.0
        now_iso = datetime.fromtimestamp(now_epoch, tz=timezone.utc).isoformat()
        tail_hb = {
            "ackId": "ack-longpoll-hb",
            "message": {
                "messageId": "msg-longpoll-hb",
                "publishTime": now_iso,
                "data": _b64_json(
                    {
                        "source": "compliance-bridge",
                        "alert_type": "heartbeat",
                        "timestamp": now_iso,
                    }
                ),
            },
        }

        def _wrapped_timeout() -> AlertVerificationError:
            try:
                raise urllib.error.URLError(
                    TimeoutError("The read operation timed out")
                )
            except urllib.error.URLError as exc:
                try:
                    raise AlertVerificationError(f"Network error: {exc}") from exc
                except AlertVerificationError as wrapped:
                    return wrapped

        pulls = [0]
        released: list[str] = []

        def _fake_http(
            method: str,
            url: str,
            _token: str,
            payload: Any = None,
            timeout: float = 30.0,
        ) -> dict[str, Any]:
            if url.endswith(":pull"):
                idx = pulls[0]
                pulls[0] += 1
                assert payload["returnImmediately"] is False
                assert timeout == pytest.approx(6.0)
                if idx == 0:
                    return {"receivedMessages": [tail_hb]}
                raise _wrapped_timeout()
            if url.endswith(":modifyAckDeadline"):
                if payload["ackDeadlineSeconds"] == 0:
                    released.extend(payload["ackIds"])
                return {}
            raise AssertionError(f"Unexpected URL {url}")

        with patch.object(verifier, "_http_json", side_effect=_fake_http):
            res = verifier.inspect_subscription_batch(
                subscription_path=SUB_PATH,
                token="tok",
                trip_started_epoch=now_epoch - 5.0,
            )

        assert pulls[0] == 2
        assert res["freshest_bridge_heartbeat_epoch"] == pytest.approx(now_epoch)
        assert released == ["ack-longpoll-hb"]

        def _non_timeout_error(*_args: Any, **_kw: Any) -> dict[str, Any]:
            raise AlertVerificationError("HTTP 500 calling POST")

        with patch.object(verifier, "_http_json", side_effect=_non_timeout_error):
            with pytest.raises(AlertVerificationError, match="HTTP 500"):
                verifier.inspect_subscription_batch(
                    subscription_path=SUB_PATH,
                    token="tok",
                    trip_started_epoch=now_epoch - 5.0,
                )
