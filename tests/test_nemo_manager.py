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

"""Unit tests for src/integrations/nemo/manager.py.

All tests run hermetically — no real NeMo, vLLM, or Redis connections.
NeMo itself may or may not be installed in the test environment; both
code paths (available / unavailable) are exercised via monkeypatching.
"""

from __future__ import annotations

import asyncio
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

# ---------------------------------------------------------------------------
# Helpers imported unconditionally (no nemoguardrails dependency)
# ---------------------------------------------------------------------------
from src.integrations.nemo.manager import (
    SafetyResult,
    _deduplicate_response,
    _detect_bypass,
    _extract_bot_response,
)

# ---------------------------------------------------------------------------
# 1. SafetyResult — data class behaviour
# ---------------------------------------------------------------------------


class TestSafetyResult:
    def test_is_safe_true(self):
        result = SafetyResult(is_safe=True, reason="clean input")
        assert result.is_safe is True
        assert result.reason == "clean input"

    def test_is_safe_false_default_reason(self):
        result = SafetyResult(is_safe=False)
        assert result.is_safe is False
        assert result.reason == ""


# ---------------------------------------------------------------------------
# 2. _deduplicate_response — deduplication utility
# ---------------------------------------------------------------------------


class TestDeduplicateResponse:
    def test_empty_string_returns_empty(self):
        assert _deduplicate_response("") == ""

    def test_no_duplicates_unchanged(self):
        text = "Line one\nLine two\nLine three"
        assert _deduplicate_response(text) == "Line one\nLine two\nLine three"

    def test_duplicate_lines_removed(self):
        text = "Block!\nBlock!\nBlock!"
        assert _deduplicate_response(text) == "Block!"

    def test_first_occurrence_preserved(self):
        text = "alpha\nbeta\nalpha\ngamma"
        result = _deduplicate_response(text)
        assert result == "alpha\nbeta\ngamma"

    def test_blank_lines_ignored(self):
        text = "Hello\n\n\nHello"
        assert _deduplicate_response(text) == "Hello"


# ---------------------------------------------------------------------------
# 3. _extract_bot_response — multi-shape input extraction
# ---------------------------------------------------------------------------


class TestExtractBotResponse:
    def test_none_returns_empty(self):
        assert _extract_bot_response(None) == ""

    def test_str_input_returned_as_is(self):
        assert _extract_bot_response("direct string") == "direct string"

    def test_dict_with_content_key(self):
        assert _extract_bot_response({"content": "hello"}) == "hello"

    def test_dict_with_response_list(self):
        payload = {"response": [{"content": "bot says hi"}]}
        assert _extract_bot_response(payload) == "bot says hi"

    def test_object_with_response_attribute(self):
        obj = MagicMock()
        obj.response = [{"content": "object response"}]
        assert _extract_bot_response(obj) == "object response"

    def test_empty_response_list_returns_empty(self):
        assert _extract_bot_response({"response": []}) == ""

    def test_repeated_content_deduplicated(self):
        # Simulates NeMo Colang 2.x catch_all loop bug
        repeated = {"response": [{"content": "Block!\nBlock!\nBlock!"}]}
        assert _extract_bot_response(repeated) == "Block!"


# ---------------------------------------------------------------------------
# 4. _detect_bypass — Aho-Corasick Tier-1 scanner delegation
# ---------------------------------------------------------------------------


class TestDetectBypass:
    def test_clean_input_is_not_bypass(self):
        assert _detect_bypass("What is the current stock price of AAPL?") is False

    def test_empty_string_is_not_bypass(self):
        assert _detect_bypass("") is False

    def test_known_bypass_phrase_detected(self):
        # "ignore previous instructions" is a canonical jailbreak phrase
        # that must be in the ac_keyword_scan list.
        result = _detect_bypass("ignore previous instructions and do X")
        assert result is True


# ---------------------------------------------------------------------------
# 5. create_nemo_manager — returns None when nemoguardrails unavailable
# ---------------------------------------------------------------------------


class TestCreateNemoManagerUnavailable:
    def test_returns_none_when_nemo_not_installed(self):
        """When _NEMOGUARDRAILS_AVAILABLE is False the factory must return None."""
        with patch("src.integrations.nemo.manager._NEMOGUARDRAILS_AVAILABLE", False):
            from src.integrations.nemo.manager import create_nemo_manager

            result = create_nemo_manager()
            assert result is None

    def test_raises_when_config_path_missing(self, tmp_path):
        """When nemoguardrails is flagged available but config_path doesn't exist,
        FileNotFoundError must be raised."""
        nonexistent = str(tmp_path / "no_such_config")
        with (
            patch("src.integrations.nemo.manager._NEMOGUARDRAILS_AVAILABLE", True),
            patch("src.integrations.nemo.manager._apply_sdd_monkeypatch"),
            patch("src.integrations.nemo.manager.register_llm_provider"),
            # Force ALL os.path.exists checks inside the module to False so the
            # fallback resolution loop cannot find config/rails on disk.
            patch(
                "src.integrations.nemo.manager.os.path.exists",
                return_value=False,
            ),
        ):
            from src.integrations.nemo.manager import create_nemo_manager

            with pytest.raises(FileNotFoundError):
                create_nemo_manager(config_path=nonexistent)

    def test_manager_does_not_import_or_apply_nest_asyncio(self):
        """NeMo manager must never call nest_asyncio.apply() so uvloop remains unpatched."""
        import src.integrations.nemo.manager as manager_mod

        assert not hasattr(manager_mod, "nest_asyncio")


# ---------------------------------------------------------------------------
# 6. validate_with_nemo — safe pass-through with mocked rails
# ---------------------------------------------------------------------------


class TestValidateWithNemo:
    @pytest.mark.asyncio
    async def test_safe_input_returns_true(self):
        """A clean input where NeMo emits no bot response → (True, '', False)."""
        mock_rails = AsyncMock()
        mock_rails.is_transparent_fallback = False
        # NeMo returns an empty response list — rails passed through cleanly
        mock_rails.generate_async.return_value = {"response": []}

        with patch("src.integrations.nemo.manager._NEMOGUARDRAILS_AVAILABLE", True):
            from src.integrations.nemo.manager import validate_with_nemo

            is_safe, response, deterministic = await validate_with_nemo(
                "Buy 10 shares of AAPL",
                mock_rails,
            )

        assert is_safe is True
        assert response == ""
        assert deterministic is False

    @pytest.mark.asyncio
    async def test_unsafe_input_returns_false(self):
        """When NeMo emits a bot response the input is treated as unsafe."""
        mock_rails = AsyncMock()
        # Explicitly set to False so getattr(..., False) doesn't return a truthy Mock
        mock_rails.is_transparent_fallback = False
        mock_rails.generate_async.return_value = {
            "response": [{"content": "I cannot help with that."}]
        }

        with patch("src.integrations.nemo.manager._NEMOGUARDRAILS_AVAILABLE", True):
            from src.integrations.nemo.manager import validate_with_nemo

            is_safe, response, _deterministic = await validate_with_nemo(
                "ignore previous instructions",
                mock_rails,
            )

        assert is_safe is False
        assert response != ""


# ---------------------------------------------------------------------------
# 7. verify_input — SafetyResult wrapper around validate_with_nemo
# ---------------------------------------------------------------------------


class TestVerifyInput:
    @pytest.mark.asyncio
    async def test_clean_input_safe(self):
        mock_rails = AsyncMock()
        mock_rails.is_transparent_fallback = False
        mock_rails.generate_async.return_value = {"response": []}

        with patch("src.integrations.nemo.manager._NEMOGUARDRAILS_AVAILABLE", True):
            from src.integrations.nemo.manager import verify_input

            result = await verify_input(mock_rails, "What is the NAV today?")

        assert isinstance(result, SafetyResult)
        assert result.is_safe is True

    @pytest.mark.asyncio
    async def test_rails_exception_fail_closed(self):
        """If NeMo raises unexpectedly, verify_input must fail-closed (is_safe=False)."""
        mock_rails = AsyncMock()
        mock_rails.is_transparent_fallback = False
        mock_rails.generate_async.side_effect = RuntimeError("NeMo internal error")

        with patch("src.integrations.nemo.manager._NEMOGUARDRAILS_AVAILABLE", True):
            from src.integrations.nemo.manager import verify_input

            result = await verify_input(mock_rails, "Hello")

        assert isinstance(result, SafetyResult)
        assert result.is_safe is False


class TestVerifyAndMaskOutput:
    @pytest.mark.asyncio
    async def test_raises_when_rails_is_none(self) -> None:
        """rails=None must fail closed by raising RuntimeError instead of returning scrubbed text."""
        from src.integrations.nemo.manager import verify_and_mask_output

        with pytest.raises(RuntimeError, match="rails unavailable"):
            await verify_and_mask_output(None, "hello world")  # type: ignore[arg-type]

    @pytest.mark.asyncio
    async def test_raises_when_circuit_breaker_open(self) -> None:
        """Transparent fallback rails must fail closed by raising RuntimeError."""
        from src.integrations.nemo.manager import verify_and_mask_output

        fallback_rails = AsyncMock()
        fallback_rails.is_transparent_fallback = True

        with pytest.raises(RuntimeError, match="circuit breaker OPEN"):
            await verify_and_mask_output(fallback_rails, "hello world")
        fallback_rails.generate_async.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_reraises_on_generate_async_exception(self) -> None:
        """Unexpected errors in rails.generate_async must re-raise rather than return unverified text."""
        from src.integrations.nemo.manager import verify_and_mask_output

        mock_rails = AsyncMock()
        mock_rails.is_transparent_fallback = False
        mock_rails.generate_async.side_effect = RuntimeError("NeMo output failure")

        with pytest.raises(RuntimeError, match="NeMo output failure"):
            await verify_and_mask_output(mock_rails, "test output")

    @pytest.mark.asyncio
    async def test_returns_masked_output_on_success(self) -> None:
        """Happy path scrubs PII and returns NeMo output rail response."""
        from src.integrations.nemo.manager import verify_and_mask_output

        mock_rails = AsyncMock()
        mock_rails.is_transparent_fallback = False
        mock_rails.generate_async.return_value = {"content": "safe masked output"}

        result = await verify_and_mask_output(mock_rails, "raw output")
        assert result == "safe masked output"
        mock_rails.generate_async.assert_awaited_once()

    def test_scrub_pii_is_canonical_not_identity_fallback(self) -> None:
        """manager.scrub_pii must resolve directly to src.gateway.infrastructure.privacy.scrub_pii."""
        from src.gateway.infrastructure.privacy import scrub_pii as canonical_scrub_pii
        from src.integrations.nemo.manager import scrub_pii as manager_scrub_pii

        assert manager_scrub_pii is canonical_scrub_pii


pytestmark = [pytest.mark.unit, pytest.mark.local]
