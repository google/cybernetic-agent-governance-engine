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

"""
Test suite for code audit remediation fixes.

Validates fixes for the 7 issues discovered during documentation audit:
1. FTRA acronym (verified already correct)
2. AgwAdapter fail-closed authentication (SECURITY)
3. Empty BoundingContractConfig validation (SECURITY)
4. Healthcare plugin entry point (verified already present)
5. Stage migration completion
6. adapt_legacy_violations_to_findings documentation
7. Terminal registry v3.0 schema compliance (SECURITY)
"""

import json
from pathlib import Path

import pytest

from src.cage_finance.safety.bounding.contract import (
    BoundingContractConfig,
    BoundingContractEnforcer,
)
from src.compliance_bridge.oidc_verifier import OidcVerifier


# Issue #2: Out-of-band OIDC verifier fail-closed authentication
@pytest.mark.asyncio
@pytest.mark.local
async def test_oidc_verifier_fails_closed_on_empty_token():
    """Verify OidcVerifier rejects empty tokens fail-closed."""
    verifier = OidcVerifier()
    valid, claims, err = await verifier.verify_token("")
    assert valid is False
    assert claims == {}
    assert "empty" in err


@pytest.mark.asyncio
@pytest.mark.local
async def test_oidc_verifier_fails_closed_on_unverified_token():
    """Verify OidcVerifier rejects malformed or unconfigured OIDC tokens fail-closed."""
    verifier = OidcVerifier()
    valid, claims, err = await verifier.verify_token("fake-jwt-token")
    assert valid is False
    assert claims == {}
    assert err != ""


# Issue #3: Empty BoundingContractConfig validation
@pytest.mark.local
def test_empty_bounding_contract_config_rejected():
    """Verify BoundingContractEnforcer rejects empty configuration (fail-safe)."""
    # Empty config (no whitelists) should raise ValueError
    empty_config = BoundingContractConfig()

    with pytest.raises(ValueError, match="must specify at least one of"):
        BoundingContractEnforcer(empty_config)


@pytest.mark.local
def test_bounding_contract_requires_at_least_one_whitelist():
    """Verify at least one critical whitelist must be populated."""
    # Only allowed_instruments populated - should succeed
    config_with_instruments = BoundingContractConfig(
        allowed_instruments={"AAPL", "MSFT"}
    )
    enforcer = BoundingContractEnforcer(config_with_instruments)
    assert enforcer.config.allowed_instruments == {"AAPL", "MSFT"}

    # Only allowed_venues populated - should succeed
    config_with_venues = BoundingContractConfig(allowed_venues={"NYSE", "NASDAQ"})
    enforcer = BoundingContractEnforcer(config_with_venues)
    assert enforcer.config.allowed_venues == {"NYSE", "NASDAQ"}


# Issue #7: Terminal registry v3.0 schema compliance
@pytest.mark.unit
@pytest.mark.local
def test_terminal_registry_version_3_0():
    """Verify terminal registry uses v3.0 schema format."""
    registry_path = Path("config/ftra/terminal_registry.json")

    with open(registry_path) as f:
        registry = json.load(f)

    # Version must be 3.0 (not 2.0)
    assert registry["version"] == "3.0", "Registry must use v3.0 schema"

    # v3.0 requires domain field
    assert "domain" in registry, "v3.0 schema requires domain field"
    assert registry["domain"] == "finance"

    # Serial must be >= 2 (incremented from v2.0)
    assert registry["serial"] >= 2, "Serial must increment on version upgrade"

    # v3.0 schema-required fields
    assert "issued_at" in registry
    assert "expires_at" in registry
    assert "terminals" in registry


# Issue #1: FTRA acronym verification
@pytest.mark.unit
@pytest.mark.local
def test_ftra_acronym_documentation_consistency():
    """Verify FTRA is consistently expanded as 'Forward-Looking Trajectory Reachability Analyzer'."""
    # This is a documentation audit - code grep found zero instances of the incorrect expansion
    # Test verifies the correct expansion is used in key source files

    from src.gateway.governance import ftra

    # Verify FTRA module docstring has correct expansion
    assert ftra.__doc__ is not None
    assert "Forward-Looking Trajectory Reachability Analyzer" in ftra.__doc__

    # Verify source file comments have correct expansion
    import inspect

    ftra_source = inspect.getsourcefile(ftra)
    assert ftra_source is not None

    with open(ftra_source.replace("__init__.py", "../constants.py")) as f:
        constants_content = f.read()
        # constants.py line 204 has the docstring with correct expansion
        assert "Forward-Looking Trajectory Reachability Analyzer" in constants_content
        assert (
            "Financial Trading" not in constants_content
        )  # Verify wrong expansion absent


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
