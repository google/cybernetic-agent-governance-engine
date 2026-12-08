#!/usr/bin/env python3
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
EU_ECB compliance posture checks.

Validates:
  1. EU AI Act Lula manifest YAML structure (component-definition key present)
  2. GDPR Art. 44 data residency (eu-prod.tfvars region starts with europe-)
  3. DORA Art. 10 audit logging (eu-dev.tfvars has enforce_in_dev and enable_audit_logging)
  4. Structured SR 26-2 telemetry suppression sentinel in EU threshold files
  5. ISO 42001 universal Lula manifests (skipped when --skip-universal is set)

Exit codes:
  0 — all checks pass
  1 — any check fails
"""

from __future__ import annotations

import sys

if __package__:
    from scripts import _posture_checks
else:
    import _posture_checks  # type: ignore[import-not-found,no-redef]


def check_eu_ai_act_manifests() -> list[str]:
    """Check EU AI Act Lula manifest YAML structure."""
    return _posture_checks.check_lula_yaml_manifests(
        "lula-validation-eu-*.yaml", "EU AI Act"
    )


def check_gdpr_residency() -> list[str]:
    """Check GDPR Art. 44 data residency in eu-prod.tfvars."""
    return _posture_checks.check_tfvars_residency(
        "infra/targets/gcp-gke/eu-prod.tfvars",
        expected_region_prefix="europe-",
        expected_jurisdiction="EU_ECB",
        regulation_label="GDPR Art. 44",
    )


def check_dora_logging() -> list[str]:
    """Check DORA Art. 10 audit logging in eu-dev.tfvars."""
    return _posture_checks.check_tfvars_dev_logging(
        "infra/targets/gcp-gke/eu-dev.tfvars",
        "DORA Art. 10",
    )


def check_sr262_sentinel() -> list[str]:
    """Check structured SR 26-2 telemetry suppression sentinel in EU threshold files."""
    return _posture_checks.check_sr262_sentinel(
        lambda name: "eu" in name.lower(),
        "EU",
    )


def check_iso42001_universal_manifests(region_context: str = "EU_ECB") -> list[str]:
    """Check ISO 42001 universal Lula manifests have component-definition key."""
    return _posture_checks.check_iso42001_universal_manifests(region_context)


def main(argv: list[str] | None = None) -> int:
    """Run EU_ECB compliance posture checks."""
    args = _posture_checks.parse_posture_args("EU_ECB compliance posture checks", argv)
    all_errors: list[str] = []

    print("=== EU AI Act Lula manifest structure ===")
    all_errors.extend(check_eu_ai_act_manifests())

    print()
    print("=== GDPR Art. 44 data residency ===")
    all_errors.extend(check_gdpr_residency())

    print()
    print("=== DORA Art. 10 audit logging ===")
    all_errors.extend(check_dora_logging())

    print()
    print("=== SR 26-2 telemetry suppression sentinel ===")
    all_errors.extend(check_sr262_sentinel())

    if not args.skip_universal:
        print()
        print("=== ISO 42001 universal Lula manifests (EU_ECB context) ===")
        all_errors.extend(check_iso42001_universal_manifests("EU_ECB"))

    if all_errors:
        print()
        print("FAILURES:")
        for e in all_errors:
            print(f"  ERROR: {e}")
        return 1

    print()
    print("All EU_ECB compliance posture checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
