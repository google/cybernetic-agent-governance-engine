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
APAC_MAS compliance posture checks.

Validates:
  1. MAS FEAT Lula manifest YAML structure (component-definition key present)
  2. MAS TRM §4.2 data residency (apac-prod.tfvars region starts with asia-)
  3. MAS Notice 655 audit logging (apac-dev.tfvars has enforce_in_dev and enable_audit_logging)
  4. Structured SR 26-2 telemetry suppression sentinel in APAC threshold files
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


def check_mas_feat_manifests() -> list[str]:
    """Check MAS FEAT Lula manifest YAML structure."""
    return _posture_checks.check_lula_yaml_manifests(
        "lula-validation-mas-*.yaml", "MAS FEAT"
    )


def check_mas_trm_residency() -> list[str]:
    """Check MAS TRM §4.2 data residency in apac-prod.tfvars."""
    return _posture_checks.check_tfvars_residency(
        "infra/targets/gcp-gke/apac-prod.tfvars",
        expected_region_prefix="asia-",
        expected_jurisdiction="APAC_MAS",
        regulation_label="MAS TRM §4.2",
    )


def check_mas_notice655_logging() -> list[str]:
    """Check MAS Notice 655 audit logging in apac-dev.tfvars."""
    return _posture_checks.check_tfvars_dev_logging(
        "infra/targets/gcp-gke/apac-dev.tfvars",
        "MAS Notice 655",
    )


def check_sr262_sentinel() -> list[str]:
    """Check structured SR 26-2 telemetry suppression sentinel in APAC threshold files."""
    return _posture_checks.check_sr262_sentinel(
        lambda name: "apac" in name.lower() or "mas" in name.lower(),
        "APAC",
    )


def check_iso42001_universal_manifests(region_context: str = "APAC_MAS") -> list[str]:
    """Check ISO 42001 universal Lula manifests have component-definition key."""
    return _posture_checks.check_iso42001_universal_manifests(region_context)


def main(argv: list[str] | None = None) -> int:
    """Run APAC_MAS compliance posture checks."""
    args = _posture_checks.parse_posture_args(
        "APAC_MAS compliance posture checks", argv
    )
    all_errors: list[str] = []

    print("=== MAS FEAT Lula manifest structure ===")
    all_errors.extend(check_mas_feat_manifests())

    print()
    print("=== MAS TRM §4.2 data residency ===")
    all_errors.extend(check_mas_trm_residency())

    print()
    print("=== MAS Notice 655 audit logging ===")
    all_errors.extend(check_mas_notice655_logging())

    print()
    print("=== SR 26-2 telemetry suppression sentinel ===")
    all_errors.extend(check_sr262_sentinel())

    if not args.skip_universal:
        print()
        print("=== ISO 42001 universal Lula manifests (APAC_MAS context) ===")
        all_errors.extend(check_iso42001_universal_manifests("APAC_MAS"))

    if all_errors:
        print()
        print("FAILURES:")
        for e in all_errors:
            print(f"  ERROR: {e}")
        return 1

    print()
    print("All APAC_MAS compliance posture checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
