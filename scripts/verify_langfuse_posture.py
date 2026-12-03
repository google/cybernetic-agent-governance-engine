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
Langfuse posture verification script.

Verifies that Langfuse credentials are correctly isolated between
the cage-project (observability) and cage-compliance (compliance) postures.

Usage:
    python scripts/verify_langfuse_posture.py [--dry-run] [--posture development|staging|production]

Environment variables (live check; a dry-run only checks they are set):
    LANGFUSE_PROJECT_ID            Project the core keys must reach, and the compliance keys must not
    LANGFUSE_COMPLIANCE_PROJECT_ID Project the compliance keys must reach, and the core keys must not

Exit codes:
    0 — all checks pass
    1 — any check fails
"""

import argparse
import base64
import json
import os
import sys
from urllib.error import URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

# Required env vars for each posture
BASE_REQUIRED_VARS = [
    "GOOGLE_CLOUD_PROJECT",
    "GOOGLE_CLOUD_LOCATION",
    "LANGFUSE_HOST",
    "LANGFUSE_PUBLIC_KEY",
    "LANGFUSE_SECRET_KEY",
    "LANGFUSE_COMPLIANCE_HOST",
    "LANGFUSE_COMPLIANCE_PUBLIC_KEY",
    "LANGFUSE_COMPLIANCE_SECRET_KEY",
]
PROD_EXTRA_VARS = ["LANGFUSE_COMPLIANCE_PROJECT_ID"]
# The live check compares what each key pair can reach with both projects,
# so it needs both IDs in every posture: without one, half of it cannot run.
LIVE_EXTRA_VARS = ["LANGFUSE_PROJECT_ID", "LANGFUSE_COMPLIANCE_PROJECT_ID"]


def check_env_vars(posture: str, *, live: bool = False) -> bool:
    required = BASE_REQUIRED_VARS[:]
    if posture in {"staging", "production"}:
        required.extend(PROD_EXTRA_VARS)
    if live:
        required.extend(v for v in LIVE_EXTRA_VARS if v not in required)
    missing = [v for v in required if not os.getenv(v)]
    if missing:
        print(
            f"❌ Missing required environment variables for [{posture.upper()}]: {', '.join(missing)}"
        )
        return False
    print(f"✅ All required environment variables for [{posture.upper()}] are present.")
    return True


def query_langfuse_projects(host: str, pub_key: str, secret_key: str) -> list | None:
    """Query Langfuse /api/public/projects using Basic Auth via urllib."""
    url = f"{host.rstrip('/')}/api/public/projects"
    if urlparse(url).scheme not in {"http", "https"}:
        print(f"⚠️  Invalid URL scheme for Langfuse host: {host!r}")
        return None
    auth_str = f"{pub_key}:{secret_key}"
    b64_auth = base64.b64encode(auth_str.encode()).decode()
    req = Request(url)
    req.add_header("Authorization", f"Basic {b64_auth}")
    try:
        with urlopen(req, timeout=5) as response:  # nosec B310  # scheme validated to http/https above
            if response.status == 200:
                data = json.loads(response.read().decode())
                return [p["id"] for p in data.get("data", [])]
            print(f"⚠️  HTTP {response.status} from {host}")
            return None
    except URLError as e:
        print(f"⚠️  Connection failed for {host}: {e}")
        return None
    except Exception as e:
        print(f"⚠️  Unexpected error querying {host}: {e}")
        return None


def verify_live_isolation() -> bool:
    """Each key pair must reach its own project and not the other one.

    Both halves always run. Before #636 the check skipped the compliance half,
    and passed, whenever ``LANGFUSE_COMPLIANCE_PROJECT_ID`` was unset.
    """
    core_project_id = os.getenv("LANGFUSE_PROJECT_ID", "")
    compliance_project_id = os.getenv("LANGFUSE_COMPLIANCE_PROJECT_ID", "")
    if not core_project_id or not compliance_project_id:
        print(
            "❌ LANGFUSE_PROJECT_ID and LANGFUSE_COMPLIANCE_PROJECT_ID must both be set "
            "for the live isolation check."
        )
        return False

    print("🔄 Querying live Langfuse APIs for cross-contamination verification...")
    core_projects = query_langfuse_projects(
        os.getenv("LANGFUSE_HOST", ""),
        os.getenv("LANGFUSE_PUBLIC_KEY", ""),
        os.getenv("LANGFUSE_SECRET_KEY", ""),
    )
    comp_projects = query_langfuse_projects(
        os.getenv("LANGFUSE_COMPLIANCE_HOST", ""),
        os.getenv("LANGFUSE_COMPLIANCE_PUBLIC_KEY", ""),
        os.getenv("LANGFUSE_COMPLIANCE_SECRET_KEY", ""),
    )

    if core_projects is None or comp_projects is None:
        print(
            "❌ Could not complete live validation — connection or authentication failure."
        )
        return False

    success = True

    if core_project_id in core_projects and compliance_project_id not in core_projects:
        print(f"✅ Core credentials correctly map only to '{core_project_id}'")
    else:
        print(
            f"❌ Core credentials isolation breach! Accessible projects: {core_projects}"
        )
        success = False

    if compliance_project_id in comp_projects and core_project_id not in comp_projects:
        print(
            f"✅ Compliance credentials correctly map only to '{compliance_project_id}'"
        )
    else:
        print(
            f"❌ Compliance credentials isolation breach! Accessible projects: {comp_projects}"
        )
        success = False

    return success


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Verify Langfuse credential isolation between postures."
    )
    parser.add_argument(
        "--posture",
        choices=["development", "staging", "production"],
        default=os.getenv("POSTURE", "development"),
        help="Environment posture to validate (default: $POSTURE or 'development')",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Skip live API calls; only verify env vars are set",
    )
    args = parser.parse_args()

    print(
        f"📋 Langfuse posture validation — [{args.posture.upper()}] (dry-run: {args.dry_run})"
    )
    print("-" * 60)

    if not check_env_vars(args.posture, live=not args.dry_run):
        sys.exit(1)

    if not args.dry_run:
        from pathlib import Path

        repo_root = str(Path(__file__).resolve().parent.parent)
        if repo_root not in sys.path:
            sys.path.insert(0, repo_root)
        from scripts.live_execution_provenance import (
            GcpIdentityGuardError,
            assert_live_cli_identity_and_provenance,
        )

        try:
            provenance = assert_live_cli_identity_and_provenance(
                live_flags=("--verify-langfuse-posture", args.posture),
                require_adc=False,
                require_gcloud=(sys.platform == "darwin"),
            )
        except GcpIdentityGuardError as exc:
            print(f"❌ {exc}", file=sys.stderr)
            sys.exit(2)

        if not verify_live_isolation():
            print("-" * 60)
            print(
                "❌ Validation FAILED: Posture isolation boundaries breached or unreachable."
            )
            sys.exit(1)
        print(
            f"[DISCLOSURE] host_posture={provenance['host_posture']} "
            f"os={provenance['host_os']} "
            f"gcloud_principal={provenance['gcloud_effective_principal']}"
        )

    print("-" * 60)
    print("🚀 Validation PASSED: Langfuse posture configuration is correctly isolated.")
    sys.exit(0)


if __name__ == "__main__":
    main()
