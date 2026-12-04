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

"""Read-back regression guards for CM-10/SA-4/SA-9 model license and IP policy (POAM-2026-261)."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

import pytest

pytestmark = [
    pytest.mark.unit,
    pytest.mark.local,
]

REPO_ROOT = Path(__file__).resolve().parents[2]
MANIFEST_PATH = REPO_ROOT / "config" / "model_hashes.json"
POLICY_DOC_PATH = (
    REPO_ROOT / "docs" / "compliance" / "universal" / "MODEL_CARD_REVIEW.md"
)
TFVARS_DIR = REPO_ROOT / "infra" / "targets" / "gcp-gke"

VALID_US_FED_CM10_STATUSES = frozenset(
    {
        "approved_open_source",
        "provisional_conditional_sa4_origin_review",
        "provisional_blocked_pending_ao_legal_and_origin_review",
        "provisional_requires_legal_and_attribution_review",
        "provisional_requires_legal_and_flowdown_review",
    }
)
VALID_DIGEST_BINDING_STATUSES = frozenset(
    {
        "unpinned_placeholder_blocks_mirror",
        "uv_lock_pinned",
    }
)


def _strip_gs_model_prefix(raw: str) -> str:
    """Normalize gs://<bucket>/org/model URIs to org/model manifest keys."""
    m = re.match(r"^gs://[^/]+/(.+)$", raw.strip())
    return m.group(1).strip("/") if m else raw.strip()


def _discover_tfvars_models() -> set[str]:
    models: set[str] = set()
    var_names = (
        "model_fast",
        "model_reasoning",
        "served_model_fast",
        "served_model_reasoning",
        "vllm_model_path",
    )
    pattern = re.compile(
        r"^(?:" + "|".join(var_names) + r')\s*=\s*"([^"]+)"',
        re.MULTILINE,
    )
    for tfvars in sorted(TFVARS_DIR.glob("*.tfvars")):
        text = tfvars.read_text(encoding="utf-8")
        for match in pattern.finditer(text):
            models.add(_strip_gs_model_prefix(match.group(1)))

    # Also read gcp-gke/variables.tf default values for served_model_* / model_*
    vars_tf = (TFVARS_DIR / "variables.tf").read_text(encoding="utf-8")
    for var_name in (
        "model_fast",
        "model_reasoning",
        "served_model_fast",
        "served_model_reasoning",
    ):
        block = re.search(
            rf'variable\s+"{var_name}"\s*\{{(.*?)\n\}}', vars_tf, re.DOTALL
        )
        assert block is not None, f"Expected variable {var_name!r} in variables.tf"
        default_m = re.search(r'default\s*=\s*"([^"]+)"', block.group(1))
        if default_m:
            models.add(_strip_gs_model_prefix(default_m.group(1)))

    return models


def test_every_configured_tfvars_model_has_cm10_license_metadata_and_policy_doc_entry() -> (
    None
):
    """POAM-2026-261: all active tfvars/default models appear in config/model_hashes.json and MODEL_CARD_REVIEW.md."""
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    manifest_models = {k: v for k, v in manifest.items() if not k.startswith("_")}

    configured = _discover_tfvars_models()
    assert configured, "Expected configured models in infra/targets/gcp-gke/*.tfvars"
    assert configured <= set(manifest_models), (
        f"Configured Terraform models missing from config/model_hashes.json: "
        f"{sorted(configured - set(manifest_models))}"
    )

    # Zero dangling legacy path references
    raw_manifest_text = MANIFEST_PATH.read_text(encoding="utf-8")
    assert "docs/MODEL_CARD_REVIEW.md" not in raw_manifest_text
    assert POLICY_DOC_PATH.is_file()
    policy_text = POLICY_DOC_PATH.read_text(encoding="utf-8")

    for section in ("## 3.", "## 4.", "## 5."):
        assert section in policy_text, f"Missing {section} in MODEL_CARD_REVIEW.md"

    for model_id, entry in manifest_models.items():
        assert isinstance(entry, dict), f"{model_id} manifest entry must be a JSON dict"
        for required_key in (
            "_license",
            "_license_spdx",
            "_digest_binding_status",
            "_us_fed_cm10_status",
            "_us_fed_cm10_rationale",
            "_training_data_provenance_status",
            "_review_doc",
        ):
            val = entry.get(required_key)
            assert isinstance(val, str) and val.strip(), (
                f"{model_id} missing required CM-10/IP metadata field {required_key!r}"
            )
        assert entry["_digest_binding_status"] in VALID_DIGEST_BINDING_STATUSES
        assert entry["_us_fed_cm10_status"] in VALID_US_FED_CM10_STATUSES
        # Unpinned placeholder weight entries cannot carry a settled/non-provisional status
        has_placeholders = any(
            not k.startswith("_") and v == "PLACEHOLDER_REQUIRES_SECURITY_REVIEW"
            for k, v in entry.items()
        )
        if has_placeholders:
            assert (
                entry["_digest_binding_status"] == "unpinned_placeholder_blocks_mirror"
            )
            assert entry["_us_fed_cm10_status"].startswith("provisional_"), (
                f"{model_id} carries unpinned placeholder digests so _us_fed_cm10_status must be provisional_*"
            )
        assert entry["_review_doc"] == "docs/compliance/universal/MODEL_CARD_REVIEW.md"
        assert model_id in policy_text, (
            f"{model_id} documented in config/model_hashes.json must appear in MODEL_CARD_REVIEW.md §3"
        )
        assert entry["_us_fed_cm10_status"] in policy_text, (
            f"{model_id} status {entry['_us_fed_cm10_status']!r} must match MODEL_CARD_REVIEW.md §3"
        )


@pytest.mark.covers_exempt(
    reason="non-src-target: exercises deployment/scripts/mirror_models.py fail-closed digest gate with CM-10 metadata"
)
def test_mirror_models_fails_closed_on_placeholders_while_preserving_cm10_metadata(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Adding CM-10 metadata to config/model_hashes.json does not bypass AI600-007 fail-closed hash checks."""
    from deployment.scripts import mirror_models

    monkeypatch.setattr(mirror_models, "_MANIFEST_PATH", MANIFEST_PATH)

    # Live manifest entries retain PLACEHOLDER_REQUIRES_SECURITY_REVIEW -> must fail closed
    model_dir = tmp_path / "qwen"
    model_dir.mkdir()
    (model_dir / "model.safetensors").write_bytes(b"weights")
    (model_dir / "config.json").write_bytes(b"{}")
    (model_dir / "tokenizer.json").write_bytes(b"{}")
    (model_dir / "tokenizer_config.json").write_bytes(b"{}")
    assert (
        mirror_models.verify_model_integrity(model_dir, "Qwen/Qwen2.5-1.5B-Instruct")
        is False
    )

    # Valid manifest enriched with CM-10 _license_* metadata still verifies cleanly
    custom_manifest = tmp_path / "model_hashes.json"
    cfg_bytes = b'{"model_type": "qwen2"}\n'
    (model_dir / "config.json").write_bytes(cfg_bytes)
    (model_dir / "tokenizer.json").write_bytes(cfg_bytes)
    (model_dir / "tokenizer_config.json").write_bytes(cfg_bytes)
    digest = hashlib.sha256(cfg_bytes).hexdigest()
    custom_manifest.write_text(
        json.dumps(
            {
                "org/licensed-model": {
                    "_revision": "b" * 40,
                    "_license": "Apache License 2.0",
                    "_license_spdx": "Apache-2.0",
                    "_us_fed_cm10_status": "conditional_sa4_origin_review",
                    "config.json": digest,
                    "tokenizer.json": digest,
                    "tokenizer_config.json": digest,
                }
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(mirror_models, "_MANIFEST_PATH", custom_manifest)
    assert mirror_models.verify_model_integrity(model_dir, "org/licensed-model") is True
