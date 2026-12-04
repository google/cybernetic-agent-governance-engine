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
# Closure regression guard for: POAM-2026-001

"""Static guard: workload identity is partitioned 1:1 (POAM-2026-079).

Every workload runs as its own Kubernetes ServiceAccount, bound to its own
Google service account, and signing keys are granted per key to exactly one
signer. These tests fail closed on the regressions that produced
POAM-2026-079:

* a shared KSA (``financial-advisor-sa``) reintroduced anywhere;
* a pod using a ServiceAccount that is not declared per namespace;
* the untrusted model-serving plane (vLLM) or telemetry/UI pods holding a KSA
  that maps to a signing identity;
* a KMS role granted at keyring or project scope;
* a signing key with more signers than the documented set;
* the advisor (untrusted neural plane) regaining any cloud identity, KMS
  grant or signing-key variable.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest
import yaml

pytestmark = [pytest.mark.unit, pytest.mark.local]

_REPO = Path(__file__).resolve().parents[2]
_INFRA = _REPO / "infra"
_GKE = _INFRA / "targets" / "gcp-gke"
_FIXTURE_ROOTS = (
    _REPO / "tests" / "e2e" / "fixtures",
    _REPO / "scripts" / "fixtures" / "benchmark",
)

_RETIRED_KSA = "financial-advisor-sa"
_POD_KINDS = {"Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "Pod"}
_TF_WORKLOAD_TYPES = {
    "kubernetes_deployment": "Deployment",
    "kubernetes_deployment_v1": "Deployment",
    "kubernetes_stateful_set": "StatefulSet",
    "kubernetes_stateful_set_v1": "StatefulSet",
    "kubernetes_daemon_set": "DaemonSet",
    "kubernetes_daemon_set_v1": "DaemonSet",
    "kubernetes_job": "Job",
    "kubernetes_job_v1": "Job",
    "kubernetes_cron_job": "CronJob",
    "kubernetes_cron_job_v1": "CronJob",
}

# KSAs whose GSA may hold a KMS signer role on some key.
_SIGNING_KSAS = {
    "cage-gateway-sa",
    "cage-reconciler-sa",
    "cage-compliance-bridge-sa",
    "cage-benchmark-sa",
}

_ADVISOR_KSA = "cage-advisor-sa"
_SIGNING_KEY_VARS = (
    "KMS_GOVERNANCE_KEY",
    "RECONCILER_KMS_KEY",
    "EVIDENCE_KMS_KEY",
    "AWS_KMS_KEY_ID",
    "AZURE_KMS_KEY_NAME",
)

# Expected signers per key in kms_signing.tf.
_EXPECTED_SIGNERS = {
    "gateway_seal": {"gateway"},
    "reconciler_snapshot": {"reconciler"},
    "compliance_evidence": {"compliance_bridge"},
    "benchmark_signing": {"benchmark"},
    "binauthz_attestor": {"cloudbuild"},
}


_PLACEHOLDER_LINE = re.compile(r"^\s*\$\{[A-Z0-9_]+\}\s*$", re.M)
_PLACEHOLDER = re.compile(r"\$\{[A-Z0-9_]+\}")


def _tracked(*roots: Path) -> list[Path]:
    """Tracked and new, non-ignored files (generated/ and tfstate are gitignored)."""
    existing_roots = [r for r in roots if r.exists()]
    if not existing_roots:
        return []
    out = subprocess.run(
        [
            "git",
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
            "--",
            *(str(r.relative_to(_REPO)) for r in existing_roots),
        ],
        cwd=_REPO,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    return [_REPO / f for f in out.split("\0") if f]


def _tf_sources() -> list[Path]:
    return [p for p in _tracked(_INFRA) if p.suffix in {".tf", ".tfvars"}]


def _fixture_manifests() -> list[Path]:
    return sorted(
        p
        for p in _tracked(*_FIXTURE_ROOTS)
        if p.name.endswith((".yaml", ".yaml.tpl", ".yml"))
    )


def _load_docs(path: Path) -> list[dict]:
    text = path.read_text()
    if path.name.endswith(".tpl"):
        text = _PLACEHOLDER.sub("placeholder", _PLACEHOLDER_LINE.sub("", text))
    return [d for d in yaml.safe_load_all(text) if isinstance(d, dict)]


def _pod_spec(doc: dict) -> dict | None:
    kind = doc.get("kind")
    if kind not in _POD_KINDS:
        return None
    spec = doc.get("spec") or {}
    if kind == "Pod":
        return spec
    if kind == "CronJob":
        spec = (spec.get("jobTemplate") or {}).get("spec") or {}
    return (spec.get("template") or {}).get("spec") or {}


def _brace_block(text: str, start_idx: int) -> tuple[str, int]:
    """Return balanced ``{ ... }`` body starting at or after ``start_idx``."""
    open_idx = text.index("{", start_idx)
    depth = 0
    in_str = False
    esc = False
    for idx in range(open_idx, len(text)):
        ch = text[idx]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : idx], idx + 1
    raise AssertionError(f"Unbalanced HCL block at {start_idx}")


def _parse_iam_ksas() -> tuple[dict[str, dict], dict[str, str]]:
    """Parse ``local.terraform_workload_ksas`` from ``infra/targets/gcp-gke/iam.tf``."""
    iam_tf = (_GKE / "iam.tf").read_text()
    sa_locals = dict(re.findall(r'^\s*(sa_\w+)\s*=\s*"([^"]+)"', iam_tf, re.M))
    ksa_locals = dict(re.findall(r'^\s*(ksa_\w+)\s*=\s*"([^"]+)"', iam_tf, re.M))
    gsa_accounts: dict[str, str] = {}
    for m in re.finditer(r'resource\s+"google_service_account"\s+"(\w+)"\s*\{', iam_tf):
        body, _ = _brace_block(iam_tf, m.start())
        loc_acc = re.search(r"account_id\s*=\s*local\.(sa_\w+)", body)
        lit_acc = re.search(r'account_id\s*=\s*"([^"]+)"', body)
        if loc_acc and loc_acc.group(1) in sa_locals:
            gsa_accounts[m.group(1)] = sa_locals[loc_acc.group(1)]
        elif lit_acc:
            gsa_accounts[m.group(1)] = lit_acc.group(1)

    map_match = re.search(r"\bterraform_workload_ksas\s*=\s*\{", iam_tf)
    assert map_match is not None, "local.terraform_workload_ksas missing from iam.tf"
    map_body, _ = _brace_block(iam_tf, map_match.start())

    key_to_ksa: dict[str, str] = {}
    declared: dict[str, dict] = {}
    pos = 0
    entry_re = re.compile(r"^\s*(\w+)\s*=\s*\{", re.M)
    while True:
        em = entry_re.search(map_body, pos)
        if not em:
            break
        key = em.group(1)
        entry_body, pos = _brace_block(map_body, em.start())
        name_m = re.search(r"name\s*=\s*local\.(ksa_\w+)", entry_body)
        assert name_m is not None, f"KSA {key} missing local.ksa_* name"
        ksa_name = ksa_locals[name_m.group(1)]
        key_to_ksa[key] = ksa_name

        annotations: dict[str, str] = {}
        if not re.search(r"gsa\s*=\s*null\b", entry_body):
            gsa_m = re.search(
                r"gsa\s*=\s*google_service_account\.(\w+)\.email", entry_body
            )
            assert gsa_m is not None, f"Unrecognized gsa expression in KSA {key}"
            account_id = gsa_accounts[gsa_m.group(1)]
            annotations["iam.gke.io/gcp-service-account"] = (
                f"{account_id}@project.iam.gserviceaccount.com"
            )
        declared[ksa_name] = {
            "name": ksa_name,
            "namespace": "governance-stack",
            "annotations": annotations,
        }
    return declared, key_to_ksa


def _module_default_strings(variables_tf: Path) -> dict[str, str]:
    if not variables_tf.exists():
        return {}
    text = variables_tf.read_text()
    defaults: dict[str, str] = {}
    for m in re.finditer(r'variable\s+"(\w+)"\s*\{', text):
        body, _ = _brace_block(text, m.start())
        dm = re.search(r'default\s*=\s*"([^"]*)"', body)
        if dm:
            defaults[m.group(1)] = dm.group(1)
    return defaults


def _tf_workloads() -> list[tuple[str, dict, dict]]:
    """Synthesize K8s-shaped workload tuples from GKE Terraform modules."""
    _, key_to_ksa = _parse_iam_ksas()
    main_tf = (_GKE / "main.tf").read_text()
    out: list[tuple[str, dict, dict]] = []

    for m in re.finditer(r'^\s*module\s+"(\w+)"\s*\{', main_tf, re.M):
        mod_inst = m.group(1)
        mod_call_body, _ = _brace_block(main_tf, m.start())
        src_m = re.search(r'source\s*=\s*"\.\./\.\./modules/([^"]+)"', mod_call_body)
        if not src_m:
            continue
        mod_dir = _INFRA / "modules" / src_m.group(1)
        mod_main = mod_dir / "main.tf"
        if not mod_main.exists():
            continue

        var_env = _module_default_strings(mod_dir / "variables.tf")
        for vm in re.finditer(r'^\s*(\w+)\s*=\s*"([^"]*)"', mod_call_body, re.M):
            var_env[vm.group(1)] = vm.group(2)

        sa_m = re.search(
            r'service_account_name\s*=\s*kubernetes_service_account\.workload\["(\w+)"\]\.metadata\[0\]\.name',
            mod_call_body,
        )
        resolved_sa = (
            key_to_ksa[sa_m.group(1)]
            if sa_m
            else var_env.get("service_account_name", "") or "default"
        )

        mod_text = mod_main.read_text()
        for rm in re.finditer(
            r'^\s*resource\s+"(kubernetes_\w+)"\s+"(\w+)"\s*\{', mod_text, re.M
        ):
            rtype, rname = rm.group(1), rm.group(2)
            if rtype not in _TF_WORKLOAD_TYPES:
                continue
            rbody, _ = _brace_block(mod_text, rm.start())

            meta_m = re.search(r"\bmetadata\s*\{", rbody)
            w_name = rname
            if meta_m:
                meta_body, _ = _brace_block(rbody, meta_m.start())
                nm = re.search(r"name\s*=\s*(.+)", meta_body)
                if nm:
                    raw = nm.group(1).strip().strip('"')
                    for k, v in var_env.items():
                        raw = raw.replace(f"var.{k}", v).replace(f"${{var.{k}}}", v)
                    w_name = raw

            sa_in_pod = resolved_sa if "service_account_name" in rbody else "default"
            images = [
                im.group(1).strip().strip('"')
                for im in re.finditer(r"^\s*image\s*=\s*(.+)$", rbody, re.M)
            ]
            env_from = [
                {"secretRef": {"name": sm.group(1)}}
                for sm in re.finditer(
                    r'secret_ref\s*\{\s*name\s*=\s*"([^"]+)"', rbody, re.S
                )
            ]
            envs: list[dict] = []
            for em in re.finditer(r"\benv\s*\{", rbody):
                ebody, _ = _brace_block(rbody, em.start())
                enm = re.search(r'name\s*=\s*"([^"]+)"', ebody)
                if not enm:
                    continue
                entry: dict = {"name": enm.group(1)}
                skm = re.search(
                    r'secret_key_ref\s*\{[^}]*name\s*=\s*"([^"]+)"', ebody, re.S
                )
                if skm:
                    entry["valueFrom"] = {"secretKeyRef": {"name": skm.group(1)}}
                envs.append(entry)

            doc = {
                "kind": _TF_WORKLOAD_TYPES[rtype],
                "metadata": {"name": w_name, "namespace": "governance-stack"},
            }
            pod = {
                "serviceAccountName": sa_in_pod,
                "containers": [
                    {
                        "name": rname,
                        "image": " ".join(images),
                        "envFrom": env_from,
                        "env": envs,
                    }
                ],
            }
            rel = f"{mod_main.relative_to(_REPO)}#{mod_inst}.{rname}"
            out.append((rel, doc, pod))

        # Also inspect local Helm-rendered workload manifests (e.g.,
        # gateway_deployment_manifest rendered by helm_release.gateway for
        # Kubernetes native sidecars).
        for hm in re.finditer(
            r'^\s*resource\s+"helm_release"\s+"(\w+)"\s*\{', mod_text, re.M
        ):
            hname = hm.group(1)
            hbody, _ = _brace_block(mod_text, hm.start())
            lm = re.search(r"manifest\s*=\s*local\.(\w+)", hbody)
            if not lm:
                continue
            local_name = lm.group(1)
            m_local = re.search(
                rf"^\s*{re.escape(local_name)}\s*=\s*\{{", mod_text, re.M
            )
            if not m_local:
                continue
            lbody, _ = _brace_block(mod_text, m_local.start())
            kind_m = re.search(r'^\s*kind\s*=\s*"(\w+)"', lbody, re.M)
            w_kind = kind_m.group(1) if kind_m else "Deployment"
            if w_kind not in _POD_KINDS:
                continue
            meta_m = re.search(r"\bmetadata\s*=\s*\{", lbody)
            w_name = hname
            if meta_m:
                meta_body, _ = _brace_block(lbody, meta_m.start())
                nm = re.search(r"name\s*=\s*(.+)", meta_body)
                if nm:
                    raw = nm.group(1).strip().strip('"')
                    for k, v in var_env.items():
                        raw = raw.replace(f"var.{k}", v).replace(f"${{var.{k}}}", v)
                    w_name = raw
            sa_in_pod = (
                resolved_sa
                if ("serviceAccountName" in lbody or "service_account_name" in lbody)
                else "default"
            )
            images = [
                im.group(1).strip().strip('"')
                for im in re.finditer(r"^\s*image\s*=\s*(.+)$", mod_text, re.M)
            ]
            env_from = [
                {"secretRef": {"name": sm.group(1)}}
                for sm in re.finditer(
                    r'secretRef\s*=\s*\{\s*name\s*=\s*"([^"]+)"', mod_text, re.S
                )
            ]
            envs = []
            for em in re.finditer(r"\{\s*name\s*=\s*\"([A-Z][A-Z0-9_]*)\"", mod_text):
                ebody, _ = _brace_block(mod_text, em.start())
                entry = {"name": em.group(1)}
                skm = re.search(
                    r'secretKeyRef\s*=\s*\{[^}]*name\s*=\s*"([^"]+)"', ebody, re.S
                )
                if skm:
                    entry["valueFrom"] = {"secretKeyRef": {"name": skm.group(1)}}
                envs.append(entry)
            doc = {
                "kind": w_kind,
                "metadata": {"name": w_name, "namespace": "governance-stack"},
            }
            pod = {
                "serviceAccountName": sa_in_pod,
                "containers": [
                    {
                        "name": hname,
                        "image": " ".join(images),
                        "envFrom": env_from,
                        "env": envs,
                    }
                ],
            }
            rel = f"{mod_main.relative_to(_REPO)}#{mod_inst}.{hname}"
            out.append((rel, doc, pod))
    return out


def _workloads() -> list[tuple[str, dict, dict]]:
    out = _tf_workloads()
    for path in _fixture_manifests():
        for doc in _load_docs(path):
            pod = _pod_spec(doc)
            if pod is not None:
                out.append((str(path.relative_to(_REPO)), doc, pod))
    return out


def _declared_ksas() -> dict[tuple[str, str], dict]:
    ksas: dict[tuple[str, str], dict] = {}
    iam_declared, _ = _parse_iam_ksas()
    for ksa_name, meta in iam_declared.items():
        ksas[(meta["namespace"], ksa_name)] = meta
    for path in _fixture_manifests():
        for doc in _load_docs(path):
            if doc.get("kind") == "ServiceAccount":
                meta = doc["metadata"]
                key = (meta.get("namespace", ""), meta["name"])
                assert key not in ksas, f"ServiceAccount {key} declared twice ({path})"
                ksas[key] = meta
    return ksas


# ---------------------------------------------------------------------------
# Retired shared identity
# ---------------------------------------------------------------------------


def test_retired_shared_ksa_absent_from_infra_deployment_and_src() -> None:
    assert not (_REPO / "deployment" / "k8s").exists()
    offenders = []
    for p in _tracked(_INFRA, _REPO / "deployment", _REPO / "src", *_FIXTURE_ROOTS):
        if p.suffix not in {
            ".tf",
            ".tfvars",
            ".yaml",
            ".yml",
            ".tpl",
            ".py",
            ".sh",
            ".md",
        }:
            continue
        for n, line in enumerate(p.read_text(errors="ignore").splitlines(), 1):
            # Module validations name the retired KSA in order to reject it.
            if (
                _RETIRED_KSA in line
                and '!= "financial-advisor-sa"' not in line
                and "financial-advisor-sa is retired" not in line
            ):
                offenders.append(f"{p.relative_to(_REPO)}:{n}")
    assert offenders == [], f"Retired shared KSA still referenced: {offenders}"


# ---------------------------------------------------------------------------
# Terraform & Fixture Workloads
# ---------------------------------------------------------------------------


def test_every_manifest_service_account_is_declared_per_namespace() -> None:
    declared = _declared_ksas()
    workloads = _workloads()
    assert len(workloads) >= 12
    missing = []
    for path, doc, pod in workloads:
        ns = doc["metadata"].get("namespace", "")
        sa = pod.get("serviceAccountName", "default")
        if sa == "default" or ns == "placeholder":
            continue  # default KSA carries no cloud identity; templated namespace
        if (ns, sa) not in declared:
            missing.append(f"{path}: {ns}/{sa}")
    assert missing == [], f"ServiceAccounts used but not declared: {missing}"


def test_annotated_ksas_map_one_to_one_to_their_own_gsa() -> None:
    gsas = {}
    for (ns, name), meta in _declared_ksas().items():
        gsa = (meta.get("annotations") or {}).get("iam.gke.io/gcp-service-account")
        if gsa is None:
            continue
        local_part = gsa.split("@", 1)[0]
        assert name in (local_part, f"{local_part}-sa"), (
            f"{ns}/{name} is bound to a GSA it does not own: {gsa}"
        )
        gsas.setdefault(local_part, set()).add(name)
    assert len(gsas) >= 8
    assert all(len(v) == 1 for v in gsas.values()), (
        f"GSA shared by several KSAs: {gsas}"
    )


def test_model_serving_pods_never_hold_a_signing_identity() -> None:
    offenders = []
    checked = 0
    for path, doc, pod in _workloads():
        images = " ".join(c.get("image", "") for c in pod.get("containers", []))
        if "vllm" in images.lower() or "vllm" in doc["metadata"]["name"].lower():
            checked += 1
            sa = pod.get("serviceAccountName", "default")
            if sa in _SIGNING_KSAS:
                offenders.append(f"{path}: {sa}")
    assert checked >= 2
    assert offenders == [], f"vLLM pods hold a signing identity: {offenders}"


@pytest.mark.parametrize("prefix", ["langfuse"])
def test_telemetry_and_ui_pods_have_no_signing_identity(prefix: str) -> None:
    matched = [
        (path, pod)
        for path, doc, pod in _workloads()
        if doc["metadata"]["name"].startswith(prefix)
    ]
    assert matched, f"No workload matched prefix {prefix!r}"
    offenders = [
        f"{path}: {pod.get('serviceAccountName')}"
        for path, pod in matched
        if pod.get("serviceAccountName", "default") in _SIGNING_KSAS
    ]
    assert offenders == [], f"{prefix} pods hold a signing identity: {offenders}"
    assert not any(
        doc["metadata"]["name"].startswith("agentsight-ui")
        for _, doc, _ in _workloads()
    )


def test_cage_vllm_sa_carries_no_signing_role() -> None:
    kms_tf = (_GKE / "kms_signing.tf").read_text()
    assert "google_service_account.vllm" not in kms_tf


# ---------------------------------------------------------------------------
# Terraform
# ---------------------------------------------------------------------------


def test_gke_modules_run_as_their_own_terraform_ksa() -> None:
    main_tf = (_GKE / "main.tf").read_text()
    refs = re.findall(r"service_account_name\s*=\s*(\S+)", main_tf)
    assert refs, "no service_account_name wiring found in gcp-gke/main.tf"
    bad = [r for r in refs if not r.startswith('kubernetes_service_account.workload["')]
    assert bad == [], f"Module not wired to a per-workload KSA: {bad}"


def test_no_kms_role_granted_at_keyring_or_project_scope() -> None:
    offenders = []
    for p in _tf_sources():
        text = p.read_text()
        if re.search(r'resource\s+"google_kms_key_ring_iam_', text):
            offenders.append(f"{p.relative_to(_REPO)}: keyring-scoped IAM resource")
        for block in re.findall(
            r'resource\s+"google_project_iam_[a-z_]+"[^{]*\{[^}]*\}', text, re.S
        ):
            if re.search(
                r'role\s*=\s*"roles/cloudkms\.(signer|signerVerifier|admin|publicKeyViewer|cryptoKeyEncrypterDecrypter)"',
                block,
            ):
                offenders.append(f"{p.relative_to(_REPO)}: project-scoped KMS role")
    assert offenders == [], f"KMS roles must be granted per key: {offenders}"


def test_compliance_bridge_uses_dedicated_evidence_kms_key_var() -> None:
    """§5.2: Compliance bridge reads EVIDENCE_KMS_KEY, never KMS_GOVERNANCE_KEY."""
    cb_tf = (_INFRA / "modules" / "compliance_bridge" / "main.tf").read_text()
    assert '"EVIDENCE_KMS_KEY"' in cb_tf
    assert '"KMS_GOVERNANCE_KEY"' not in cb_tf
    main_tf = (_GKE / "main.tf").read_text()
    assert "evidence_kms_key     = local.compliance_evidence_key_version" in main_tf


def test_symmetric_cmek_and_signing_keyrings_are_separate() -> None:
    """§5.2 / D2: Symmetric CMEK keyring (module.kms) is separate from signing keyring."""
    main_tf = (_GKE / "main.tf").read_text()
    assert 'module "kms"' in main_tf
    assert 'source = "../../modules/kms"' in main_tf
    kms_mod_tf = (_INFRA / "modules" / "kms" / "main.tf").read_text()
    signing_tf = (_GKE / "kms_signing.tf").read_text()
    assert "cage-keyring-${var.environment}" in kms_mod_tf
    assert "cage-signing-${var.environment}" in signing_tf


def test_cmek_grants_memorystore_p4sa_alongside_redis_agent() -> None:
    """EF8b: module.kms grants cryptoKeyEncrypterDecrypter to gcp-sa-memorystore (Valkey P4SA)."""
    kms_mod_tf = (_INFRA / "modules" / "kms" / "main.tf").read_text()
    match = re.search(
        r'^\s*resource\s+"google_kms_crypto_key_iam_member"\s+"memorystore_agent"\s*\{(.*?)^\s*\}',
        kms_mod_tf,
        re.M | re.S,
    )
    assert match is not None, (
        "google_kms_crypto_key_iam_member.memorystore_agent must be declared in infra/modules/kms/main.tf"
    )
    body = match.group(1)
    assert "count         = var.grant_service_agents ? 1 : 0" in body
    assert "crypto_key_id = google_kms_crypto_key.cmek_key.id" in body
    assert 'role          = "roles/cloudkms.cryptoKeyEncrypterDecrypter"' in body
    assert (
        'member        = "serviceAccount:service-${data.google_project.current.number}@gcp-sa-memorystore.iam.gserviceaccount.com"'
        in body
    )


def test_cmek_crypto_key_id_output_depends_on_all_iam_members() -> None:
    """EF8c: module.kms output crypto_key_id depends on all google_kms_crypto_key_iam_member resources."""
    kms_mod_tf = (_INFRA / "modules" / "kms" / "main.tf").read_text()
    outputs_tf = (_INFRA / "modules" / "kms" / "outputs.tf").read_text()
    declared_members = set(
        re.findall(
            r'resource\s+"google_kms_crypto_key_iam_member"\s+"(\w+)"', kms_mod_tf
        )
    )
    assert declared_members == {
        "cloudsql_agent",
        "gcs_agent",
        "redis_agent",
        "gke_agent",
        "memorystore_agent",
        "additional_members",
    }
    output_match = re.search(
        r'^\s*output\s+"crypto_key_id"\s*\{(.*?)^\s*\}',
        outputs_tf,
        re.M | re.S,
    )
    assert output_match is not None
    depends_match = re.search(
        r"depends_on\s*=\s*\[(.*?)\]",
        output_match.group(1),
        re.S,
    )
    assert depends_match is not None, (
        "output crypto_key_id in infra/modules/kms/outputs.tf must declare depends_on"
    )
    depended_members = set(
        re.findall(r"google_kms_crypto_key_iam_member\.(\w+)", depends_match.group(1))
    )
    assert depended_members == declared_members


def test_memorystore_iam_bindings_for_authorized_gsas() -> None:
    """§5.1: Gateway, reconciler, compliance bridge (EvidenceCustodian) and langfuse GSAs hold roles/memorystore.dbConnectionUser when IAM auth is enabled."""
    iam_tf = (_GKE / "iam.tf").read_text()
    for gsa in ("gateway", "reconciler", "compliance_bridge", "langfuse"):
        assert (
            f'resource "google_project_iam_member" "{gsa}_memorystore_user"' in iam_tf
        )
    assert iam_tf.count('role    = "roles/memorystore.dbConnectionUser"') == 4


def test_compliance_bridge_holds_no_artifactregistry_writer_and_no_bare_literal() -> (
    None
):
    """IC-08 / EF9: runtime compliance-bridge GSA holds no artifactregistry.writer and no file uses bare compliance-bridge-sa."""
    main_tf = (_GKE / "main.tf").read_text()
    iam_tf = (_GKE / "iam.tf").read_text()
    assert (
        'resource "google_project_iam_member" "compliance_bridge_sa_artifactregistry_writer"'
        not in main_tf
    )
    assert (
        "from = google_project_iam_member.compliance_bridge_sa_artifactregistry_writer"
        in main_tf
    )
    assert "roles/artifactregistry.writer" not in main_tf
    assert iam_tf.count('role    = "roles/artifactregistry.writer"') == 1
    assert (
        'resource "google_project_iam_member" "cloudbuild_artifactregistry_writer"'
        in iam_tf
    )
    bare_literal = re.compile(r"(?<![a-z0-9-])compliance-bridge-sa\b")
    offenders = [
        str(p.relative_to(_REPO))
        for p in _tracked(
            _INFRA, _REPO / "deployment", _REPO / "src", _REPO / "scripts"
        )
        if p.suffix in {".tf", ".tfvars", ".hcl", ".yaml", ".yml", ".tpl", ".py", ".sh"}
        and bare_literal.search(p.read_text())
    ]
    assert offenders == [], f"Bare compliance-bridge-sa literal found in: {offenders}"


_PROJECT_IAM_BLOCK = re.compile(
    r'^\s*resource\s+"google_project_iam_[a-z_]+"[^{]*\{.*?^\s*\}',
    re.M | re.S,
)
_LEGACY_STORAGE_ROLE = re.compile(
    r'role\s*=\s*"roles/storage\.legacy(?:Bucket|Object)(?:Reader|Writer|Owner)"'
)


def _find_project_scoped_legacy_storage_roles(
    sources: list[tuple[str, str]],
) -> list[str]:
    offenders: list[str] = []
    for label, text in sources:
        for match in _PROJECT_IAM_BLOCK.finditer(text):
            if _LEGACY_STORAGE_ROLE.search(match.group(0)):
                offenders.append(f"{label}: project-scoped legacy storage role")
    return offenders


def test_vllm_bucket_reader_is_bucket_scoped_not_project_scoped() -> None:
    """vLLM model bucket metadata reader must be bucket-scoped (google_storage_bucket_iam_member).

    GCP rejects roles/storage.legacyBucketReader in project-level IAM policies
    (even with a resource.name condition), so the binding must live on the
    model bucket resource directly.
    """
    iam_tf = (_GKE / "iam.tf").read_text()
    match = re.search(
        r'^\s*resource\s+"google_storage_bucket_iam_member"\s+"vllm_bucket_reader"\s*\{(.*?)^\s*\}',
        iam_tf,
        re.M | re.S,
    )
    assert match is not None, (
        "vllm_bucket_reader must be declared as google_storage_bucket_iam_member in iam.tf"
    )
    body = match.group(1)
    assert re.search(r"bucket\s*=\s*local\.model_bucket_name\b", body)
    assert re.search(r'role\s*=\s*"roles/storage\.legacyBucketReader"', body)
    assert re.search(
        r'member\s*=\s*"serviceAccount:\$\{google_service_account\.vllm\.email\}"',
        body,
    )
    assert 'resource "google_project_iam_member" "vllm_bucket_reader"' not in iam_tf

    tf_sources = [(str(p.relative_to(_REPO)), p.read_text()) for p in _tf_sources()]
    assert _find_project_scoped_legacy_storage_roles(tf_sources) == []


def test_project_scoped_legacy_storage_role_scanner_detects_violation() -> None:
    planted = [
        (
            "infra/targets/gcp-gke/iam.tf",
            """
resource "google_project_iam_member" "vllm_bucket_reader" {
  count   = var.enable_vllm ? 1 : 0
  project = var.project_id
  role    = "roles/storage.legacyBucketReader"
  member  = "serviceAccount:${google_service_account.vllm.email}"

  condition {
    title      = "cage-vllm-model-bucket-metadata-only"
    expression = "resource.name.startsWith(\\"projects/_/buckets/${local.model_bucket_name}\\")"
  }
}
""",
        )
    ]
    assert _find_project_scoped_legacy_storage_roles(planted) == [
        "infra/targets/gcp-gke/iam.tf: project-scoped legacy storage role"
    ]


def test_signing_key_policies_are_authoritative() -> None:
    kms_tf = (_GKE / "kms_signing.tf").read_text()
    assert 'resource "google_kms_crypto_key_iam_policy" "signing_key"' in kms_tf
    assert "google_kms_crypto_key_iam_member" not in kms_tf
    assert "google_kms_crypto_key_iam_binding" not in kms_tf


def test_each_signing_key_has_only_its_documented_signers() -> None:
    kms_tf = (_GKE / "kms_signing.tf").read_text()
    found = {}
    for key, signers in re.findall(
        r"(\w+)\s*=\s*\{\s*key\s*=[^\n]+\n\s*signers\s*=\s*\[([^\]]*)\]", kms_tf
    ):
        found[key] = set(re.findall(r"local\.(\w+)_member", signers))
    assert found == _EXPECTED_SIGNERS


def test_signing_keys_are_asymmetric_and_hsm_by_default() -> None:
    kms_tf = (_GKE / "kms_signing.tf").read_text()
    keys = re.findall(r'resource "google_kms_crypto_key" "(\w+)"', kms_tf)
    assert set(keys) == set(_EXPECTED_SIGNERS)
    assert kms_tf.count('purpose  = "ASYMMETRIC_SIGN"') == len(keys)
    assert kms_tf.count('algorithm        = "EC_SIGN_P256_SHA256"') == len(keys)
    variables_tf = (_GKE / "variables.tf").read_text()
    block = variables_tf.split('variable "kms_signing_protection_level"', 1)[1].split(
        "\n}\n", 1
    )[0]
    assert 'default     = "HSM"' in block


def test_software_protection_only_in_dev_tfvars() -> None:
    offenders = [
        p.name
        for p in _GKE.glob("*.tfvars")
        if re.search(r'kms_signing_protection_level\s*=\s*"SOFTWARE"', p.read_text())
        and "dev" not in p.name
    ]
    assert offenders == [], f"SOFTWARE signing keys outside dev postures: {offenders}"


# ---------------------------------------------------------------------------
# Zero-identity advisor (POAM-2026-079)
# ---------------------------------------------------------------------------


def test_advisor_ksa_has_no_cloud_identity() -> None:
    advisor = [
        meta for (_, name), meta in _declared_ksas().items() if name == _ADVISOR_KSA
    ]
    assert advisor, f"{_ADVISOR_KSA} not declared"
    for meta in advisor:
        assert "iam.gke.io/gcp-service-account" not in (meta.get("annotations") or {})
    iam_tf = (_GKE / "iam.tf").read_text()
    assert 'resource "google_service_account" "advisor"' not in iam_tf
    assert "advisor_workload_identity" not in iam_tf
    assert re.search(r"advisor\s*=\s*\{[^}]*gsa\s*=\s*null", iam_tf, re.S), (
        "Terraform advisor KSA must carry no GSA annotation"
    )


def test_advisor_has_no_kms_grant() -> None:
    kms_tf = (_GKE / "kms_signing.tf").read_text()
    assert "advisor_member" not in kms_tf
    assert "google_service_account.advisor" not in kms_tf


def test_advisor_pods_receive_no_signing_key_variable() -> None:
    """The advisor refuses to boot with these; no manifest or module may set them."""
    offenders = []
    for path, _doc, pod in _workloads():
        if pod.get("serviceAccountName") != _ADVISOR_KSA:
            continue
        for c in pod.get("containers", []):
            for env in c.get("env") or []:
                if env.get("name") in _SIGNING_KEY_VARS:
                    offenders.append(f"{path}: {env['name']}")
    for mod_name in ("governed_advisor",):
        module_tf = (_INFRA / "modules" / mod_name / "main.tf").read_text()
        offenders += [
            f"{mod_name} module: {v}"
            for v in _SIGNING_KEY_VARS
            if f'"{v}"' in module_tf or f"{v} =" in module_tf
        ]
    assert offenders == [], f"Advisor receives a signing-key variable: {offenders}"


def _secrets_loaded_by(pod: dict) -> set[str]:
    """Every Secret a pod reads, via envFrom or env secretKeyRef."""
    names: set[str] = set()
    for c in [*pod.get("containers", []), *pod.get("initContainers", [])]:
        for src in c.get("envFrom") or []:
            if "secretRef" in src:
                names.add(src["secretRef"]["name"])
        for env in c.get("env") or []:
            ref = (env.get("valueFrom") or {}).get("secretKeyRef")
            if ref:
                names.add(ref["name"])
    return names


def _signing_key_refs_into(secrets: set[str], workloads) -> list[str]:
    """Signing-key variables any pod sources from a Secret in ``secrets``."""
    hits = []
    for path, _doc, pod in workloads:
        for c in pod.get("containers", []):
            for env in c.get("env") or []:
                ref = (env.get("valueFrom") or {}).get("secretKeyRef") or {}
                if env.get("name") in _SIGNING_KEY_VARS and ref.get("name") in secrets:
                    hits.append(f"{path}: {env['name']} from {ref['name']}")
    return hits


def test_signing_keys_never_live_in_a_secret_the_advisor_loads() -> None:
    """A signing-key reference in a shared Secret would crash-loop the advisor.

    The advisor loads its Secrets wholesale; identity_guard refuses to boot
    when a signing-key variable is present. So no workload may source a
    signing key from a Secret the advisor also reads (e.g. advisor-secrets).
    """
    workloads = _workloads()
    advisor_secrets: set[str] = set()
    for _path, _doc, pod in workloads:
        if pod.get("serviceAccountName") == _ADVISOR_KSA:
            advisor_secrets |= _secrets_loaded_by(pod)
    assert "advisor-secrets" in advisor_secrets
    assert "gateway-secrets" not in advisor_secrets
    assert _signing_key_refs_into(advisor_secrets, workloads) == []


def test_signing_key_secret_scan_detects_a_shared_secret() -> None:
    planted = [
        (
            "planted.yaml",
            {},
            {
                "containers": [
                    {
                        "env": [
                            {
                                "name": "KMS_GOVERNANCE_KEY",
                                "valueFrom": {
                                    "secretKeyRef": {
                                        "name": "advisor-secrets",
                                        "key": "KMS_GOVERNANCE_KEY",
                                    }
                                },
                            }
                        ]
                    }
                ]
            },
        )
    ]
    assert _signing_key_refs_into({"advisor-secrets"}, planted) == [
        "planted.yaml: KMS_GOVERNANCE_KEY from advisor-secrets"
    ]


def test_terraform_advisor_secrets_hold_no_signing_key() -> None:
    app_secrets = (_INFRA / "modules" / "app_secrets" / "main.tf").read_text()
    block = app_secrets.split('resource "kubernetes_secret" "advisor_secrets"', 1)[1]
    block = block.split("\nresource ", 1)[0]
    assert [v for v in _SIGNING_KEY_VARS if f'"{v}"' in block] == []


def test_advisor_pods_receive_no_governance_salt_or_seal_enforcement_vars() -> None:
    """The advisor has no governance salt and no CAGE_SEAL_ENFORCEMENT flag."""
    forbidden = {"GOVERNANCE_SALT", "CAGE_SEAL_ENFORCEMENT"}
    offenders = []
    for path, _doc, pod in _workloads():
        if pod.get("serviceAccountName") != _ADVISOR_KSA:
            continue
        for c in pod.get("containers", []):
            for env in c.get("env") or []:
                if env.get("name") in forbidden:
                    offenders.append(f"{path}: {env['name']}")
    for mod_name in ("governed_advisor",):
        module_tf = (_INFRA / "modules" / mod_name / "main.tf").read_text()
        variables_tf = (_INFRA / "modules" / mod_name / "variables.tf").read_text()
        offenders += [
            f"{mod_name}/main.tf: {v}"
            for v in forbidden
            if f'"{v}"' in module_tf or f" {v} " in module_tf
        ]
        offenders += [
            f"{mod_name}/variables.tf: {v}"
            for v in ("governance_salt", "cage_seal_enforcement")
            if f'variable "{v}"' in variables_tf
        ]
    assert offenders == [], f"Advisor receives governance state variables: {offenders}"
