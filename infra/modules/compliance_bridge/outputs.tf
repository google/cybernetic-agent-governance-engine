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

output "service_name" {
  description = "Service name"
  value       = kubernetes_service.compliance_bridge.metadata[0].name
}

output "service_fqdn" {
  description = "Service FQDN"
  value       = "${kubernetes_service.compliance_bridge.metadata[0].name}.${var.namespace}.svc.cluster.local"
}

output "endpoint_url" {
  description = "Compliance bridge endpoint URL"
  value       = "http://${kubernetes_service.compliance_bridge.metadata[0].name}.${var.namespace}.svc.cluster.local:3001"
}

output "infra_evidence_previous_chain_head_hash" {
  description = "Configured INFRA_EVIDENCE_PREVIOUS_CHAIN_HEAD_HASH value on compliance-bridge."
  value       = trimspace(var.infra_evidence_previous_chain_head_hash)
}

output "infra_evidence_previous_batch_attestation_digest" {
  description = "Configured INFRA_EVIDENCE_PREVIOUS_BATCH_ATTESTATION_DIGEST value on compliance-bridge."
  value       = trimspace(var.infra_evidence_previous_batch_attestation_digest)
}

output "lula_audit_min_manifests_env" {
  description = "Configured LULA_AUDIT_MIN_MANIFESTS env value on compliance-bridge."
  value       = one([for e in kubernetes_deployment.compliance_bridge.spec[0].template[0].spec[0].container[0].env : e.value if e.name == "LULA_AUDIT_MIN_MANIFESTS"])
}

