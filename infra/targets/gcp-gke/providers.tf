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

provider "google" {
  project               = var.project_id
  region                = var.region
  user_project_override = true
  billing_project       = var.project_id
}

locals {
  # Stage 1 / --import-state stubs Kubernetes & Helm REST clients locally;
  # non-prod with Connect Gateway enabled routes via the regional Fleet Connect
  # Gateway URL (public Google WebPKI TLS -> empty cluster_ca_certificate) and
  # anchors provider creation/teardown ordering on google_gke_hub_membership.primary;
  # prod/production and explicit enable_connect_gateway = false continue using
  # module.gke.cluster_endpoint + cluster_ca_certificate directly (POAM-2026-307).
  kubernetes_provider_host = (
    var.bootstrap_without_cluster
    ? "https://127.0.0.1:65535"
    : local.connect_gateway_enabled
    ? "https://${google_gke_hub_membership.primary[0].location}-connectgateway.googleapis.com/v1/projects/${data.google_project.current.number}/locations/${google_gke_hub_membership.primary[0].location}/gkeMemberships/${google_gke_hub_membership.primary[0].membership_id}"
    : "https://${module.gke.cluster_endpoint}"
  )
  kubernetes_provider_ca_certificate = (
    var.bootstrap_without_cluster || local.connect_gateway_enabled
    ? ""
    : base64decode(module.gke.cluster_ca_certificate)
  )
}

# Kubernetes provider (uses Connect Gateway in non-prod when enabled, direct GKE endpoint in prod / disabled, or localhost stub when bootstrap_without_cluster=true)
provider "kubernetes" {
  host                   = local.kubernetes_provider_host
  token                  = data.google_client_config.default.access_token
  cluster_ca_certificate = local.kubernetes_provider_ca_certificate

  ignore_annotations = [
    "^cloud\\.google\\.com/neg(-status)?$",
  ]
}

# Helm provider (uses Connect Gateway in non-prod when enabled, direct GKE endpoint in prod / disabled, or localhost stub when bootstrap_without_cluster=true)
provider "helm" {
  kubernetes {
    host                   = local.kubernetes_provider_host
    token                  = data.google_client_config.default.access_token
    cluster_ca_certificate = local.kubernetes_provider_ca_certificate
  }
}
