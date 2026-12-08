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

# Direct module-level tests for google_container_cluster.primary
# master_authorized_networks_config (POAM-2026-126 / POAM-2026-307).
# Verifies directly on the cluster resource that restrict_control_plane = true
# with authorized_networks = [] keeps master_authorized_networks_config present
# (enabled in GKE) with zero cidr_blocks, rather than omitting the block and
# opening the control plane to 0.0.0.0/0.

mock_provider "google" {}

variables {
  project_id   = "man-module-test-project"
  region       = "us-central1"
  zone         = "us-central1-a"
  cluster_name = "cage-staging"
}

run "restrict_control_plane_true_with_empty_authorized_networks_renders_present_block_with_zero_cidrs" {
  command = plan

  variables {
    restrict_control_plane = true
    authorized_networks    = []
  }

  assert {
    condition     = length(google_container_cluster.primary.master_authorized_networks_config) == 1
    error_message = "master_authorized_networks_config MUST be present (length == 1, enabled in GKE) when restrict_control_plane = true and authorized_networks = []"
  }
  assert {
    condition     = length(google_container_cluster.primary.master_authorized_networks_config[0].cidr_blocks) == 0
    error_message = "master_authorized_networks_config must have zero cidr_blocks when authorized_networks = []"
  }
  assert {
    condition = (
      !google_container_cluster.primary.master_authorized_networks_config[0].gcp_public_cidrs_access_enabled &&
      google_container_cluster.primary.master_authorized_networks_config[0].private_endpoint_enforcement_enabled
    )
    error_message = "restrict_control_plane = true must set gcp_public_cidrs_access_enabled = false and private_endpoint_enforcement_enabled = true"
  }
  assert {
    condition     = output.master_authorized_networks_enabled && output.master_authorized_cidrs == []
    error_message = "module outputs must distinguish an active zero-CIDR block from an omitted block"
  }
}

run "restrict_control_plane_true_with_cidrs_plans_block_and_exact_cidrs" {
  command = plan

  variables {
    restrict_control_plane = true
    authorized_networks    = [{ cidr = "203.0.113.7/32", display_name = "test" }]
  }

  assert {
    condition     = length(google_container_cluster.primary.master_authorized_networks_config) == 1
    error_message = "master_authorized_networks_config must be present when restrict_control_plane = true"
  }
  assert {
    condition     = output.master_authorized_networks_enabled && output.master_authorized_cidrs == ["203.0.113.7/32"]
    error_message = "module must render exactly the supplied authorized_networks CIDRs"
  }
}

run "restrict_control_plane_false_with_empty_authorized_networks_plans_dev_fallback" {
  command = plan

  variables {
    restrict_control_plane = false
    authorized_networks    = []
  }

  assert {
    condition     = length(google_container_cluster.primary.master_authorized_networks_config) == 1 && output.master_authorized_cidrs == ["0.0.0.0/0"]
    error_message = "non-restricted dev posture must plan the explicit 0.0.0.0/0 fallback block"
  }
}
