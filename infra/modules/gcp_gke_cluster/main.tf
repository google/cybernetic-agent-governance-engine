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

terraform {
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 6.43"
    }
  }
}

locals {
  # §1.1: Regional cluster in prod, zonal in dev and staging.
  is_regional      = var.regional_cluster != null ? var.regional_cluster : (var.environment == "prod")
  cluster_location = local.is_regional ? var.region : var.zone

  # §3: general-spot pool (c3-highcpu-4, Spot, 0-5) enabled in staging only by default.
  enable_general_spot = var.enable_general_spot_node_pool != null ? var.enable_general_spot_node_pool : (var.environment == "staging")

  # D-195-4 (R-5, F-78, F-87): Dataplane V2 observability requires Dataplane V2 itself.
  dataplane_v2_policy_logging_enabled = var.enable_dataplane_v2 && var.enable_network_policy_logging

  # §3: ClickHouse pool sizing: 1 node in dev/staging, 3 nodes in prod (Keeper colocated).
  clickhouse_min_count     = var.clickhouse_node_pool_min_count != null ? var.clickhouse_node_pool_min_count : (var.environment == "prod" ? 3 : 1)
  clickhouse_max_count     = var.clickhouse_node_pool_max_count != null ? var.clickhouse_node_pool_max_count : (var.environment == "prod" ? 3 : 1)
  clickhouse_initial_count = var.clickhouse_node_pool_initial_count != null ? var.clickhouse_node_pool_initial_count : (var.environment == "prod" ? 3 : 1)

  # Verified via Compute Engine API (2026-10-28 / 2026-10-29, POAM-2026-132):
  # zones in each shipped CAGE region offering both nvidia-l4 and g2-standard-8.
  verified_l4_g2_zones = {
    "us-central1"     = ["us-central1-a", "us-central1-b", "us-central1-c"]
    "europe-west1"    = ["europe-west1-b", "europe-west1-c"]
    "asia-southeast1" = ["asia-southeast1-a", "asia-southeast1-b", "asia-southeast1-c"]
  }

  # §3: Canonical 4-pool topology specification (general, general-spot, gpu-l4, clickhouse).
  node_pools = [
    {
      name            = "general"
      machine_type    = var.primary_node_pool_machine_type
      min_count       = var.primary_node_pool_min_count
      max_count       = var.primary_node_pool_max_count
      initial_count   = var.primary_node_pool_initial_count
      spot            = false
      local_ssd_count = 0
      taint           = ""
      enabled         = true
    },
    {
      name            = "general-spot"
      machine_type    = var.general_spot_machine_type
      min_count       = var.general_spot_min_count
      max_count       = var.general_spot_max_count
      initial_count   = var.general_spot_initial_count
      spot            = true
      local_ssd_count = 0
      taint           = "cloud.google.com/gke-spot=true:NoSchedule"
      enabled         = local.enable_general_spot
    },
    {
      name            = "gpu-l4"
      machine_type    = var.gpu_node_pool_machine_type
      min_count       = var.gpu_node_pool_min_count
      max_count       = var.gpu_node_pool_max_count
      initial_count   = var.gpu_node_pool_initial_count
      spot            = false
      local_ssd_count = 0
      taint           = "nvidia.com/gpu=present:NoSchedule"
      enabled         = var.enable_gpu_node_pool
    },
    {
      name            = "clickhouse"
      machine_type    = var.clickhouse_node_pool_machine_type
      min_count       = local.clickhouse_min_count
      max_count       = local.clickhouse_max_count
      initial_count   = local.clickhouse_initial_count
      spot            = false
      local_ssd_count = var.clickhouse_node_pool_local_ssd_count
      taint           = "workload=clickhouse:NoSchedule"
      enabled         = var.enable_clickhouse_node_pool
    },
  ]
}

# ─── GKE Cluster ──────────────────────────────────────────────────────────────

resource "google_container_cluster" "primary" {
  name     = var.cluster_name
  location = local.cluster_location
  project  = var.project_id

  # Remove default node pool immediately (we'll create custom pools below)
  remove_default_node_pool = true
  initial_node_count       = 1

  # §5.3: FQDNNetworkPolicy prerequisites: GKE >= 1.27.1-gke.400 and release channel pinned
  min_master_version = var.min_master_version

  release_channel {
    channel = var.release_channel
  }

  # §5.3, §7: Only kube-dns (PROVIDER_UNSPECIFIED) or CLOUD_DNS allowed; custom CoreDNS is forbidden.
  dynamic "dns_config" {
    for_each = var.cluster_dns_provider == "CLOUD_DNS" ? [1] : []
    content {
      cluster_dns       = "CLOUD_DNS"
      cluster_dns_scope = "CLUSTER_SCOPE"
    }
  }

  # Network configuration
  network    = var.network
  subnetwork = var.subnetwork

  # Workload Identity for secure GCP service account binding
  workload_identity_config {
    workload_pool = "${var.project_id}.svc.id.goog"
  }

  # ─── SC-7: Boundary Protection ─────────────────────────────────────────────
  # POAM-024: deletion_protection now controlled independently of security compliance.
  # Allows staging (full security, ephemeral lifecycle) to be destroyed.
  # Prod: deletion_protection=true; dev/staging: deletion_protection=false
  deletion_protection = var.enable_deletion_protection

  # ─── SC-7: Private Cluster Configuration ───────────────────────────────────
  # Dev: Public nodes for easier access (unless org policy forces private nodes)
  # Prod: Private nodes with NAT for outbound traffic
  # enable_private_nodes can be set independently of restrict_control_plane to
  # satisfy constraints/compute.vmExternalIpAccess org policy without restricting
  # the control plane.
  dynamic "private_cluster_config" {
    for_each = (var.restrict_control_plane || var.enable_private_nodes) ? [1] : []
    content {
      enable_private_nodes    = true
      enable_private_endpoint = var.enable_private_master_endpoint
      master_ipv4_cidr_block  = var.master_ipv4_cidr_block
    }
  }

  # ─── AC-3: Master Authorized Networks ───────────────────────────────────────
  # Dev (!restrict_control_plane): Allow all (0.0.0.0/0) via fallback block below.
  # Enforcing (restrict_control_plane=true): Always emit
  # master_authorized_networks_config so GKE keeps the allowlist enabled
  # (zero external CIDRs allowed when authorized_networks = [] on Connect
  # Gateway-only non-prod clusters), rather than omitting the block and opening
  # 0.0.0.0/0.
  dynamic "master_authorized_networks_config" {
    for_each = var.restrict_control_plane ? [1] : []
    content {
      gcp_public_cidrs_access_enabled      = false
      private_endpoint_enforcement_enabled = true

      dynamic "cidr_blocks" {
        for_each = var.authorized_networks
        content {
          cidr_block   = cidr_blocks.value.cidr
          display_name = cidr_blocks.value.display_name
        }
      }
    }
  }

  # Fallback: Allow all for dev
  dynamic "master_authorized_networks_config" {
    for_each = !var.restrict_control_plane ? [1] : []
    content {
      cidr_blocks {
        cidr_block   = "0.0.0.0/0"
        display_name = "All (Dev Only)"
      }
    }
  }

  # ─── CM-7: Binary Authorization ─────────────────────────────────────────────
  # Dev: Disabled for faster deployments
  # Staging / Prod: Only signed images allowed (§1.1, §5.4)
  binary_authorization {
    evaluation_mode = var.enable_binary_authorization ? "PROJECT_SINGLETON_POLICY_ENFORCE" : "DISABLED"
  }

  # ─── SC-12, SC-13: Database Encryption (CMEK) ───────────────────────────────
  # GKE 1.32+ returns ALL_OBJECTS_ENCRYPTION_ENABLED, which hashicorp/google 6.50.0
  # rejects; keep state = "ENCRYPTED" and ignore_changes (POAM-2026-182).
  dynamic "database_encryption" {
    for_each = var.enable_cmek && var.kms_key_id != "" ? [1] : []
    content {
      state    = "ENCRYPTED"
      key_name = var.kms_key_id
    }
  }

  # Shielded nodes (always enabled for basic security)
  enable_shielded_nodes = true

  # ─── CNI: Dataplane V2 (Cilium/eBPF) + FQDNNetworkPolicy (§1.1, §5.3, §7) ──
  # Dataplane V2 (Cilium/eBPF via anetd) is enabled at cluster creation in every
  # posture (dev, staging, prod) alongside FQDNNetworkPolicy enforcement.
  # Cannot coexist with network_policy (Calico); only one must be active.
  # Must be set at cluster creation — not hot-upgradeable.
  datapath_provider          = var.enable_dataplane_v2 ? "ADVANCED_DATAPATH" : "DATAPATH_PROVIDER_UNSPECIFIED"
  enable_fqdn_network_policy = var.enable_dataplane_v2 && var.enable_fqdn_network_policy

  # Legacy Calico addon — only when Dataplane V2 is disabled.
  # Disabled automatically when dataplane_v2_enabled=true (GKE removes it).
  network_policy {
    enabled  = !var.enable_dataplane_v2
    provider = var.enable_dataplane_v2 ? "PROVIDER_UNSPECIFIED" : "CALICO"
  }

  addons_config {
    http_load_balancing { disabled = false }
    horizontal_pod_autoscaling { disabled = false }
    network_policy_config {
      disabled = var.enable_dataplane_v2 # must be disabled when DPv2 is active
    }
    gcs_fuse_csi_driver_config { enabled = var.enable_gcs_fuse_csi }
    gce_persistent_disk_csi_driver_config { enabled = true }
  }

  # ─── AU-2, AU-3: Logging Configuration ─────────────────────────────────────
  # Dev: Minimal logging
  # Staging / Prod: Comprehensive audit logs
  dynamic "logging_config" {
    for_each = var.enable_audit_logging ? [1] : []
    content {
      enable_components = [
        "SYSTEM_COMPONENTS",
        "WORKLOADS",
        "APISERVER",
        "SCHEDULER",
        "CONTROLLER_MANAGER"
      ]
    }
  }

  # ─── AU-9, SC-7: Monitoring & Dataplane V2 Observability (D-195-4, R-5) ─────
  # Staging / Prod: Managed Prometheus for compliance metrics plus GKE Dataplane
  # V2 advanced datapath observability (`enable_metrics` + Hubble `enable_relay`).
  # Paired with the cluster-scoped `NetworkLogging/default` (`networking.gke.io/v1alpha1`)
  # resource in `dataplane_v2_logging.tf`, this records L3/L4 allow and deny
  # NetworkPolicy verdicts in Cloud Logging (`logs/policy-action`).
  # Platform limitation (D-195-4, F-87): each GKE node logs up to 500 connections/s
  # before dropping excess policy log entries (policies remain enforced; dropped
  # counters appear on anetd `:9990/metrics` `policy_logging`), and Dataplane V2
  # emits L3/L4 records only (Linkerd mTLS encrypts L7 payloads in transit).
  dynamic "monitoring_config" {
    for_each = (var.enable_audit_logging || local.dataplane_v2_policy_logging_enabled) ? [1] : []
    content {
      enable_components = ["SYSTEM_COMPONENTS"]
      managed_prometheus {
        enabled = var.enable_audit_logging
      }
      dynamic "advanced_datapath_observability_config" {
        for_each = local.dataplane_v2_policy_logging_enabled ? [1] : []
        content {
          enable_metrics = true
          enable_relay   = true
        }
      }
    }
  }

  # IP allocation for pods and services
  ip_allocation_policy {
    cluster_secondary_range_name  = var.cluster_secondary_range_name
    services_secondary_range_name = var.services_secondary_range_name
    cluster_ipv4_cidr_block       = var.cluster_secondary_range_name == null ? var.pod_cidr : null
    services_ipv4_cidr_block      = var.services_secondary_range_name == null ? var.service_cidr : null
  }

  # Maintenance window
  maintenance_policy {
    daily_maintenance_window {
      start_time = var.maintenance_start_time
    }
  }

  # Resource labels
  resource_labels = merge(
    {
      environment = var.environment
      managed-by  = "terraform"
      component   = "governance-engine"
    },
    var.cluster_labels
  )

  # Ensure default-pool creation uses the dedicated node GSA and shielded boot
  node_config {
    service_account = local.node_service_account_email
    oauth_scopes    = ["https://www.googleapis.com/auth/cloud-platform"]

    shielded_instance_config {
      enable_secure_boot          = true
      enable_integrity_monitoring = true
    }
  }

  vertical_pod_autoscaling { enabled = var.enable_vertical_pod_autoscaling }

  lifecycle {
    # IC-04 / POAM-2026-174: master_authorized_networks_config and monitoring_config
    # are omitted from ignore_changes so Terraform reconciles out-of-band gcloud drift.
    ignore_changes = [
      node_version,
      database_encryption, # POAM-2026-182: provider 6.50.0 enum lacks ALL_OBJECTS_ENCRYPTION_ENABLED
      min_master_version,
      resource_labels,
    ]

    precondition {
      condition     = var.cluster_secondary_range_name == null || var.pod_cidr == null
      error_message = "cluster_secondary_range_name names an existing secondary range, so pod_cidr would be ignored: set pod_cidr = null (GKE takes the range's CIDR from the subnet)."
    }

    precondition {
      condition     = var.services_secondary_range_name == null || var.service_cidr == null
      error_message = "services_secondary_range_name names an existing secondary range, so service_cidr would be ignored: set service_cidr = null (GKE takes the range's CIDR from the subnet)."
    }
  }

  depends_on = [
    google_project_iam_member.gke_nodes_default_node_sa,
    google_project_iam_member.gke_nodes_artifact_registry_reader,
  ]
}

# ─── Pool 1: General On-Demand Node Pool (§3: general) ────────────────────────
# Hosts stateless governance control-plane workloads (gateway, OPA, NeMo,
# Langfuse, compliance-bridge, and reconciler).
#
# SC-39 Architecture Note (Kubernetes Baseline & GKE Sandbox Mode):
#   - CAGE's Terraform namespace (`infra/modules/k8s_namespace/main.tf`) and
#     in-cluster workload modules (`infra/modules/governed_advisor/main.tf`,
#     `infra/modules/gateway/main.tf`, `infra/modules/compliance_bridge/main.tf`)
#     enforce Pod Security Standards (`restricted`) across GKE workloads.
#   - GKE MicroVM (`sandbox_type = "microvm"` / nested virtualization) is
#     intentionally omitted on GKE so Pool 1 can remain on cost-efficient E2
#     instances (`e2-standard-4` / `e2-standard-8`, with optional `gvisor`
#     user-space kernel sandboxing via `var.enable_gvisor_sandbox`) and Pool 3
#     (`gpu-l4`, `g2-standard-8`) retains direct NVIDIA L4 PCIe passthrough.

resource "google_container_node_pool" "primary_nodes" {
  name     = "primary-node-pool"
  cluster  = google_container_cluster.primary.id
  location = local.cluster_location

  # Autoscaling for cost optimization
  initial_node_count = var.primary_node_pool_initial_count

  autoscaling {
    min_node_count = var.primary_node_pool_min_count
    max_node_count = var.primary_node_pool_max_count
  }

  # Node configuration
  node_config {
    machine_type = var.primary_node_pool_machine_type
    disk_size_gb = var.primary_node_pool_disk_size
    disk_type    = var.primary_node_pool_disk_type
    spot         = false

    # Optional SC-39 gVisor user-space kernel sandbox on E2 CPU nodes (requires image_type = "COS_CONTAINERD";
    # note: the node_config.sandbox_config block requires the hashicorp/google-beta provider, so under GA
    # hashicorp/google we set COS_CONTAINERD image_type and the sandbox.gke.io/runtime label).
    image_type = var.enable_gvisor_sandbox ? "COS_CONTAINERD" : null

    # Dedicated least-privilege node GSA; cloud-platform OAuth scope is intentionally retained and bounded by IAM (Decision A4 — see line 755, AC-6, POAM-2026-187)
    service_account = local.node_service_account_email
    oauth_scopes = [
      "https://www.googleapis.com/auth/cloud-platform",
    ]

    # Workload Identity
    workload_metadata_config {
      mode = "GKE_METADATA"
    }

    # Shielded instance features
    shielded_instance_config {
      enable_secure_boot          = true
      enable_integrity_monitoring = true
    }

    # Labels for workload scheduling
    labels = merge(
      {
        workload-type = "general"
        pool-name     = "general"
        environment   = var.environment
      },
      var.enable_gvisor_sandbox ? { "sandbox.gke.io/runtime" = "gvisor" } : {},
      var.primary_node_pool_labels
    )

    metadata = {
      disable-legacy-endpoints = "true"
    }
  }

  # Node management
  management {
    auto_repair  = true
    auto_upgrade = true
  }

  lifecycle {
    ignore_changes = [
      initial_node_count,
    ]
  }

  depends_on = [
    google_project_iam_member.gke_nodes_default_node_sa,
    google_project_iam_member.gke_nodes_artifact_registry_reader,
  ]
}

# ─── Pool 2: General-Spot Node Pool (§3: general-spot, staging only) ──────────
# c3-highcpu-4 Spot VMs (0-5 in staging), tainted cloud.google.com/gke-spot=true:NoSchedule.
# Stateless replicas and CI runs only; on-demand general pool acts as fallback.
# Governance-critical pods (gateway, reconciler) carry anti-Spot nodeAffinity (§3, §7).

resource "google_container_node_pool" "general_spot_nodes" {
  count = local.enable_general_spot ? 1 : 0

  name     = "general-spot"
  cluster  = google_container_cluster.primary.id
  location = local.cluster_location

  initial_node_count = var.general_spot_initial_count

  autoscaling {
    min_node_count = var.general_spot_min_count
    max_node_count = var.general_spot_max_count
  }

  node_config {
    machine_type = var.general_spot_machine_type
    disk_size_gb = 100
    disk_type    = "pd-balanced"
    spot         = true

    taint {
      key    = "cloud.google.com/gke-spot"
      value  = "true"
      effect = "NO_SCHEDULE"
    }

    service_account = local.node_service_account_email
    oauth_scopes = [
      "https://www.googleapis.com/auth/cloud-platform",
    ]

    workload_metadata_config {
      mode = "GKE_METADATA"
    }

    shielded_instance_config {
      enable_secure_boot          = true
      enable_integrity_monitoring = true
    }

    labels = {
      workload-type               = "general-spot"
      pool-name                   = "general-spot"
      "cloud.google.com/gke-spot" = "true"
      environment                 = var.environment
    }

    metadata = {
      disable-legacy-endpoints = "true"
    }
  }

  management {
    auto_repair  = true
    auto_upgrade = true
  }

  lifecycle {
    ignore_changes = [
      initial_node_count,
    ]
  }

  depends_on = [
    google_container_cluster.primary,
    google_container_node_pool.primary_nodes,
  ]
}

# ─── Pool 3: GPU Node Pool (§3: gpu-l4, for vLLM and vllm_reasoning) ─────────
# g2-standard-8, 1x nvidia-l4; pool-wide total_min_node_count / total_max_node_count
# across gpu_node_locations (location_policy = "ANY") so extra zones provide capacity
# fallback without multiplying counts.
# §3, §7: GPU Spot stays OFF in every posture so measurement runs are never preempted.

resource "google_container_node_pool" "gpu_nodes" {
  count = var.enable_gpu_node_pool ? 1 : 0

  name           = "gpu-node-pool-${var.gpu_type}"
  cluster        = google_container_cluster.primary.id
  location       = local.cluster_location
  node_locations = var.gpu_node_locations

  # GPU node pool sizing (initial_node_count is per-zone at creation; min/max are pool totals)
  initial_node_count = var.gpu_node_pool_initial_count

  autoscaling {
    total_min_node_count = var.gpu_node_pool_min_count
    total_max_node_count = var.gpu_node_pool_max_count
    location_policy      = "ANY"
  }

  # Node configuration with GPUs
  node_config {
    machine_type = var.gpu_node_pool_machine_type
    disk_size_gb = var.gpu_node_pool_disk_size
    disk_type    = var.gpu_node_pool_disk_type
    # §3, §7: GPU Spot stays off in every posture
    spot = false

    # GPU accelerator
    guest_accelerator {
      type  = var.gpu_type
      count = var.gpu_count
      gpu_driver_installation_config {
        gpu_driver_version = "DEFAULT"
      }
    }

    taint {
      key    = "nvidia.com/gpu"
      value  = "present"
      effect = "NO_SCHEDULE"
    }

    # Dedicated least-privilege node GSA; cloud-platform OAuth scope is intentionally retained and bounded by IAM (Decision A4 — see line 755, AC-6, POAM-2026-187)
    service_account = local.node_service_account_email
    oauth_scopes = [
      "https://www.googleapis.com/auth/cloud-platform",
    ]

    # Workload Identity
    workload_metadata_config {
      mode = "GKE_METADATA"
    }

    # Shielded instance features
    shielded_instance_config {
      enable_secure_boot          = true
      enable_integrity_monitoring = true
    }

    # GKE Image Streaming (Container File System API) for multi-GB vLLM images
    gcfs_config {
      enabled = true
    }

    # Labels for GPU workload scheduling
    labels = merge(
      {
        workload-type    = "gpu"
        pool-name        = "gpu-l4"
        gpu-type         = var.gpu_type
        environment      = var.environment
        "nvidia.com/gpu" = "true"
      },
      var.gpu_node_pool_labels
    )

    metadata = {
      disable-legacy-endpoints = "true"
    }
  }

  # Node management
  management {
    auto_repair  = true
    auto_upgrade = true
  }

  lifecycle {
    precondition {
      condition = (
        length(var.gpu_node_locations) > 0 &&
        alltrue([for z in var.gpu_node_locations : startswith(z, "${var.region}-")])
      )
      error_message = "gpu_node_locations (${join(", ", var.gpu_node_locations)}) must be non-empty and within region '${var.region}'."
    }

    precondition {
      condition = (
        !(var.gpu_type == "nvidia-l4" || startswith(var.gpu_node_pool_machine_type, "g2-")) ||
        !contains(keys(local.verified_l4_g2_zones), var.region) ||
        alltrue([for z in var.gpu_node_locations : contains(local.verified_l4_g2_zones[var.region], z)])
      )
      error_message = "One or more gpu_node_locations (${join(", ", var.gpu_node_locations)}) do not offer '${var.gpu_type}' / '${var.gpu_node_pool_machine_type}' in region '${var.region}' (POAM-2026-132)."
    }

    ignore_changes = [
      initial_node_count,

      # node_locations is immutable on GKE node pools — any change forces
      # destroy+recreate, which would drain vllm-inference and vllm-reasoning
      # GPU workloads. GKE also auto-populates node_locations from the cluster
      # zone after creation, so the live value may differ from the config.
      node_locations,
    ]
  }

  # Ensure cluster is fully created before adding GPU node pool
  depends_on = [
    google_container_cluster.primary,
    google_container_node_pool.primary_nodes,
  ]
}

# ─── Pool 4: ClickHouse Node Pool (Local SSD, Tainted — §3, §7) ───────────────

resource "google_container_node_pool" "clickhouse_nodes" {
  count = var.enable_clickhouse_node_pool ? 1 : 0

  name     = "clickhouse-node-pool"
  cluster  = google_container_cluster.primary.id
  location = local.cluster_location

  initial_node_count = local.clickhouse_initial_count

  autoscaling {
    min_node_count = local.clickhouse_min_count
    max_node_count = local.clickhouse_max_count
  }

  node_config {
    machine_type = var.clickhouse_node_pool_machine_type
    disk_size_gb = 100
    disk_type    = "pd-ssd"
    # §7 Pitfalls: ClickHouse must NEVER run on Spot nodes
    spot = false

    # §1.1, §2.6, §3: Local NVMe SSD for ClickHouse hot parts
    local_nvme_ssd_block_config {
      local_ssd_count = var.clickhouse_node_pool_local_ssd_count
    }

    # §3, §7: Taint pool workload=clickhouse:NoSchedule so general workloads
    # never land on ClickHouse local-SSD nodes.
    taint {
      key    = "workload"
      value  = "clickhouse"
      effect = "NO_SCHEDULE"
    }

    service_account = local.node_service_account_email
    oauth_scopes = [
      "https://www.googleapis.com/auth/cloud-platform",
    ]

    workload_metadata_config {
      mode = "GKE_METADATA"
    }

    shielded_instance_config {
      enable_secure_boot          = true
      enable_integrity_monitoring = true
    }

    labels = {
      workload      = "clickhouse"
      workload-type = "clickhouse"
      pool-name     = "clickhouse"
      environment   = var.environment
    }

    metadata = {
      disable-legacy-endpoints = "true"
    }
  }

  management {
    auto_repair  = true
    auto_upgrade = true
  }

  lifecycle {
    ignore_changes = [
      initial_node_count,
    ]
  }

  depends_on = [
    google_container_cluster.primary,
    google_container_node_pool.primary_nodes,
  ]
}

# ─── Additional Custom Node Pools (§3: var.node_pools list) ───────────────────

resource "google_container_node_pool" "extra_pools" {
  for_each = { for p in var.node_pools : p.name => p }

  name               = each.value.name
  cluster            = google_container_cluster.primary.id
  location           = local.cluster_location
  initial_node_count = each.value.initial_count

  autoscaling {
    min_node_count = each.value.min_count
    max_node_count = each.value.max_count
  }

  node_config {
    machine_type = each.value.machine_type
    disk_size_gb = each.value.disk_size_gb
    disk_type    = each.value.disk_type
    spot         = each.value.spot

    dynamic "local_nvme_ssd_block_config" {
      for_each = each.value.local_ssd_count > 0 ? [1] : []
      content {
        local_ssd_count = each.value.local_ssd_count
      }
    }

    dynamic "taint" {
      for_each = each.value.taints
      content {
        key    = taint.value.key
        value  = taint.value.value
        effect = taint.value.effect
      }
    }

    service_account = local.node_service_account_email
    oauth_scopes = [
      "https://www.googleapis.com/auth/cloud-platform",
    ]

    workload_metadata_config {
      mode = "GKE_METADATA"
    }

    shielded_instance_config {
      enable_secure_boot          = true
      enable_integrity_monitoring = true
    }

    labels = merge(
      {
        pool-name   = each.value.name
        environment = var.environment
      },
      each.value.labels
    )

    metadata = {
      disable-legacy-endpoints = "true"
    }
  }

  management {
    auto_repair  = true
    auto_upgrade = true
  }

  depends_on = [
    google_container_cluster.primary,
    google_container_node_pool.primary_nodes,
  ]
}

# ─── Dedicated Least-Privilege GKE Node Service Account (AC-6, POAM-2026-187) ─
# Replaces the implicit Compute Engine default service account
# (<PROJECT_NUMBER>-compute@developer.gserviceaccount.com) across every GKE
# node_config block (`CP-5` in docs/BREAKING_CHANGES.md).
#
# Decision A3 (Minimal IAM roles on the dedicated node GSA):
#   Grants only roles/container.defaultNodeServiceAccount (Cloud Logging,
#   Cloud Monitoring, and node-metadata baseline per Google GKE hardening
#   guidance) and roles/artifactregistry.reader (kubelet image pulls from
#   Artifact Registry). Note: rebinding GKE node pools removes the default
#   compute SA from GKE nodes only; any project-level or SA-level IAM grants on
#   <PROJECT_NUMBER>-compute@developer.gserviceaccount.com must be revoked
#   separately so other workloads defaulting to it do not inherit them
#   (POAM-2026-165, POAM-2026-187).
#
# Decision A4 (Why oauth_scopes = ["https://www.googleapis.com/auth/cloud-platform"] stays):
#   Every node_config block intentionally retains the `cloud-platform` OAuth
#   access scope. In GCP, a VM's effective permissions equal the intersection
#   of its legacy OAuth access scopes and the IAM roles granted to its attached
#   service account (`effective = scope ∩ IAM`). When `service_account` was
#   omitted ("default"), `cloud-platform` exposed every over-broad role on the
#   Compute Engine default SA. With `service_account = local.node_service_account_email`,
#   Google's GKE hardening guidance recommends setting `oauth_scopes` to
#   `cloud-platform` and enforcing least privilege exclusively through the
#   dedicated GSA's IAM roles above, rather than maintaining brittle legacy
#   per-API OAuth scope lists (`devstorage.read_only`, `logging.write`, etc.).

locals {
  node_service_account_id    = "cage-gke-nodes-${var.environment}"
  node_service_account_email = "${google_service_account.gke_nodes.account_id}@${var.project_id}.iam.gserviceaccount.com"
}

resource "google_service_account" "gke_nodes" {
  account_id   = local.node_service_account_id
  display_name = "CAGE GKE Node Service Account (${var.environment})"
  description  = "Dedicated least-privilege node VM service account for GKE cluster ${var.cluster_name} (AC-6 / POAM-2026-187)."
  project      = var.project_id
}

resource "google_project_iam_member" "gke_nodes_default_node_sa" {
  project = var.project_id
  role    = "roles/container.defaultNodeServiceAccount"
  member  = "serviceAccount:${local.node_service_account_email}"
}

resource "google_project_iam_member" "gke_nodes_artifact_registry_reader" {
  project = var.project_id
  role    = "roles/artifactregistry.reader"
  member  = "serviceAccount:${local.node_service_account_email}"
}
