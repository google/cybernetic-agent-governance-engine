#!/usr/bin/env bash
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
#
# Runs ``oscal_ssp_exporter export --check`` for one region in a child Python
# process. Kept in shell so Python sources under scripts/ never reference the
# region env-var literal outside src/gateway/governance/env_posture.py.

set -euo pipefail

if [[ $# -lt 2 ]]; then
  echo "usage: $0 <python-bin> <region> [exporter-args...]" >&2
  exit 2
fi

python_bin="$1"
region="$2"
shift 2

case "${region}" in
  US_FED|EU_ECB|APAC_MAS) ;;
  *)
    echo "unsupported region: ${region}" >&2
    exit 2
    ;;
esac

export CAGE_DEPLOYMENT_REGION="${region}"
exec "${python_bin}" -m src.gateway.governance.oscal_ssp_exporter export --check "$@"
