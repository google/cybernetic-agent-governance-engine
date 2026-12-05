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

# Install SHA-256 verified Helm CLI binary so local and CI render identical YAML.

set -euo pipefail

HELM_VERSION="3.17.3"
HELM_TARBALL_SHA256="ee88b3c851ae6466a3de507f7be73fe94d54cbf2987cbaa3d1a3832ea331f2cd"
HELM_BIN_SHA256="c16af303055cfe1c1e64652b547cfdbed924e89fd2a20d8632d797978c14def3"
HELM_INSTALL_DIR="${HELM_INSTALL_DIR:-/usr/local/bin}"

os_name="$(uname -s)"
arch_name="$(uname -m)"
if [[ "${os_name}" != "Linux" || "${arch_name}" != "x86_64" ]]; then
  echo "::error::install_pinned_helm.sh supports Linux x86_64 only (got ${os_name}/${arch_name})" >&2
  exit 1
fi

tmp_dir="$(mktemp -d "${RUNNER_TEMP:-/tmp}/cage-helm.XXXXXX")"
trap 'rm -rf "${tmp_dir}"' EXIT

tarball="${tmp_dir}/helm-v${HELM_VERSION}-linux-amd64.tar.gz"
curl --proto '=https' --tlsv1.2 -sSfL --retry 5 --retry-connrefused \
  -o "${tarball}" \
  "https://get.helm.sh/helm-v${HELM_VERSION}-linux-amd64.tar.gz"
echo "${HELM_TARBALL_SHA256}  ${tarball}" | sha256sum -c -

tar -xzf "${tarball}" -C "${tmp_dir}" linux-amd64/helm
echo "${HELM_BIN_SHA256}  ${tmp_dir}/linux-amd64/helm" | sha256sum -c -
chmod 0755 "${tmp_dir}/linux-amd64/helm"

if [[ -w "${HELM_INSTALL_DIR}" ]]; then
  mv -f "${tmp_dir}/linux-amd64/helm" "${HELM_INSTALL_DIR}/helm"
else
  sudo mv -f "${tmp_dir}/linux-amd64/helm" "${HELM_INSTALL_DIR}/helm"
fi

if [[ "${HELM_INSTALL_DIR}" == "/usr/local/bin" ]]; then
  resolved_helm="$(command -v helm)"
  if [[ "${resolved_helm}" != "/usr/local/bin/helm" ]]; then
    echo "::error::Expected helm on PATH to resolve to /usr/local/bin/helm, got ${resolved_helm}" >&2
    exit 1
  fi
fi

"${HELM_INSTALL_DIR}/helm" version --short
