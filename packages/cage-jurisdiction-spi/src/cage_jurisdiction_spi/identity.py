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

"""Request-scoped caller workload identity context shared across kernel and SPI."""

from __future__ import annotations

import contextvars

#: Verified workload identity for the request being served.
_VERIFIED_CLIENT_IDENTITY: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "cage_verified_client_identity", default=None
)


def current_client_identity() -> str | None:
    """Return the verified workload identity of the request being served."""
    return _VERIFIED_CLIENT_IDENTITY.get()


__all__ = ["_VERIFIED_CLIENT_IDENTITY", "current_client_identity"]
