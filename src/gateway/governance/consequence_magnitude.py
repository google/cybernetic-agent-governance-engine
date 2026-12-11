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

"""Declared consequence magnitudes: the one rule every consequence check applies.

A domain plugin declares, per action, where the magnitudes of the action's
consequence sit in its ``params`` and how many minor-unit digits each has
(:class:`~src.gateway.governance.contracts.ConsequenceMagnitude`).
:func:`~src.gateway.governance.governor.assembly.assemble_governor` validates
the declarations and builds one immutable :class:`ConsequenceMagnitudes`
policy, which is passed explicitly, never looked up, to every place a
consequence is checked:

* a jurisdiction tier's pre-flight, before an external authority is consulted;
* :func:`~src.gateway.governance.consequence_token_service.mint_consequence_token_finding`,
  before a ConsequenceToken is signed;
* :class:`~src.gateway.governance.consequence_gateway.ConsequenceGateway`,
  after the ``act`` digest matches and before the single-use marker is
  consumed.

Each refuses on its own; none relies on another having run. The rule names
no domain key: the paths are the domain's, and the kernel only walks them.

Reason codes (:class:`MagnitudeReason`):

* ``MAGNITUDE_UNDECLARED``: the payload names no action, or its action has no
  declaration (no policy at all declares nothing). Fail closed: an action the
  domain never described is refused rather than assumed magnitude-free.
* ``MAGNITUDE_ABSENT``: a declared path is missing, or ``params`` or an
  intermediate key along the path is not a mapping. Paths are relative to
  ``params``; a magnitude anywhere else, at the payload's top level for
  example, is not where the declaration says, so it does not count.
* ``MAGNITUDE_INVALID``: the value is a boolean, not a number, not finite, not
  a whole number of minor units, not positive, or more than 2**53-1 minor
  units.

Whole minor units: params carry magnitudes as numbers of major units, and the
finance domain's are floats (``12.34``). The kernel converts exactly, using
``Decimal(repr(v))`` for a float (the shortest repr, which round-trips to the
same double, so it is the decimal the sender wrote) and ``Decimal(v)`` for an
int, then scales by ``10**minor_unit_digits``. The result must be a whole
number in ``1..2**53-1``: ``12.345`` at two digits is a fraction of a cent
("dust") and is refused, and the bound keeps every magnitude exactly
representable for a consumer that compares in minor units.
"""

from __future__ import annotations

from cage_jurisdiction_spi.consequence_magnitude import (
    MAX_SAFE_MINOR_UNITS,
    ConsequenceMagnitudes,
    MagnitudeReason,
    MagnitudeViolation,
    describe,
    magnitude_violations,
)

__all__ = [
    "MAX_SAFE_MINOR_UNITS",
    "ConsequenceMagnitudes",
    "MagnitudeReason",
    "MagnitudeViolation",
    "describe",
    "magnitude_violations",
]
