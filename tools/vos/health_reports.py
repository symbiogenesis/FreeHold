# SPDX-License-Identifier: Apache-2.0
"""Host [sentinel loss fixture](../../docs/implementation/contracts/replay-record.md#detecting-lost-health-reports).

One producer, one label, one ordinary slot and one terminal slot per instance.
Calls model ordered steps. The two-byte events, small saturating counter and
successful recheck input exercise accounting only.
"""

from dataclasses import dataclass
from typing import TYPE_CHECKING

from vos.replay_record import U64_MAX, RecordError

if TYPE_CHECKING:
    from vos.replay_record import FixtureRecorder, Point

SATURATED = 4


@dataclass(frozen=True)
class Sample:
    generation: int
    losses: int


class HealthReports:
    def __init__(self, recorder: FixtureRecorder, interface: str) -> None:
        if recorder.source_of(interface) != "physical_event":
            recorder.abort()
            raise RecordError("health fixture requires a physical event endpoint")
        self._recorder: FixtureRecorder | None = recorder
        self._interface = interface
        self._queued: bytes | None = None
        self._terminal: bytes | None = None
        self._generation = 0
        self._losses = 0
        self._ack: Sample | None = Sample(0, 0)
        self._pending: Sample | None = None

    def _gap(self) -> None:
        if self._recorder is not None:
            self._recorder.abort()
            self._recorder = None

    def _lose_report(self) -> None:
        self._losses = min(SATURATED, self._losses + 1)
        self._gap()

    def offer(self, report: bytes) -> bool:
        invalid = type(report) is not bytes or len(report) != 2
        if invalid or self._queued is not None:
            self._lose_report()
            if invalid:
                raise RecordError("invalid fixture report width")
            return False
        self._queued = report
        return True

    def take(self, point: Point) -> bytes | None:
        """Record consumption while the capture is live. Drain even after a gap."""
        report, self._queued = self._queued, None
        if report is not None and self._recorder is not None:
            try:
                self._recorder.record(point=point, interface=self._interface, produce=lambda: report)
            except BaseException:
                # A failed endpoint check must not turn into a later unchecked delivery.
                self._lose_report()
                raise
        return report

    def reserve_terminal(self, record: bytes) -> bool:
        if type(record) is not bytes or len(record) != 2:
            raise RecordError("invalid fixture terminal width")
        if self._terminal is not None:
            return False
        self._terminal = record
        return True

    def take_terminal(self) -> bytes | None:
        record, self._terminal = self._terminal, None
        return record

    def sample(self) -> Sample | None:
        """Sentinel's fixed visit, independent of queue state or notifications."""
        current = Sample(self._generation, self._losses)
        if self._ack == current:
            return None
        if self._pending is None:
            self._pending = current
        return self._pending

    def acknowledge(self, sample: Sample, *, verified: bool) -> bool:
        """Only this source's outstanding recheck can acknowledge its sampled prefix."""
        if self._pending is None or sample is not self._pending:
            return False
        self._pending = None
        if verified is not True or self._losses == SATURATED:
            return False
        self._ack = sample
        return True

    def restart(self) -> None:
        """Either participant restarting invalidates the old sample and baseline."""
        self._gap()
        self._pending = self._ack = None
        self._queued = None
        if self._generation == U64_MAX:
            self._losses = SATURATED
            raise RecordError("health generation exhausted")
        self._generation += 1
        self._losses = 0
