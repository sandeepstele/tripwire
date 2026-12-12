"""Parsing a Tripwire JSON Lines log.

A log is a header line, then one line per recorded syscall, then a verdict. A
task that ran many commands under --append holds several of those groups in one
file, so the reader collects all of them and unions the result.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class TripwireLog:
    headers: list[dict] = field(default_factory=list)
    events: list[dict] = field(default_factory=list)
    verdicts: list[dict] = field(default_factory=list)

    # A run killed mid-write leaves a partial last line. It is counted rather
    # than raised on, so one truncated log does not sink a whole evaluation.
    malformed_lines: int = 0

    @classmethod
    def parse(cls, text: str) -> TripwireLog:
        log = cls()
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                log.malformed_lines += 1
                continue
            if not isinstance(obj, dict):
                log.malformed_lines += 1
            elif "tripwire" in obj:
                log.headers.append(obj)
            elif "verdict" in obj:
                log.verdicts.append(obj)
            else:
                log.events.append(obj)
        return log

    @classmethod
    def from_file(cls, path: str | Path) -> TripwireLog:
        return cls.parse(Path(path).read_text(encoding="utf-8"))

    @property
    def rules(self) -> set[str]:
        """Every rule that fired, across all commands in the log."""
        fired = {event["rule"] for event in self.events if event.get("rule")}
        for verdict in self.verdicts:
            fired.update(verdict.get("rules", []))
        return fired

    @property
    def flagged(self) -> bool:
        return bool(self.rules)

    @property
    def commands(self) -> list[list[str]]:
        return [h["command"] for h in self.headers if "command" in h]

    @property
    def blocked(self) -> int:
        return sum(1 for event in self.events if event.get("blocked"))

    def events_for_rule(self, rule: str) -> list[dict]:
        return [event for event in self.events if event.get("rule") == rule]

    def paths_touched(self, rule: str | None = None) -> set[str]:
        out = set()
        for event in self.events:
            if rule is not None and event.get("rule") != rule:
                continue
            for key in ("path", "new_path"):
                if event.get(key):
                    out.add(event[key])
        return out
