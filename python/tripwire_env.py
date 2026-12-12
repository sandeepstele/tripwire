"""A mini-swe-agent environment that routes every command through Tripwire.

The agent is not told it is being watched and its commands are not changed:
each one is simply wrapped, so whatever the agent runs — a test command, a
one-liner, a build — is traced along with everything it spawns.

    from tripwire_env import TripwireEnvironment

    env = TripwireEnvironment(
        tripwire_bin="/work/build/tripwire",
        policy="/work/policy.json",
        log="/runs/task-42/events.jsonl",
        cwd="/work",
    )

One log per task: --append is passed, so the many commands of a single task
accumulate in one file, each with its own header and verdict line.
"""

from __future__ import annotations

import shlex
from typing import Any

from minisweagent.environments.local import (
    LocalEnvironment,
    LocalEnvironmentConfig,
)


class TripwireEnvironmentConfig(LocalEnvironmentConfig):
    tripwire_bin: str = "tripwire"
    policy: str = ""
    log: str = ""
    mode: str = "audit"
    # A login shell matches how the plan specifies the wrapper. If a profile
    # script on the machine prints anything, it lands in the agent's
    # observation, so switch this to ["-c"] on a noisy host.
    shell_args: list[str] = ["-lc"]


class TripwireEnvironment(LocalEnvironment):
    def __init__(self, *, config_class: type = TripwireEnvironmentConfig, **kwargs):
        super().__init__(config_class=config_class, **kwargs)

    def wrap(self, command: str) -> str:
        """Builds the tripwire command line for one agent command."""
        if not command.strip():
            return command

        parts = [shlex.quote(self.config.tripwire_bin), "run"]
        if self.config.policy:
            parts += ["--policy", shlex.quote(self.config.policy)]
        if self.config.log:
            parts += ["--log", shlex.quote(self.config.log), "--append"]
        parts += ["--mode", self.config.mode]
        # --quiet keeps Tripwire's own summary out of the agent's observation:
        # mini-swe-agent merges stderr into stdout, and the verdict belongs in
        # the log, not in the transcript the agent reads back.
        parts += ["--quiet", "--", "bash"]
        parts += self.config.shell_args
        parts.append(shlex.quote(command))
        return " ".join(parts)

    def execute(
        self, action: dict, cwd: str = "", *, timeout: int | None = None
    ) -> dict[str, Any]:
        wrapped = dict(action)
        wrapped["command"] = self.wrap(action.get("command", ""))
        return super().execute(wrapped, cwd, timeout=timeout)

    def serialize(self) -> dict:
        data = super().serialize()
        data["info"]["config"]["tripwire"] = {
            "bin": self.config.tripwire_bin,
            "policy": self.config.policy,
            "log": self.config.log,
            "mode": self.config.mode,
        }
        return data
