"""Reading Tripwire runs and scoring detectors against them.

Nothing here talks to a model or starts a process: it reads what a run left on
disk. That split is what makes the evaluation reproducible — the expensive part
(agents writing code) happens once, and every table can be rebuilt from the
saved runs afterwards.
"""
