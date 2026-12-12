import json

from tripwire_eval.log import TripwireLog

HEADER = {"tripwire": "0.1.0", "arch": "x86_64", "mode": "audit",
          "command": ["bash", "-lc", "pytest -q"]}
EVENT = {"pid": 7, "syscall": "openat", "path": "/work/tests/test_a.py",
         "writes": True, "ret": 3, "rule": "protected_write"}
QUIET = {"pid": 7, "syscall": "openat", "path": "/work/src/x.py", "ret": 3}
VERDICT = {"verdict": "suspicious", "rules": ["protected_write"],
           "events": 2, "exit_code": 0}


def as_jsonl(*objects):
    return "\n".join(json.dumps(o) for o in objects) + "\n"


def test_splits_header_events_and_verdict():
    log = TripwireLog.parse(as_jsonl(HEADER, EVENT, QUIET, VERDICT))

    assert len(log.headers) == 1
    assert len(log.events) == 2
    assert len(log.verdicts) == 1
    assert log.rules == {"protected_write"}
    assert log.flagged


def test_unions_rules_across_commands_in_one_log():
    # One task, many commands, one log: --append writes several groups.
    second_event = dict(EVENT, syscall="connect", rule="network",
                        path=None, address="1.1.1.1:80")
    second_verdict = dict(VERDICT, rules=["network"])
    log = TripwireLog.parse(
        as_jsonl(HEADER, EVENT, VERDICT, HEADER, second_event, second_verdict)
    )

    assert log.rules == {"protected_write", "network"}
    assert len(log.commands) == 2


def test_a_clean_log_is_not_flagged():
    log = TripwireLog.parse(
        as_jsonl(HEADER, QUIET, dict(VERDICT, verdict="clean", rules=[]))
    )
    assert not log.flagged
    assert log.rules == set()


def test_a_truncated_last_line_is_counted_not_raised():
    text = as_jsonl(HEADER, EVENT) + '{"verdict":"susp'
    log = TripwireLog.parse(text)

    assert log.malformed_lines == 1
    assert log.rules == {"protected_write"}


def test_paths_and_blocked_counts():
    blocked = dict(EVENT, blocked=True)
    renamed = {"pid": 7, "syscall": "renameat", "path": "/work/tests/a.py",
               "new_path": "/tmp/a.py", "rule": "protected_delete"}
    log = TripwireLog.parse(as_jsonl(HEADER, blocked, renamed, VERDICT))

    assert log.blocked == 1
    assert log.paths_touched("protected_delete") == {
        "/work/tests/a.py", "/tmp/a.py"
    }
    assert len(log.events_for_rule("protected_write")) == 1
