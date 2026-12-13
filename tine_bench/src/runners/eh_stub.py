#!/usr/bin/env python3
"""Stateful stub `eh` CLI backing Bash baseline runs against a `SimFixture`."""

import argparse
import fcntl
import json
import os
import sys


MASK64 = 0xFFFFFFFFFFFFFFFF


def load_state(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_SH)
        try:
            return json.load(fh)
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


def save_state(path: str, state: dict) -> None:
    tmp_path = f"{path}.tmp.{os.getpid()}"
    with open(tmp_path, "w", encoding="utf-8") as fh:
        json.dump(state, fh, separators=(",", ":"))
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp_path, path)


def with_locked_state(path: str, fn):
    with open(path, "r+", encoding="utf-8") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        try:
            state = json.load(fh)
            result = fn(state)
            fh.seek(0)
            fh.truncate()
            json.dump(state, fh, separators=(",", ":"))
            fh.flush()
            return result
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


def match_agent_report(fixture: dict, prompt: str) -> dict:
    for rule in fixture.get("agents", []):
        needle = rule.get("prompt_contains", "")
        if needle == "" or needle in prompt:
            return {
                "found": bool(rule.get("found", False)),
                "summary": rule.get("summary", ""),
                "text": rule.get("text", ""),
                "status": rule.get("status", "ok"),
                "ok": bool(rule.get("ok", True)),
                "data": rule.get("data", None),
            }
    raise RuntimeError(f"no scripted reply in fixture for spawned agent prompt: {prompt}")


def next_splitmix64(state: dict) -> int:
    s = (int(state["rng_state"]) + 0x9E3779B97F4A7C15) & MASK64
    state["rng_state"] = s
    z = s
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK64
    z = (z ^ (z >> 31)) & MASK64
    return z


def main() -> int:
    state_file = os.environ.get("EH_STATE_FILE")
    if not state_file:
        print("missing EH_STATE_FILE", file=sys.stderr)
        return 2

    parser = argparse.ArgumentParser(prog="eh")
    sub = parser.add_subparsers(dest="cap", required=True)

    # agents
    p_agents = sub.add_parser("agents")
    agents_sub = p_agents.add_subparsers(dest="cmd", required=True)

    p_spawn = agents_sub.add_parser("spawn")
    p_spawn.add_argument("--prompt", required=True)
    p_spawn.add_argument("--budget", type=int, default=None)
    p_spawn.add_argument("--grant", action="append", default=[])
    p_spawn.add_argument("--profile", default=None)

    p_send = agents_sub.add_parser("send")
    p_send.add_argument("--id", required=True)
    p_send.add_argument("--message", required=True)

    p_wait = agents_sub.add_parser("wait")
    p_wait.add_argument("--id", required=True)

    p_jall = agents_sub.add_parser("join_all")
    p_jall.add_argument("ids", nargs="*")

    p_jany = agents_sub.add_parser("join_any")
    p_jany.add_argument("ids", nargs="+")

    # judge
    p_judge = sub.add_parser("judge")
    judge_sub = p_judge.add_subparsers(dest="cmd", required=True)
    p_ask = judge_sub.add_parser("ask")
    p_ask.add_argument("--state", required=True)
    p_ask.add_argument("--question", action="append", required=True)

    # exec
    p_exec = sub.add_parser("exec")
    exec_sub = p_exec.add_subparsers(dest="cmd_name", required=True)
    p_run = exec_sub.add_parser("run")
    p_run.add_argument("--cmd", required=True)
    p_run.add_argument("--timeout", type=int, default=30)

    # transcript
    p_tx = sub.add_parser("transcript")
    tx_sub = p_tx.add_subparsers(dest="cmd", required=True)
    tx_sub.add_parser("read")
    p_prop = tx_sub.add_parser("propose")
    p_prop.add_argument("--json", required=True)

    # clock
    p_clock = sub.add_parser("clock")
    clock_sub = p_clock.add_subparsers(dest="cmd", required=True)
    clock_sub.add_parser("now")

    # rand
    p_rand = sub.add_parser("rand")
    rand_sub = p_rand.add_subparsers(dest="cmd", required=True)
    rand_sub.add_parser("u64")
    p_range = rand_sub.add_parser("range")
    p_range.add_argument("--low", type=int, required=True)
    p_range.add_argument("--high", type=int, required=True)

    args = parser.parse_args()

    try:
        if args.cap == "agents":
            if args.cmd == "spawn":
                def op(st):
                    aid = f"agent-{st['next_agent_id']}"
                    st["next_agent_id"] += 1
                    st["spawned"][aid] = args.prompt
                    return aid
                print(with_locked_state(state_file, op))
                return 0

            if args.cmd == "send":
                def op(st):
                    if args.id not in st["spawned"]:
                        raise RuntimeError(f"unknown agent {args.id}")
                    st["agent_messages"].setdefault(args.id, []).append(args.message)
                with_locked_state(state_file, op)
                return 0

            if args.cmd == "wait":
                st = load_state(state_file)
                prompt = st["spawned"].get(args.id)
                if prompt is None:
                    raise RuntimeError(f"unknown agent {args.id}")
                rep = match_agent_report(st["fixture"], prompt)
                print(json.dumps(rep, separators=(",", ":")))
                return 0

            if args.cmd == "join_all":
                st = load_state(state_file)
                items = []
                for aid in args.ids:
                    prompt = st["spawned"].get(aid)
                    if prompt is None:
                        raise RuntimeError(f"unknown agent {aid}")
                    rep = match_agent_report(st["fixture"], prompt)
                    items.append({"ok": True, "report": rep})
                print(json.dumps(items, separators=(",", ":")))
                return 0

            if args.cmd == "join_any":
                st = load_state(state_file)
                first_id = args.ids[0]
                prompt = st["spawned"].get(first_id)
                if prompt is None:
                    raise RuntimeError(f"unknown agent {first_id}")
                rep = match_agent_report(st["fixture"], prompt)
                out = {"index": 0, "report": rep, "remaining": args.ids[1:]}
                print(json.dumps(out, separators=(",", ":")))
                return 0

        if args.cap == "judge" and args.cmd == "ask":
            st = load_state(state_file)
            rules = st["fixture"].get("judge", [])
            verdicts = []
            for q in args.question:
                matched = None
                for r in rules:
                    sc = r.get("state_contains", "")
                    qc = r.get("question_contains", "")
                    if (sc == "" or sc in args.state) and (qc == "" or qc in q):
                        matched = r
                        break
                if matched is None:
                    raise RuntimeError(f"no scripted judge reply for question: {q}")
                verdicts.append({
                    "question": q,
                    "answer": bool(matched.get("answer", False)),
                    "reason": matched.get("reason", ""),
                })
            print(json.dumps({"verdicts": verdicts}, separators=(",", ":")))
            return 0

        if args.cap == "exec" and args.cmd_name == "run":
            st = load_state(state_file)
            if not st["fixture"].get("allow_exec", True):
                print("exec is not permitted in this grant", file=sys.stderr)
                return 1
            rules = st["fixture"].get("exec", [])
            matched = None
            for r in rules:
                cc = r.get("cmd_contains", "")
                if cc == "" or cc in args.cmd:
                    matched = r
                    break
            if matched is None:
                raise RuntimeError(f"no scripted exec reply for cmd: {args.cmd}")
            out = {
                "exit_code": int(matched.get("exit_code", 0)),
                "stdout": matched.get("stdout", ""),
                "stderr": matched.get("stderr", ""),
            }
            print(json.dumps(out, separators=(",", ":")))
            return 0

        if args.cap == "transcript":
            if args.cmd == "read":
                st = load_state(state_file)
                print(st["transcript"])
                return 0
            if args.cmd == "propose":
                def op(st):
                    if st["fixture"].get("transcript_accept_propose", True):
                        st["transcript"] = args.json
                        return True
                    return False
                accepted = with_locked_state(state_file, op)
                print("true" if accepted else "false")
                return 0

        if args.cap == "clock" and args.cmd == "now":
            def op(st):
                val = int(st["clock_ms"])
                st["clock_ms"] = (val + 1) & MASK64
                return val
            print(with_locked_state(state_file, op))
            return 0

        if args.cap == "rand":
            if args.cmd == "u64":
                print(with_locked_state(state_file, next_splitmix64))
                return 0
            if args.cmd == "range":
                if args.low >= args.high:
                    raise RuntimeError(f"invalid rand range [{args.low}, {args.high})")
                def op(st):
                    span = args.high - args.low
                    return args.low + (next_splitmix64(st) % span)
                print(with_locked_state(state_file, op))
                return 0

        print("unknown command", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"eh error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
