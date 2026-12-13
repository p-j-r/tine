#!/usr/bin/env python3
"""Minimal `tine serve` `{packet, 4}` reference client."""
import json, os, struct, subprocess, sys, tempfile

SOURCE = """\
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let t = cx.clock.now().await?;
    let _tree = cx.vc.repo("demo").await?.at("main@tip").await?;
    println!("clock={t}");
    Ok(())
}
"""

def send_frame(pipe, header: dict, payload: bytes = b"") -> None:
    hdr = json.dumps(header).encode("utf-8")
    body = struct.pack(">I", len(hdr)) + hdr + payload
    pipe.write(struct.pack(">I", len(body)) + body)
    pipe.flush()

def read_exact(pipe, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = pipe.read(n - len(buf))
        if not chunk:
            raise EOFError(f"unexpected EOF reading frame ({len(buf)}/{n})")
        buf.extend(chunk)
    return bytes(buf)

def recv_frame(pipe) -> tuple[dict, bytes]:
    (frame_len,) = struct.unpack(">I", read_exact(pipe, 4))
    body = read_exact(pipe, frame_len)
    (hdr_len,) = struct.unpack(">I", body[:4])
    return json.loads(body[4 : 4 + hdr_len]), body[4 + hdr_len :]

def main() -> None:
    tine_bin = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("TINE_BIN", "tine")
    proc = subprocess.Popen([tine_bin, "serve"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    assert proc.stdin and proc.stdout

    send_frame(proc.stdin, {"op": "hello", "vsn": 1})
    welcome, _ = recv_frame(proc.stdout)
    assert welcome["op"] == "welcome", welcome

    send_frame(proc.stdin, {"op": "start", "session_id": "demo-1", "source": SOURCE, "grant": {}, "limits": {}})
    hc1, _ = recv_frame(proc.stdout)
    assert (hc1["op"], hc1["capability"], hc1["method"]) == ("host_call", "vc", "repo"), hc1

    send_frame(proc.stdin, {"op": "resume", "session_id": "demo-1", "reply": {"ok": True, "value": {"writable": False}}})
    hc2, _ = recv_frame(proc.stdout)
    assert (hc2["op"], hc2["capability"], hc2["method"]) == ("host_call", "vc", "at"), hc2

    send_frame(proc.stdin, {"op": "snapshot", "session_id": "demo-1"})
    snap, snap_bytes = recv_frame(proc.stdout)
    assert snap["op"] == "snapshot" and snap_bytes.startswith(b"TINE"), snap

    with tempfile.NamedTemporaryFile(suffix=".snap") as tmp:
        tmp.write(snap_bytes)
        tmp.flush()
        print(subprocess.check_output([tine_bin, "snap", "inspect", tmp.name], text=True).strip())

    send_frame(proc.stdin, {"op": "stop", "session_id": "demo-1"})
    send_frame(proc.stdin, {
        "op": "restore", "session_id": "demo-2", "source": SOURCE, "grant": {}, "limits": {},
        "clock_ms": snap["clock_ms"], "rng_state": snap["rng_state"], "replay_log": snap["replay_log"],
    }, snap_bytes)
    hc_resumed, _ = recv_frame(proc.stdout)
    assert (hc_resumed["op"], hc_resumed["method"]) == ("host_call", "at"), hc_resumed

    send_frame(proc.stdin, {"op": "resume", "session_id": "demo-2", "reply": {"ok": True, "value": {"rev": "main@1", "writable": False}}})
    done, _ = recv_frame(proc.stdout)
    assert done["op"] == "done" and done["result"]["ok"] is True, done

    proc.stdin.close()
    assert proc.wait() == 0
    print(f"done ok={done['result']['ok']} stdout={done['stdout'].strip()!r} fuel={done['fuel_used']}")

if __name__ == "__main__":
    main()
