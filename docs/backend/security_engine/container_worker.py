"""One request per isolated container. stdin carries a rule line followed by PDF bytes."""
import json
import sys
import os
import signal
from pathlib import Path

from backend.security_engine.analyzer import analyze_bytes
from backend.security_engine.validation import MAX_FILE_SIZE


def main():
    status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines() if ":" in line)
    if (os.getuid() != 65534 or int(status["CapEff"], 16) or int(status["NoNewPrivs"]) != 1
            or int(status["Seccomp"]) != 2 or not os.statvfs("/").f_flag & os.ST_RDONLY
            or any(interface.name != "lo" for interface in Path("/sys/class/net").iterdir())):
        return 3
    signal.alarm(60)
    rules = json.loads(sys.stdin.buffer.readline(8192))
    data = sys.stdin.buffer.read(MAX_FILE_SIZE + 1)
    if len(data) > MAX_FILE_SIZE:
        return 2
    try:
        reply = json.dumps(analyze_bytes(data, rules), ensure_ascii=True).encode("ascii")
    except Exception:
        return 2
    if len(reply) > 4 * 1024 * 1024:
        return 2
    sys.stdout.buffer.write(reply)
    return 0


if __name__ == "__main__":
    sys.exit(main())
