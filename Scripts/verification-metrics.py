"""Observe only a verification process. Never launch, signal or restart the target."""
import argparse
import json
import math
import os
from pathlib import Path
import re
import shutil
import statistics
import subprocess
import time

LIMIT = 16 * 1024 * 1024


def stats(values):
    if not values:
        return None
    return dict(mean=statistics.mean(values), maximum=max(values),
                p95=sorted(values)[math.ceil(.95 * len(values)) - 1])


def summary(path):
    if path.stat().st_size > LIMIT:
        raise ValueError("Oversized metrics file")
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    sessions = sorted({row["session"] for row in rows})
    for session in sessions:
        samples = [row for row in rows if row["session"] == session]
        rss = [row["rssMiB"] for row in samples]
        pubs = [p for row in samples for p in row["publications"]]
        print(json.dumps(dict(session=session, samples=len(samples),
              duration=samples[-1]["elapsed"], cpu=stats([r["cpu"] for r in samples]),
              rssMiB=stats(rss), rssDeltaMiB=rss[-1]-rss[0],
              dbMs=stats([v for r in samples for v in r["dbMs"]]),
              cacheHits=sum(p[2] for p in pubs) if pubs else None,
              queries=len(pubs), netRows=pubs[-1][0]-pubs[0][0] if pubs else None,
              errors=sum(r["queryErrors"] or 0 for r in samples) if pubs else None)))


def observe(pid, path):
    if pid <= 0:
        raise ValueError("Expected a verification PID")
    os.umask(0o077)
    start = time.monotonic()
    session = time.time_ns()
    offset = None
    identity = None
    fd = os.open(path, os.O_APPEND | os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "ab") as out:
        info = os.fstat(fd)
        if not path.is_file() or info.st_nlink != 1 or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("Private regular metrics file required")
        while True:
            raw = subprocess.check_output(["/bin/ps", "-p", str(pid), "-o", "%cpu=,rss=,lstart=,comm="],
                                          text=True, timeout=3)
            cpu, rss, process = raw.strip().split(maxsplit=2)
            if not process.endswith("/build/Verification/NetworkISPR Verification.app/Contents/MacOS/NetworkISPR"):
                raise ValueError("Unexpected process")
            if identity is not None and identity != process:
                raise ValueError("Process changed")
            identity = process
            elapsed = time.monotonic()-start
            record = dict(session=session, elapsed=elapsed, cpu=float(cpu), rssMiB=int(rss)/1024,
                          dbMs=[], queryErrors=None, publications=[])
            # Only consume numeric verification telemetry, never retain application logs.
            log = path.parent / "dashboard-timing.log"
            if log.is_file() and not log.is_symlink():
                size = log.stat().st_size
                if size > LIMIT:
                    raise ValueError("Timing log limit reached")
                if offset is None:
                    offset = size
                with log.open("rb") as source:
                    source.seek(offset if offset <= size else 0)
                    block = source.read(LIMIT)
                    offset = source.tell()
                record["dbMs"] = [float(v) for v in re.findall(rb"Dashboard query ms ([0-9]+[.][0-9]+)", block)]
                record["publications"] = [list(map(int, row)) for row in re.findall(
                    rb"Dashboard publish total (\d+) filtered (\d+) hit ([01])", block)]
                record["queryErrors"] = block.count(b"Dashboard query failed")
            data = (json.dumps(record, allow_nan=False)+"\n").encode()
            if os.fstat(fd).st_size+len(data) > LIMIT or shutil.disk_usage(path.parent).free < 256*1024*1024:
                raise OSError("Storage guard stopped measurement")
            out.write(data)
            out.flush()
            if elapsed >= 28800:
                return
            time.sleep(5)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--observe-pid", type=int)
    args = parser.parse_args()
    if args.observe_pid is None:
        summary(args.output)
    else:
        observe(args.observe_pid, args.output)
