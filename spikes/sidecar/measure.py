"""Write reproducible process-tree measurements; never serialize session tokens."""

import argparse
import asyncio
import hashlib
import json
import os
import platform
import statistics
import time
from datetime import UTC, datetime
from pathlib import Path

from test_sidecar import Supervisor


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--installer", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    samples = []

    async def sample():
        instance = Supervisor()
        try:
            async with instance.connect() as ws:
                await instance.auth(ws)
                await instance.send(ws, "heartbeat")
                await ws.recv()
                start = time.perf_counter()
                await instance.send(ws, "ping", id="measurement")
                reply = json.loads(await ws.recv())
                assert reply == {"type": "pong", "id": "measurement"}
                rtt = (time.perf_counter() - start) * 1000
            samples.append(
                {
                    "ready_ms": round(instance.ready_ms, 2),
                    "rss_bytes": instance.rss_bytes,
                    "ping_ms": round(rtt, 3),
                }
            )
            await instance.stop()
        finally:
            instance.cleanup()

    for _ in range(args.runs):
        asyncio.run(sample())
    binary = os.environ.get("SIDECAR_EXECUTABLE")
    report = {
        "measured_at": datetime.now(UTC).isoformat(),
        "platform": platform.platform(),
        "python": platform.python_version(),
        "mode": "frozen" if binary else "source",
        "method": "fresh process per sample; warm OS cache; RSS sums launcher and workers at READY",
        "samples": samples,
        "median_ready_ms": statistics.median(s["ready_ms"] for s in samples),
        "median_rss_bytes": statistics.median(s["rss_bytes"] for s in samples),
        "binary_bytes": Path(binary).stat().st_size if binary else None,
        "sha256": hashlib.sha256(Path(binary).read_bytes()).hexdigest() if binary else None,
        "installer_bytes": args.installer.stat().st_size if args.installer else None,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
