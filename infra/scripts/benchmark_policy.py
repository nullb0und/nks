"""SA-13 microbenchmark; excludes construction, I/O, schema and shell parsing."""

import argparse
import json
from time import perf_counter_ns

from supervisor.policy import ExecMatch, PathMatch, PolicyEvent, PolicySet, Rule


def benchmark(samples: int) -> dict[str, float]:
    cases: dict[str, tuple[PolicySet, PolicyEvent]] = {}
    rules = tuple(
        Rule(id=f"binary-{n}", kind="allow", match=ExecMatch(binary=f"tool{n}", argv=("status",)))
        for n in range(200)
    )
    policy = PolicySet(rules, ("/work",))
    cases["indexed_hit"] = (
        policy,
        PolicyEvent(kind="exec", command="tool199", argv=("status",), cwd="/work"),
    )
    cases["indexed_miss"] = policy, PolicyEvent(kind="exec", command="missing", cwd="/work")
    same_binary = tuple(
        Rule(id=f"arg-{n}", kind="allow", match=ExecMatch(binary="git", argv=(f"action{n}",)))
        for n in range(200)
    )
    cases["shared_binary_last_hit"] = (
        PolicySet(same_binary, ("/work",)),
        PolicyEvent(kind="exec", command="git", argv=("action199",), cwd="/work"),
    )
    paths = tuple(
        Rule(id=f"path-{n}", kind="hard_deny", match=PathMatch(glob=f"/work/**/secret{n}"))
        for n in range(200)
    )
    cases["glob_scan_miss"] = (
        PolicySet(paths, ("/work",)),
        PolicyEvent(kind="path", path="/work/a/b/public.txt"),
    )
    results: dict[str, float] = {}
    for name, (policy, event) in cases.items():
        for _ in range(200):
            policy.evaluate(event)
        timings = []
        for _ in range(samples):
            start = perf_counter_ns()
            policy.evaluate(event)
            timings.append(perf_counter_ns() - start)
        results[name] = sorted(timings)[min(samples - 1, int(samples * 0.95))] / 1e6
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=int, default=10000)
    parser.add_argument("--budget-ms", type=float, default=0.2)
    args = parser.parse_args()
    if args.samples < 100 or args.budget_ms <= 0:
        parser.error("at least 100 samples and a positive budget are required")
    results = benchmark(args.samples)
    print(json.dumps({"rules": 200, "samples": args.samples, "p95_ms": results}, indent=2))
    if max(results.values()) >= args.budget_ms:
        raise SystemExit("Policy p95 exceeded the evaluation budget")


if __name__ == "__main__":
    main()
