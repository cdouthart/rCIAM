#!/usr/bin/env python3
"""Collect detailed failure information from a running OIDF conformance suite.

Queries the suite's REST API (dev mode, no auth) for every plan/test instance and,
for each test that did not PASS, writes the full suite log plus a concise summary.
Stdlib only. Output (under OUT_DIR):
  failures-summary.json   machine-readable index of non-passing tests
  failures-summary.md     human/agent-readable digest
  tests/<plan>/<module>-<id>.json   full suite log for each non-passing test
"""
import json
import re
import ssl
import sys
import urllib.request
from pathlib import Path

BAD_RESULTS = {"FAILURE", "WARNING", "INTERRUPTED", "REVIEW", "SKIPPED"}
OK_RESULTS = {"PASSED"}


def get(base, path):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with urllib.request.urlopen(base + path, context=ctx, timeout=60) as r:
        return json.load(r)


def slug(s):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", s)


def main():
    if len(sys.argv) != 3:
        sys.exit("usage: collect_failures.py <conformance-url> <out-dir>")
    base, out = sys.argv[1].rstrip("/"), Path(sys.argv[2])
    (out / "tests").mkdir(parents=True, exist_ok=True)

    index = []
    for plan in get(base, "/api/plan?length=1000").get("data", []):
        for module in plan.get("modules", []):
            for test_id in module.get("instances", []):
                info = get(base, f"/api/info/{test_id}")
                status, result = info.get("status"), info.get("result")
                if status == "FINISHED" and result in OK_RESULTS:
                    continue
                log = get(base, f"/api/log/{test_id}")
                bad = [
                    {
                        k: e.get(k)
                        for k in ("result", "src", "msg", "requirements", "expected", "actual", "detail")
                        if e.get(k) is not None
                    }
                    for e in log
                    if e.get("result") in ("FAILURE", "WARNING", "INTERRUPTED") or e.get("src") == "BROWSER"
                ]
                plan_dir = out / "tests" / slug(plan["planName"])
                plan_dir.mkdir(parents=True, exist_ok=True)
                (plan_dir / f"{slug(module['testModule'])}-{test_id}.json").write_text(
                    json.dumps(log, indent=2)
                )
                index.append(
                    {
                        "plan": plan["planName"],
                        "variant": plan.get("variant"),
                        "module": module["testModule"],
                        "test_id": test_id,
                        "status": status,
                        "result": result,
                        "issues": bad,
                        "log_file": str(plan_dir / f"{slug(module['testModule'])}-{test_id}.json"),
                        "url": f"{base}/log-detail.html?log={test_id}",
                    }
                )

    (out / "failures-summary.json").write_text(json.dumps(index, indent=2))
    lines = [f"# Non-passing conformance tests ({len(index)})", ""]
    for t in index:
        lines.append(f"## {t['plan']} :: {t['module']}  [{t['status']}/{t['result']}]")
        lines.append(f"- test id: `{t['test_id']}`  log: `{t['log_file']}`")
        for i in t["issues"][:15]:
            req = f" ({i['requirements']})" if i.get("requirements") else ""
            lines.append(f"- **{i.get('result', i.get('src'))}** `{i.get('src')}`: {i.get('msg')}{req}")
            if i.get("detail"):
                lines.append(f"  - detail: {str(i['detail'])[:400]}")
        if len(t["issues"]) > 15:
            lines.append(f"- ... {len(t['issues']) - 15} more in the log file")
        lines.append("")
    (out / "failures-summary.md").write_text("\n".join(lines))
    print(f"Collected {len(index)} non-passing test(s) into {out}")


if __name__ == "__main__":
    main()
