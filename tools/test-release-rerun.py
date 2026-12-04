#!/usr/bin/env python3
"""Check which failed release runs tools/release-rerun.py reruns.

    python3 tools/test-release-rerun.py

Runs the script as the workflow does, with a stand-in `gh` first on PATH that serves
job lists and records what it was asked to do. The job shapes are those the GitHub API
returned for release runs in December 2026. No network access and no package beyond
the Python standard library.
"""
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def job(name, conclusion, runner=1000019561, failed_step=None):
    steps = [{"name": "Set up job", "conclusion": "success"}] if runner else []
    if failed_step:
        steps.append({"name": failed_step, "conclusion": "failure"})
    return {"name": name, "conclusion": conclusion, "runner_id": runner, "runner_name": "", "steps": steps}


PREPARED = job("Detect Release, Validate Site & Build UI", "success")
BUILT = job("Build, Package & Smoke-Test (linux-x86_64)", "success")
NOT_PUBLISHED = job("Publish GitHub Release", "skipped", runner=0)
NO_RUNNER = job("Build, Package & Smoke-Test (macos-aarch64)", "cancelled", runner=0)
FAILED = job("Build, Package & Smoke-Test (windows-x86_64)", "failure", failed_step="Run locked Rust workspace tests")
STOPPED = job("Build, Package & Smoke-Test (macos-x86_64)", "cancelled")
TIMED_OUT = job("Build, Package & Smoke-Test (macos-x86_64)", "timed_out")
# The API can leave both fields empty instead of zero and an empty list.
NO_RUNNER_NULLS = dict(NO_RUNNER, runner_id=None, steps=None)

GOOD = [PREPARED, BUILT, NOT_PUBLISHED]
WAITED = [PREPARED, BUILT, NO_RUNNER, NOT_PUBLISHED]
BROKE = [PREPARED, BUILT, FAILED, NOT_PUBLISHED]
BOTH = [PREPARED, FAILED, NO_RUNNER, NOT_PUBLISHED]

# (what the case shows, job lists of attempts 1 to n, RERUN_FAILED_ONCE, rerun expected,
#  attempts whose jobs are read, text the report must contain)
CASES = [
    ("one job got no runner", [WAITED], "", True, [1], "no runner for Build, Package & Smoke-Test (macos-aarch64)"),
    ("empty runner fields", [[PREPARED, NO_RUNNER_NULLS, NOT_PUBLISHED]], "", True, [1], "no runner for"),
    ("no runner three times", [WAITED, WAITED, WAITED], "", True, [3], "rerunning after attempt 3"),
    ("no runner four times", [WAITED, WAITED, WAITED, WAITED], "true", False, [4], "attempt 4 was the last automatic one"),
    ("a job failed", [BROKE], "", False, [1], "windows-x86_64) (Run locked Rust workspace tests)"),
    ("a job failed and another got no runner", [BOTH], "", False, [1], "ran and did not succeed"),
    ("a job was cancelled after it started", [[PREPARED, STOPPED, NOT_PUBLISHED]], "", False, [1], "macos-x86_64) (cancelled)"),
    ("a job timed out", [[PREPARED, TIMED_OUT, NO_RUNNER, NOT_PUBLISHED]], "", False, [1], "(timed_out)"),
    ("nothing failed", [GOOD], "true", False, [1], "no job failed or went without a runner"),
    ("opted in: a job failed", [BROKE], "true", True, [1], "::warning::release run 4242: rerunning once after attempt 1; look at what failed"),
    ("opted in: a job failed and another got no runner", [BOTH], "TRUE", True, [1], "::warning::"),
    ("opted in: a job failed twice", [BROKE, BROKE], "true", False, [2, 1], "in two attempts"),
    ("opted in: failed, then no runner", [BROKE, WAITED], "true", True, [2], "rerunning after attempt 2: no runner"),
    ("opted in: failed, no runner, failed", [BROKE, WAITED, BROKE], "true", False, [3, 1], "in two attempts"),
    ("opted in: no runner, then failed", [WAITED, BROKE], "true", True, [2, 1], "::warning::release run 4242: rerunning once after attempt 2"),
    ("any other value does not opt in", [BROKE], "1", False, [1], "ran and did not succeed"),
]

STAND_IN = """#!/usr/bin/env python3
import os, re, sys
with open(os.environ["STAND_IN_CALLS"], "a") as calls:
    calls.write(" ".join(sys.argv[1:]) + "\\n")
if sys.argv[1] == "api":
    attempt = re.search(r"/attempts/(\\d+)/jobs", sys.argv[2]).group(1)
    sys.stdout.write(open(os.path.join(os.environ["STAND_IN_JOBS"], attempt + ".json")).read())
elif os.environ.get("STAND_IN_REFUSES"):
    sys.exit("HTTP 403: Resource not accessible by integration")
"""


def run_script(work, attempts, attempt, opted, run_id="4242", refuses=False):
    calls, listed = work / "calls", work / "jobs"
    calls.write_text("")
    listed.mkdir(exist_ok=True)
    for number, jobs in enumerate(attempts, 1):
        (listed / f"{number}.json").write_text(json.dumps({"total_count": len(jobs), "jobs": jobs}))
    env = dict(os.environ, PATH=f"{work / 'bin'}{os.pathsep}{os.environ['PATH']}",
               GH_REPO="example/repository", RUN_ID=run_id, RUN_ATTEMPT=str(attempt),
               RERUN_FAILED_ONCE=opted, GITHUB_STEP_SUMMARY=str(work / "summary"),
               STAND_IN_CALLS=str(calls), STAND_IN_JOBS=str(listed))
    if refuses:
        env["STAND_IN_REFUSES"] = "1"
    (work / "summary").write_text("")
    result = subprocess.run([sys.executable, str(ROOT / "tools/release-rerun.py")],
                            env=env, capture_output=True, text=True)
    return result, calls.read_text().splitlines(), (work / "summary").read_text()


def main():
    failures = []

    def check(label, ok, detail=""):
        print(f"{'ok' if ok else 'FAILED'}: {label}")
        if not ok:
            failures.append(label)
            print("  " + detail)

    with tempfile.TemporaryDirectory(prefix="spidertron-rerun-") as work:
        work = Path(work)
        stand_in = work / "bin" / "gh"
        stand_in.parent.mkdir()
        stand_in.write_text(STAND_IN)
        stand_in.chmod(0o755)

        for label, attempts, opted, expected, read, text in CASES:
            result, asked, summary = run_script(work, attempts, len(attempts), opted)
            wanted = [f"api repos/example/repository/actions/runs/4242/attempts/{number}/jobs?per_page=100"
                      for number in read]
            if expected:
                wanted.append("run rerun 4242 --failed --repo example/repository")
            warned = result.stdout.startswith("::warning::")
            ok = (result.returncode == 0 and asked == wanted and text in result.stdout
                  and warned == ("::warning::" in text)
                  and summary.strip() == result.stdout.strip().removeprefix("::warning::"))
            check(f"{label}: {result.stdout.strip()}", ok, f"asked gh for {asked}; stderr {result.stderr.strip()!r}")

        # Only a run number reaches gh.
        result, asked, _ = run_script(work, [WAITED], 1, "", run_id="4242 --repo other/repository")
        check("a run identifier that is not a number is refused", result.returncode != 0 and asked == [])

        # A rerun that GitHub refuses fails the workflow run and says why.
        result, asked, _ = run_script(work, [WAITED], 1, "", refuses=True)
        check("a refused rerun fails with GitHub's reason",
              result.returncode != 0 and len(asked) == 2 and "Resource not accessible" in result.stderr,
              result.stderr.strip())

    # The trigger names the release workflow by its display name. Renaming one of them
    # alone would stop the reruns without any error.
    release = (ROOT / ".github/workflows/release.yml").read_text()
    rerun = (ROOT / ".github/workflows/release-rerun.yml").read_text()
    name = re.search(r"^name: (.+)$", release, re.M).group(1).strip()
    watched = re.search(r"^\s+workflows: \[\"(.+)\"\]$", rerun, re.M)
    check(f"the rerun workflow watches {name!r}", bool(watched) and watched.group(1) == name)
    check("the rerun workflow may write to Actions and nothing else",
          re.findall(r"^\s+(\w[\w-]*): (write|read)$", rerun, re.M) == [("actions", "write"), ("contents", "read")]
          and "permissions: {}" in rerun)
    check("run values reach the script through the environment, not the command line",
          "run: python3 tools/release-rerun.py\n" in rerun and rerun.count("${{") == 5
          and all(line.lstrip().startswith(("GH_TOKEN:", "GH_REPO:", "RUN_ID:", "RUN_ATTEMPT:", "RERUN_FAILED_ONCE:"))
                  for line in rerun.splitlines() if "${{" in line))

    print("release rerun:", f"FAILED ({len(failures)})" if failures else "ok")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
