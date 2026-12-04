#!/usr/bin/env python3
"""Rerun the failed jobs of a release run when no person has to look first.

Features are released one at a time, so a failed release run holds every queued
feature until its failed jobs are rerun. `.github/workflows/release-rerun.yml` runs
this after each failed attempt of the release workflow.

A job that GitHub cancelled because no hosted runner took it within fifteen minutes
ran none of the project's code, so its attempt is rerun, up to three times per run.

A job that ran and did not succeed is left alone unless the repository variable
RELEASE_RERUN_FAILED_ONCE is `true`. With it, the first such attempt of a run is
rerun once and reported as a warning that names the job and the step, because a job
that fails and then passes is a test to look at. A second failure stays failed.

Environment: GH_REPO, RUN_ID, RUN_ATTEMPT, RERUN_FAILED_ONCE, and a token for `gh`
that may write to Actions.
"""
import json
import os
import subprocess
import sys

# The first attempt and three reruns.
LAST_ATTEMPT = 4


def got_no_runner(job):
    """Whether GitHub cancelled the job before any runner took it."""
    return job.get("conclusion") == "cancelled" and not job.get("runner_id") and not job.get("steps")


def ran_and_failed(jobs):
    return [job for job in jobs
            if job.get("conclusion") not in ("success", "skipped") and not got_no_runner(job)]


def describe(job):
    steps = job.get("steps") or []
    step = next((step.get("name") for step in steps if step.get("conclusion") == "failure"), None)
    return f"{job.get('name', '?')} ({step or job.get('conclusion')})"


def decide(jobs, attempt, failed_before, rerun_failed_once):
    """Returns whether to rerun the failed jobs of this attempt, and why.

    `failed_before` says whether a job ran and did not succeed in an earlier attempt.
    """
    waited = ", ".join(job.get("name", "?") for job in jobs if got_no_runner(job))
    failed = "; ".join(describe(job) for job in ran_and_failed(jobs))
    if not waited and not failed:
        return False, "left alone: no job failed or went without a runner"
    if attempt >= LAST_ATTEMPT:
        return False, f"left alone: attempt {attempt} was the last automatic one: {failed or waited}"
    if not failed:
        return True, f"rerunning after attempt {attempt}: no runner for {waited}"
    if not rerun_failed_once:
        return False, f"left alone: these jobs ran and did not succeed: {failed}"
    if failed_before:
        return False, f"left alone: jobs ran and did not succeed in two attempts, now: {failed}"
    return True, f"rerunning once after attempt {attempt}; look at what failed: {failed}"


def gh(*args):
    result = subprocess.run(["gh", *args], capture_output=True, text=True)
    if result.returncode != 0:
        raise SystemExit(f"gh {' '.join(args)} failed: {result.stderr.strip()}")
    return result.stdout


def main():
    repo, run = os.environ["GH_REPO"], os.environ["RUN_ID"]
    if not run.isdigit() or not os.environ["RUN_ATTEMPT"].isdigit():
        raise SystemExit("RUN_ID and RUN_ATTEMPT must be numbers")
    attempt = int(os.environ["RUN_ATTEMPT"])
    rerun_failed_once = os.environ.get("RERUN_FAILED_ONCE", "").strip().lower() == "true"

    def jobs_of(number):
        listed = gh("api", f"repos/{repo}/actions/runs/{run}/attempts/{number}/jobs?per_page=100")
        return json.loads(listed)["jobs"]

    jobs = jobs_of(attempt)
    failed_before = False
    if rerun_failed_once and ran_and_failed(jobs):
        failed_before = any(ran_and_failed(jobs_of(number)) for number in range(1, attempt))
    rerun, reason = decide(jobs, attempt, failed_before, rerun_failed_once)
    line = f"release run {run}: {reason}"
    # A rerun after a real failure is the one outcome somebody should follow up.
    print(f"::warning::{line}" if rerun and ran_and_failed(jobs) else line)
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a") as stream:
            print(line, file=stream)
    if rerun:
        gh("run", "rerun", run, "--failed", "--repo", repo)
    return 0


if __name__ == "__main__":
    sys.exit(main())
