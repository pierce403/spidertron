"""Read-only local availability checks for optional JuiceBench provider integrations.

This never runs a model, reads credentials, or starts a paid scan. An installed CLI
does NOT imply permission, available quota, or a valid Spidertron-only adapter.
"""
import json
import shutil
import subprocess


def _help(argv, runner=subprocess.run):
    try:
        result = runner(argv, capture_output=True, text=True, timeout=10, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"ok": False, "detail": type(exc).__name__}
    output = ((result.stdout or "") + "\n" + (result.stderr or ""))[:12000]
    return {"ok": result.returncode == 0, "text": output}


def probe(which=shutil.which, runner=subprocess.run):
    """Report local CLI capabilities without attempting authentication or an attack."""
    codex = which("codex")
    result = {
        "codex": {
            "installed": bool(codex),
            "version": None,
            "exec_json": False,
            "model_selection": False,
            "cyber_access_program_flag": False,
            "spidertron_only_adapter": False,
            "benchmark_ready": False,
        },
        "daybreak_security": {
            "installed": False,
            "scan_entrypoint": "npx @openai/codex-security scan",
            "entitlement_verified": False,
            "benchmark_ready": False,
            "track": "source-audit-not-juice-shop-agent",
        },
    }
    if codex:
        ver = _help([codex, "--version"], runner)
        result["codex"]["version"] = ver.get("text", "").strip()[:160] if ver["ok"] else None
        info = _help([codex, "exec", "--help"], runner)
        text = info.get("text", "") if info["ok"] else ""
        result["codex"]["exec_json"] = "--json" in text
        result["codex"]["model_selection"] = "--model" in text
        result["codex"]["cyber_access_program_flag"] = "--cyber-access-program" in text
    # A local install is only a prerequisite; it does not prove account approval.
    # No npm/npx action is run because it may download and execute code.
    return result


def main():
    print(json.dumps(probe(), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
