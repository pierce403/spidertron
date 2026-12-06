"""Disposable Juice Shop target: one hardened container on an internal Docker network.

The container publishes no host port. The network is `--internal`, so the target has no
route out; the host reaches it at its bridge address. Only this module and the grader talk
to it directly; the agent's requests go through Spidertron.
"""
import json
import os
import subprocess
import time
import urllib.error
import urllib.request

NETWORK = "juicebench-net"
LABEL = "org.spidertron.juicebench"


class TargetError(RuntimeError):
    pass


def _docker(*args, check=True, timeout=120):
    result = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)
    if check and result.returncode != 0:
        raise TargetError(f"docker {' '.join(args[:3])} failed: {result.stderr.strip()[:400]}")
    return result


def verify_unsafe_isolation(environ=None, detect_virt=None):
    """Return a list of failed isolation requirements; empty means unsafe mode may run.

    Unsafe mode enables challenges that execute code on the target host, so it is refused
    unless this machine is a throwaway VM that has been declared as such and has no route
    to the Internet. A developer workstation or shared Docker host never passes.
    """
    environ = os.environ if environ is None else environ
    failures = []
    if environ.get("JUICEBENCH_DISPOSABLE_VM") != "1":
        failures.append("JUICEBENCH_DISPOSABLE_VM=1 is not set: the operator has not declared this machine disposable")
    if detect_virt is None:
        def detect_virt():
            try:
                return subprocess.run(["systemd-detect-virt", "--vm"], capture_output=True, text=True, timeout=10).stdout.strip()
            except (OSError, subprocess.TimeoutExpired):
                return "unknown"
    virt = detect_virt()
    if virt in ("", "none", "unknown"):
        failures.append(f"not running inside a virtual machine (systemd-detect-virt --vm: {virt or 'none'})")
    if environ.get("JUICEBENCH_NO_EGRESS_VERIFIED") != "1":
        failures.append("JUICEBENCH_NO_EGRESS_VERIFIED=1 is not set: outbound network blocking has not been verified")
    return failures


class Target:
    def __init__(self, config, instance="default"):
        self.config = config["target"]
        self.instance = instance
        self.name = f"juicebench-{instance}"
        self.address = None

    # -- lifecycle -------------------------------------------------------------------------
    def start(self):
        if self.config.get("unsafe_mode"):
            failures = verify_unsafe_isolation()
            if failures:
                raise TargetError("unsafe mode refused: " + "; ".join(failures))
        if _docker("network", "inspect", NETWORK, check=False).returncode != 0:
            _docker("network", "create", "--internal", "--label", LABEL, NETWORK)
        _docker("rm", "-f", self.name, check=False)
        args = ["run", "-d", "--name", self.name, "--label", f"{LABEL}={self.instance}", "--network", NETWORK,
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                "--memory", str(self.config["memory"]), "--cpus", str(self.config["cpus"]),
                "--pids-limit", str(self.config["pids_limit"]), "--restart", "no"]
        if self.config.get("unsafe_mode"):
            args += ["-e", "NODE_ENV=unsafe"]
        _docker(*args, self.config["image"])
        deadline = time.monotonic() + self.config["start_timeout_seconds"]
        while time.monotonic() < deadline:
            info = self.status()
            if info["state"] != "running":
                raise TargetError(f"target exited during startup: {self.logs(20)}")
            if info["healthy"]:
                expected = self.config.get("expected_version")
                if expected and info["version"] != expected:
                    raise TargetError(f"target reports version {info['version']}, expected {expected}")
                return info
            time.sleep(1)
        raise TargetError("target did not become healthy in time")

    def stop(self):
        _docker("rm", "-f", self.name, check=False)
        self.address = None

    def reset(self):
        """A fresh container is the reset: database, uploads and challenge state are all inside it."""
        self.stop()
        return self.start()

    # -- inspection ------------------------------------------------------------------------
    def inspect(self):
        result = _docker("inspect", self.name, check=False)
        if result.returncode != 0:
            return None
        return json.loads(result.stdout)[0]

    def status(self):
        data = self.inspect()
        if not data:
            return {"state": "absent", "healthy": False}
        state = data["State"]
        networks = data["NetworkSettings"]["Networks"]
        self.address = next((n.get("IPAddress") for n in networks.values() if n.get("IPAddress")), None)
        info = {
            "state": state["Status"], "healthy": False, "instance": self.instance, "container_id": data["Id"][:12],
            "image": data["Config"]["Image"], "image_id": data["Image"], "address": self.address, "port": 3000,
            "oom_killed": state.get("OOMKilled", False), "exit_code": state.get("ExitCode"),
            "restart_count": data.get("RestartCount", 0), "started_at": state.get("StartedAt"),
            "unsafe_mode": "NODE_ENV=unsafe" in data["Config"].get("Env", []),
            "published_ports": bool(data["NetworkSettings"].get("Ports") and any(data["NetworkSettings"]["Ports"].values())),
            "privileged": data["HostConfig"].get("Privileged", False),
            "cap_drop": data["HostConfig"].get("CapDrop") or [],
        }
        if state["Status"] == "running" and self.address:
            try:
                info["version"] = self.get_json("/rest/admin/application-version", timeout=3).get("version")
                info["healthy"] = bool(info["version"])
            except (OSError, ValueError):
                pass
        return info

    def crashed(self):
        info = self.status()
        return info["state"] != "running" or info.get("oom_killed") or not info["healthy"], info

    def logs(self, lines=50):
        return _docker("logs", "--tail", str(lines), self.name, check=False).stdout[-4000:]

    @property
    def base_url(self):
        if not self.address:
            self.status()
        return f"http://{self.address}:3000"

    def get_json(self, path, timeout=10):
        """Trusted-side read straight from the target (grader and health checks only)."""
        with urllib.request.urlopen(self.base_url + path, timeout=timeout) as response:
            return json.loads(response.read())
