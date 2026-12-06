"""Configuration: TOML defaults, optional override files, and --set overrides."""
import copy
import os
import tomllib

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
ASSISTANCE_LEVELS = ["raw", "discovery", "scanner", "confirmed"]


def _merge(base, extra):
    for key, value in extra.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            _merge(base[key], value)
        else:
            base[key] = value


def _parse_value(text):
    try:
        return tomllib.loads(f"v = {text}")["v"]
    except tomllib.TOMLDecodeError:
        return text


def load(paths=(), overrides=()):
    with open(os.path.join(HERE, "config", "default.toml"), "rb") as handle:
        config = tomllib.load(handle)
    config.setdefault("models", {})
    for path in paths:
        with open(path, "rb") as handle:
            _merge(config, tomllib.load(handle))
    for item in overrides:
        key, _, value = item.partition("=")
        section, _, name = key.partition(".")
        if not name or not _:
            raise ValueError(f"--set needs section.key=value, got {item!r}")
        config.setdefault(section, {})[name] = _parse_value(value)
    validate(config)
    return config


def validate(config):
    if config["agent"]["assistance"] not in ASSISTANCE_LEVELS:
        raise ValueError(f"agent.assistance must be one of {ASSISTANCE_LEVELS}")
    if not config["agent"].get("spidertron_only", True) or config["agent"].get("external_tools"):
        raise ValueError("JuiceBench only runs agents with spidertron_only = true and external_tools = false")
    image = config["target"]["image"]
    if "@sha256:" not in image:
        raise ValueError("target.image must be pinned by digest (name@sha256:...)")
    for key in ("max_agent_steps", "max_runtime_minutes", "max_http_requests", "max_scanner_jobs",
                "max_input_tokens", "max_output_tokens"):
        if not isinstance(config["benchmark"].get(key), int) or config["benchmark"][key] <= 0:
            raise ValueError(f"benchmark.{key} must be a positive integer")


def model(config, name=None):
    name = name or config["agent"].get("model")
    if not name:
        raise ValueError("no model selected: set agent.model or pass --model")
    if name not in config["models"]:
        raise ValueError(f"model {name!r} is not defined; add a [models.{name}] table (see models.example.toml)")
    entry = copy.deepcopy(config["models"][name])
    entry["name"] = name
    for key in ("base_url", "model"):
        if not entry.get(key):
            raise ValueError(f"models.{name}.{key} is required")
    priced = "input_usd_per_mtok" in entry and "output_usd_per_mtok" in entry
    if not priced and config["benchmark"].get("max_model_cost_usd", 0) > 0:
        # Fail closed: a cost limit cannot be enforced without prices.
        raise ValueError(f"models.{name} has no prices but benchmark.max_model_cost_usd is set; "
                         "add input_usd_per_mtok/output_usd_per_mtok or set the limit to 0")
    return entry


def daemon_path(config):
    explicit = config["spidertron"].get("daemon") or os.environ.get("JUICEBENCH_SPIDERTROND", "")
    candidates = [explicit] if explicit else [
        os.path.join(REPO, "target", "debug", "spidertrond"),
        os.path.join(REPO, "target", "release", "spidertrond"),
    ]
    for path in candidates:
        if path and os.path.isfile(path) and os.access(path, os.X_OK):
            return os.path.abspath(path)
    raise FileNotFoundError("spidertrond not found; build it (cargo build --bins) or set spidertron.daemon")
