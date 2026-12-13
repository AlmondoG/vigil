from __future__ import annotations

import json
import logging
import os
from pathlib import Path

from vigil.core import Context
from vigil.utils import get_hostname

log = logging.getLogger("vigil")

KEY_CONFIG: dict[str, tuple[list[str], str]] = {
    "persistence.crontabs": (["user", "schedule", "command"], "full"),
    "persistence.shell_profiles": (["path"], "hash"),
    "persistence.systemd_units": (["unit_name"], "full"),
    "persistence.launch_agents": (["path"], "full"),
    "persistence.login_items": (["name"], "full"),
    "persistence.at_jobs": (["job_id"], "full"),
    "processes.running": (["pid"], "exists"),
    "network.established": (["remote_addr", "remote_port", "process"], "full"),
    "network.listening": (["local_addr", "local_port", "protocol"], "full"),
    "network.dns_config": (["nameserver"], "exists"),
    "network.hosts_entries": (["hostname"], "full"),
    "filesystem.binary_hashes": (["path"], "hash"),
    "filesystem.setuid_binaries": (["path"], "full"),
    "filesystem.hidden_files": (["path"], "full"),
    "filesystem.recent_system_mods": (["path"], "hash"),
    "filesystem.world_writable_system": (["path"], "full"),
    "filesystem.package_verify": (["path"], "full"),
    "filesystem.codesign_verify": (["path"], "full"),
    "users_auth.accounts": (["username"], "full"),
    "users_auth.ssh_authorized_keys": (["user", "fingerprint"], "exists"),
    "users_auth.sudoers": (["file"], "hash"),
    "users_auth.login_history": (["user", "source"], "exists"),
    "logs.auth_failures": (["source"], "full"),
}


def save_baseline(snapshot: dict, ctx: Context):
    os.makedirs(ctx.baseline_dir, exist_ok=True)
    ts = snapshot["meta"]["timestamp"].replace(":", "").replace("-", "").replace("T", "_").replace("Z", "")
    hostname = get_hostname()

    filename = f"baseline_{hostname}_{ts}.json"
    filepath = os.path.join(ctx.baseline_dir, filename)

    with open(filepath, "w") as f:
        json.dump(snapshot, f, indent=2)
    os.chmod(filepath, 0o600)

    latest_link = os.path.join(ctx.baseline_dir, f"latest_{hostname}.json")
    try:
        os.remove(latest_link)
    except FileNotFoundError:
        pass
    os.symlink(filename, latest_link)

    log.info("Baseline saved: %s", filepath)


def load_latest(ctx: Context) -> dict | None:
    hostname = get_hostname()
    latest_link = os.path.join(ctx.baseline_dir, f"latest_{hostname}.json")

    if not os.path.islink(latest_link):
        return None

    target = os.readlink(latest_link)
    filepath = os.path.join(ctx.baseline_dir, target)

    if not os.path.isfile(filepath):
        return None

    with open(filepath) as f:
        return json.load(f)


def diff(old_snapshot: dict, new_snapshot: dict) -> dict:
    old_ts = old_snapshot.get("meta", {}).get("timestamp", "unknown")
    new_ts = new_snapshot.get("meta", {}).get("timestamp", "unknown")

    changes: dict = {}

    for config_key, (id_fields, cmp_type) in KEY_CONFIG.items():
        module, key = config_key.split(".", 1)

        old_arr = old_snapshot.get("modules", {}).get(module, {}).get("state", {}).get(key, [])
        new_arr = new_snapshot.get("modules", {}).get(module, {}).get("state", {}).get(key, [])

        if not old_arr and not new_arr:
            continue
        if not isinstance(old_arr, list) or not isinstance(new_arr, list):
            continue

        result = _diff_arrays(old_arr, new_arr, id_fields, cmp_type)
        if result:
            if module not in changes:
                changes[module] = {}
            changes[module][key] = result

    return {
        "baseline_timestamp": old_ts,
        "current_timestamp": new_ts,
        "changes": changes,
    }


def _diff_arrays(
    old: list[dict], new: list[dict],
    id_fields: list[str], cmp_type: str,
) -> dict | None:
    def identity(item: dict) -> str:
        return "|".join(str(item.get(f, "")) for f in id_fields)

    old_map = {identity(x): x for x in old}
    new_map = {identity(x): x for x in new}

    added = [x for x in new if identity(x) not in old_map]
    removed = [x for x in old if identity(x) not in new_map]
    changed = []
    if cmp_type != "exists":
        changed = [x for x in new if identity(x) in old_map and old_map[identity(x)] != x]

    if not added and not removed and not changed:
        return None

    return {"added": added, "removed": removed, "changed": changed}


def rotate(ctx: Context, keep: int = 30):
    hostname = get_hostname()
    baselines = sorted(
        Path(ctx.baseline_dir).glob(f"baseline_{hostname}_*.json"),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )

    if len(baselines) <= keep:
        return

    for old in baselines[keep:]:
        old.unlink()
        log.debug("Rotated old baseline: %s", old)

    removed = len(baselines) - keep
    log.info("Rotated %d old baseline(s), keeping %d", removed, keep)
