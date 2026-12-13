from __future__ import annotations

import logging
import os
import shutil
import sys

from vigil.core import Context, run_cmd

log = logging.getLogger("vigil")


def install_schedule(ctx: Context):
    if ctx.platform == "linux":
        _install_linux(ctx)
    elif ctx.platform == "macos":
        _install_macos(ctx)


def remove_schedule(ctx: Context):
    if ctx.platform == "linux":
        _remove_linux()
    elif ctx.platform == "macos":
        _remove_macos()


def _install_linux(ctx: Context):
    vigil_py = os.path.join(ctx.basedir, "vigil.py")
    python = sys.executable or "python3"
    log_path = os.path.join(ctx.basedir, "vigil_scheduled.log")
    cron_entry = f"0 */6 * * * {python} -I {vigil_py} --scheduled >> {log_path} 2>&1"

    r = run_cmd(["crontab", "-l"])
    existing = r.stdout if r.returncode == 0 else ""

    if "vigil.py" in existing:
        lines = [l for l in existing.splitlines() if "vigil.py" not in l]
        lines.append(cron_entry)
        new_crontab = "\n".join(lines) + "\n"
        print("Updated existing vigil cron entry.")
    else:
        new_crontab = existing.rstrip("\n") + "\n" + cron_entry + "\n"
        print("Installed vigil cron entry.")

    run_cmd(["crontab", "-"], input_data=new_crontab)
    print(f"Schedule: every 6 hours")
    print(f"Entry: {cron_entry}")


def _remove_linux():
    r = run_cmd(["crontab", "-l"])
    if r.returncode != 0 or "vigil.py" not in r.stdout:
        print("No vigil cron entry found.")
        return

    lines = [l for l in r.stdout.splitlines() if "vigil.py" not in l]
    run_cmd(["crontab", "-"], input_data="\n".join(lines) + "\n")
    print("Removed vigil cron entry.")


def _install_macos(ctx: Context):
    vigil_py = os.path.join(ctx.basedir, "vigil.py")
    label = "com.vigil.scheduled"
    plist_dir = os.path.expanduser("~/Library/LaunchAgents")
    os.makedirs(plist_dir, exist_ok=True)
    plist_path = os.path.join(plist_dir, f"{label}.plist")
    log_dir = os.path.expanduser("~/.vigil")
    os.makedirs(log_dir, exist_ok=True)

    python = "/opt/homebrew/bin/python3"
    if not os.path.isfile(python):
        python = "/usr/local/bin/python3"
    if not os.path.isfile(python):
        python = shutil.which("python3") or "python3"

    plist_content = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{label}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{python}</string>
        <string>-I</string>
        <string>{vigil_py}</string>
        <string>--scheduled</string>
    </array>
    <key>StartInterval</key>
    <integer>21600</integer>
    <key>StandardOutPath</key>
    <string>{log_dir}/vigil.log</string>
    <key>StandardErrorPath</key>
    <string>{log_dir}/vigil_error.log</string>
    <key>RunAtLoad</key>
    <true/>
</dict>
</plist>
"""
    with open(plist_path, "w") as f:
        f.write(plist_content)

    run_cmd(["launchctl", "load", plist_path])
    print(f"Installed LaunchAgent: {plist_path}")
    print("Schedule: every 6 hours")


def _remove_macos():
    label = "com.vigil.scheduled"
    plist_path = os.path.expanduser(f"~/Library/LaunchAgents/{label}.plist")

    if not os.path.isfile(plist_path):
        print("No vigil LaunchAgent found.")
        return

    run_cmd(["launchctl", "unload", plist_path])
    os.remove(plist_path)
    print(f"Removed LaunchAgent: {plist_path}")
