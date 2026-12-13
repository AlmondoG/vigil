from __future__ import annotations

import argparse
import json
import logging
import os
import sys

from vigil import VERSION
from vigil.core import Context, Severity
from vigil.modules import MODULE_REGISTRY
from vigil.report import generate_snapshot, generate_text_report, save_reports

log = logging.getLogger("vigil")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="vigil",
        description="System diagnostic tool for detecting indicators of compromise.",
    )
    p.add_argument("--version", action="version", version=f"vigil {VERSION}")
    p.add_argument("--scheduled", action="store_true",
                    help="Scheduled mode: quiet, auto-save baseline, diff-only output")
    p.add_argument("--active-recon", action="store_true",
                    help="Enable active network enumeration (DNS lookups, GeoIP)")
    p.add_argument("-v", "--verbose", action="count", default=0,
                    help="Increase verbosity (repeat for more)")
    p.add_argument("-o", "--output-dir", default=None,
                    help="Output directory for reports")
    p.add_argument("--baseline-dir", default=None,
                    help="Baseline storage directory")
    p.add_argument("--compare", default=None, metavar="FILE_OR_LATEST",
                    help="Compare against a specific baseline or 'latest'")
    p.add_argument("--modules", default=None,
                    help="Comma-separated module list (default: all)")
    p.add_argument("--min-severity", default="INFO",
                    choices=["INFO", "NOTICE", "WARNING", "ALERT"],
                    help="Minimum severity to report")
    p.add_argument("--save-baseline", action="store_true",
                    help="Save this run as a new baseline")
    p.add_argument("--json", action="store_true", dest="json_only",
                    help="Output JSON only")
    p.add_argument("--install-schedule", action="store_true",
                    help="Install cron job (Linux) or LaunchAgent (macOS)")
    p.add_argument("--remove-schedule", action="store_true",
                    help="Remove scheduled job")
    return p


def setup_logging(verbose: int):
    level = logging.WARNING
    if verbose >= 2:
        level = logging.DEBUG
    elif verbose >= 1:
        level = logging.INFO
    logging.basicConfig(
        level=level,
        format="[%(levelname)-5s] %(asctime)s %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%SZ",
        stream=sys.stderr,
    )


def main(argv: list[str] | None = None):
    parser = build_parser()
    args = parser.parse_args(argv)

    setup_logging(args.verbose)

    basedir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    ctx = Context.detect(
        basedir=basedir,
        active_recon=args.active_recon,
        verbose=args.verbose,
        run_mode="scheduled" if args.scheduled else "on-demand",
        output_dir=args.output_dir,
        baseline_dir=args.baseline_dir,
    )

    if args.install_schedule:
        from vigil.scheduler import install_schedule
        install_schedule(ctx)
        return

    if args.remove_schedule:
        from vigil.scheduler import remove_schedule
        remove_schedule(ctx)
        return

    os.makedirs(ctx.output_dir, exist_ok=True)
    os.makedirs(ctx.baseline_dir, exist_ok=True)

    # Import all module files so they register
    from vigil.modules import filesystem  # noqa: F401
    try:
        from vigil.modules import processes  # noqa: F401
    except ImportError:
        pass
    try:
        from vigil.modules import network  # noqa: F401
    except ImportError:
        pass
    try:
        from vigil.modules import persistence  # noqa: F401
    except ImportError:
        pass
    try:
        from vigil.modules import users_auth  # noqa: F401
    except ImportError:
        pass
    try:
        from vigil.modules import logs  # noqa: F401
    except ImportError:
        pass

    if args.modules:
        selected = [m.strip() for m in args.modules.split(",")]
    else:
        selected = list(MODULE_REGISTRY.keys())

    module_results = {}
    for mod_name in selected:
        if mod_name not in MODULE_REGISTRY:
            log.warning("Unknown module: %s", mod_name)
            continue
        log.info("Running module: %s", mod_name)
        mod_cls = MODULE_REGISTRY[mod_name]
        mod = mod_cls(ctx)
        mod.run()
        module_results[mod_name] = mod.result

    # Fill in empty results for modules that didn't run
    all_module_names = ["persistence", "processes", "network", "filesystem", "users_auth", "logs"]
    from vigil.core import ModuleResult
    for name in all_module_names:
        if name not in module_results:
            module_results[name] = ModuleResult()

    snapshot = generate_snapshot(ctx, module_results)

    save_baseline = args.save_baseline or args.scheduled
    if save_baseline:
        try:
            from vigil.baseline import save_baseline as _save
            _save(snapshot, ctx)
        except ImportError:
            log.debug("Baseline module not available")

    diff_report = None
    if args.compare:
        try:
            from vigil.baseline import diff as _diff, load_latest
            if args.compare == "latest":
                prev = load_latest(ctx)
                if prev:
                    diff_report = _diff(prev, snapshot)
                else:
                    log.warning("No previous baseline found for comparison")
            elif os.path.isfile(args.compare):
                with open(args.compare) as f:
                    prev = json.load(f)
                diff_report = _diff(prev, snapshot)
        except ImportError:
            log.debug("Baseline module not available")

    if args.scheduled:
        if diff_report:
            changes = diff_report.get("changes", {})
            has_changes = any(
                any(len(v.get(k, [])) > 0 for k in ("added", "removed", "changed"))
                for section in changes.values()
                for v in (section.values() if isinstance(section, dict) else [])
            )
            if has_changes:
                print(json.dumps(diff_report, indent=2))
    else:
        if args.json_only:
            print(json.dumps(snapshot, indent=2))
        else:
            print(generate_text_report(snapshot))
        save_reports(snapshot, ctx, diff_report)
