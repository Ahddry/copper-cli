"""Command line interface."""

import argparse
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from visu.gate import GateResult, Thresholds, evaluate
from visu.jsontools import ReportError
from visu.loader import load_report
from visu.model import report_to_dict
from visu.normalize import normalise_report
from visu.render import Format, render
from visu.rulesets import CHOICES, DEFAULT
from visu.sarif_export import report_to_sarif
from visu.scanner import Engine, scan
from visu.summary import Detail, notices

_DETAIL_FLAGS = {
    Detail.TECHNOLOGIES: ("-l --languages", "impacted languages and technologies"),
    Detail.OWASP: ("-O --owasp --owasp-2025", "OWASP Top 10, latest edition"),
    Detail.OWASP_2021: ("--owasp-2021", "OWASP Top 10:2021"),
    Detail.OWASP_2017: ("--owasp-2017", "OWASP Top 10:2017"),
    Detail.OWASP_ALL: ("--owasp-all", "every OWASP edition in one table"),
    Detail.CWE: ("-c --cwe", "CWE weaknesses"),
    Detail.FILES: ("-f --files", "files with vulnerabilities"),
    Detail.CLASSES: ("-C --vuln-class", "vulnerability classes (Semgrep)"),
}
# Older editions are only shown when asked for.
_NOT_IN_ALL = {Detail.OWASP_2021, Detail.OWASP_2017, Detail.OWASP_ALL}


def build_parser() -> argparse.ArgumentParser:
    """Declare the commands and their options."""
    parser = argparse.ArgumentParser(prog="visu", description="Read and check SAST reports.")
    commands = parser.add_subparsers(dest="command", required=True)
    show = commands.add_parser("show", help="summarise a Semgrep, SARIF or visu report")
    show.add_argument("report", type=Path)
    show.add_argument("-a", "--all", action="store_true", help="every section, latest OWASP only")
    for detail, (flags, text) in _DETAIL_FLAGS.items():
        show.add_argument(*flags.split(), dest=detail.value, action="store_true", help=text)
    show.add_argument(
        "-V", "--verbose", action="store_true", help="also show empty sections and notes"
    )
    show.add_argument("-F", "--format", type=Format, choices=list(Format), default=Format.CONSOLE)
    show.add_argument("-o", "--output", type=Path, help="write to this file instead of the console")

    gate = commands.add_parser("gate", help="check a report against High and Critical limits")
    gate.add_argument("report", type=Path)
    gate.add_argument("--max-high", type=int, help="exceeded above this number of findings")
    gate.add_argument("--max-high-percent", type=float, help="exceeded above this share")
    gate.add_argument(
        "--min-high", type=int, help="apply the percentage only from this number of findings"
    )
    gate.add_argument("--enforce", action="store_true", help="exit with 1 when a limit is exceeded")

    normalize = commands.add_parser(
        "normalize", help="complete a report and write it in the native format"
    )
    normalize.add_argument("report", type=Path)
    normalize.add_argument("--source", type=Path, help="directory of the audited code")
    normalize.add_argument("-o", "--output", type=Path, help="may be the report itself")

    scanning = commands.add_parser("scan", help="scan code with Opengrep or Semgrep")
    scanning.add_argument("target", nargs="?", type=Path, default=Path("."))
    scanning.add_argument(
        "-e", "--engine", type=Engine, choices=list(Engine), default=Engine.OPENGREP
    )
    scanning.add_argument(
        "-r",
        "--rules",
        action="append",
        choices=CHOICES,
        help=f"rule set, repeatable; '{DEFAULT}' alone when not given",
    )
    scanning.add_argument("-F", "--format", choices=("json", "sarif"), default="json")
    scanning.add_argument("-o", "--output", type=Path, help="default: visu-report.<format>")
    scanning.add_argument("-q", "--quiet", action="store_true", help="print nothing on success")
    return parser


def _show(args: argparse.Namespace) -> int:
    """Print or save the summary of a report."""
    details = [d for d in Detail if getattr(args, d.value) or (args.all and d not in _NOT_IN_ALL)]
    colour = args.output is None and sys.stdout.isatty() and "NO_COLOR" not in os.environ
    report = load_report(args.report)
    text = render(report, details, args.format, colour, args.verbose)
    if args.output is None:
        sys.stdout.write(text)
    elif args.output.resolve() == args.report.resolve():
        raise ReportError("--output would overwrite the report being read")
    else:
        args.output.write_text(text, encoding="utf-8")
        print(f"Summary saved to {args.output}", file=sys.stderr)
    return 0


def _print_gate(result: GateResult, enforce: bool) -> None:
    """Explain the decision, one line per limit."""
    print(
        f"Gate: {result.high} High or Critical findings out of {result.total} "
        f"({result.percent:.1f}%)."
    )
    for check in result.checks:
        print(f"  {'PASS' if check.passed else 'FAIL'} {check.detail}")
    if result.passed:
        print("Result: passed.")
    elif enforce:
        print("Result: failed, blocking.")
    else:
        print("Result: failed, not blocking (use --enforce to block).")


def _gate(args: argparse.Namespace) -> int:
    """Check the limits and tell the pipeline whether to stop."""
    thresholds = Thresholds(args.max_high, args.max_high_percent, args.min_high)
    report = load_report(args.report)
    result = evaluate(report, thresholds)
    _print_gate(result, args.enforce)
    for notice in notices(report):
        print(notice, file=sys.stderr)
    return 1 if args.enforce and not result.passed else 0


def _write(path: Path, document: dict[str, object]) -> None:
    """Write a JSON document, replacing the file only once it is fully written."""
    temporary = path.with_name(f"{path.name}.tmp")
    temporary.write_text(json.dumps(document, indent=4, ensure_ascii=False) + "\n", "utf-8")
    temporary.replace(path)


def _scan(args: argparse.Namespace) -> int:
    """Scan, save the report and summarise it. Findings do not change the exit code."""
    report = scan(args.target, args.engine, args.rules or [DEFAULT])
    output = args.output or Path(f"visu-report.{args.format}")
    _write(output, report_to_sarif(report) if args.format == "sarif" else report_to_dict(report))
    if not args.quiet:
        colour = sys.stdout.isatty() and "NO_COLOR" not in os.environ
        sys.stdout.write(render(report, [], Format.CONSOLE, colour))
        print(f"Report saved to {output}")
    return 0


def _normalize(args: argparse.Namespace) -> int:
    """Write the completed report, replacing the file only once it is fully written."""
    if args.source is not None and not args.source.is_dir():
        raise ReportError(f"--source is not a directory: {args.source}")
    report, changes = normalise_report(load_report(args.report, args.source), args.source)
    if args.output is None:
        print(json.dumps(report_to_dict(report), indent=4, ensure_ascii=False))
    else:
        _write(args.output, report_to_dict(report))
    print(
        f"{len(report.findings)} findings: {changes.fingerprinted} with a fingerprint, "
        f"{changes.without_fingerprint} without, {changes.categorised} OWASP categories added, "
        f"{changes.masked} secrets masked.",
        file=sys.stderr,
    )
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Run a command. Exit codes: 0 success, 1 blocked by the gate, 2 unusable input."""
    args = build_parser().parse_args(argv)
    try:
        commands = {"show": _show, "gate": _gate, "normalize": _normalize, "scan": _scan}
        return commands[args.command](args)
    except (ValueError, OSError) as error:
        print(f"visu: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
