"""Command line interface."""

import argparse
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from visu.gate import GateResult, Thresholds, evaluate
from visu.jsontools import ReportError
from visu.loader import load_report
from visu.render import Format, render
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


def main(argv: Sequence[str] | None = None) -> int:
    """Run a command. Exit codes: 0 success, 1 blocked by the gate, 2 unusable input."""
    args = build_parser().parse_args(argv)
    try:
        return _gate(args) if args.command == "gate" else _show(args)
    except (ValueError, OSError) as error:
        print(f"visu: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
