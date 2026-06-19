"""Command-line interface for passtools.

Subcommands:
    check     analyse a password's strength (entropy, patterns, breach count)
    generate  generate secure passwords or passphrases
"""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from typing import Optional

from .analyzer import AnalysisResult, analyze
from .generator import GeneratorError, generate_passphrase, generate_password
from .hibp import HibpClient, HibpError


# --------------------------------------------------------------------------- #
# check
# --------------------------------------------------------------------------- #
def _read_password(args: argparse.Namespace) -> str:
    if args.password is not None:
        return args.password
    if args.stdin:
        return sys.stdin.readline().rstrip("\n")
    return getpass.getpass("Password: ")


def _run_check(args: argparse.Namespace) -> int:
    password = _read_password(args)
    if not password:
        print("error: empty password", file=sys.stderr)
        return 2

    result = analyze(password)

    hibp_error: Optional[str] = None
    if not args.no_hibp:
        try:
            result.pwned_count = HibpClient().check_password(password)
        except HibpError as exc:
            hibp_error = str(exc)

    if args.json:
        payload = result.to_dict()
        if hibp_error:
            payload["hibp_error"] = hibp_error
        print(json.dumps(payload, indent=2))
    else:
        _print_report(result, hibp_error)

    # Exit non-zero for weak or breached passwords (useful in scripts/CI).
    if result.zxcvbn_score < 3 or (result.pwned_count or 0) > 0:
        return 1
    return 0


def _print_report(result: AnalysisResult, hibp_error: Optional[str]) -> None:
    print(f"Verdict:       {result.verdict} (zxcvbn score {result.zxcvbn_score}/4)")
    print(f"Length:        {result.length}")
    print(f"Charset size:  {result.charset_size}")
    print(f"Entropy:       {result.entropy_bits:.1f} bits (charset model)")
    print(f"Crack time:    {result.crack_time_display} (offline, slow hash)")

    if result.patterns:
        print("Patterns detected:")
        for p in result.patterns:
            print(f"  - {p}")

    if result.warning:
        print(f"Warning:       {result.warning}")
    for suggestion in result.suggestions:
        print(f"Suggestion:    {suggestion}")

    if hibp_error:
        print(f"Breach check:  unavailable ({hibp_error})")
    elif result.pwned_count is None:
        print("Breach check:  skipped (--no-hibp)")
    elif result.pwned_count > 0:
        print(f"Breach check:  FOUND in {result.pwned_count:,} known breaches")
    else:
        print("Breach check:  not found in known breaches")


# --------------------------------------------------------------------------- #
# generate
# --------------------------------------------------------------------------- #
def _run_generate(args: argparse.Namespace) -> int:
    try:
        for _ in range(args.count):
            if args.passphrase:
                secret = generate_passphrase(
                    words=args.words,
                    separator=args.separator,
                    capitalize=args.capitalize,
                    add_number=args.add_number,
                )
            else:
                secret = generate_password(
                    length=args.length,
                    lower=not args.no_lower,
                    upper=not args.no_upper,
                    digits=not args.no_digits,
                    symbols=not args.no_symbols,
                    avoid_ambiguous=args.avoid_ambiguous,
                )
            if args.show_strength:
                r = analyze(secret)
                print(f"{secret}\t[{r.verdict}, {r.entropy_bits:.0f} bits]")
            else:
                print(secret)
    except GeneratorError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


# --------------------------------------------------------------------------- #
# parser
# --------------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="passtools",
        description="Password strength verifier and secure generator.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # check
    p_check = sub.add_parser("check", help="analyse a password's strength")
    p_check.add_argument(
        "password",
        nargs="?",
        default=None,
        help="password to check (omit to be prompted securely; "
        "passing it inline may leak via shell history)",
    )
    p_check.add_argument(
        "--stdin", action="store_true", help="read the password from stdin"
    )
    p_check.add_argument(
        "--no-hibp", action="store_true", help="skip the Have I Been Pwned lookup"
    )
    p_check.add_argument(
        "--json", action="store_true", help="output the result as JSON"
    )
    p_check.set_defaults(func=_run_check)

    # generate
    p_gen = sub.add_parser("generate", help="generate secure passwords")
    p_gen.add_argument("--length", type=int, default=16, help="password length (default 16)")
    p_gen.add_argument("--count", type=int, default=1, help="how many to generate (default 1)")
    p_gen.add_argument("--no-lower", action="store_true", help="exclude lowercase letters")
    p_gen.add_argument("--no-upper", action="store_true", help="exclude uppercase letters")
    p_gen.add_argument("--no-digits", action="store_true", help="exclude digits")
    p_gen.add_argument("--no-symbols", action="store_true", help="exclude symbols")
    p_gen.add_argument(
        "--avoid-ambiguous",
        action="store_true",
        help="exclude visually ambiguous characters (Il1O0 ...)",
    )
    p_gen.add_argument(
        "--passphrase",
        action="store_true",
        help="generate a Diceware-style passphrase instead of a password",
    )
    p_gen.add_argument("--words", type=int, default=5, help="words per passphrase (default 5)")
    p_gen.add_argument("--separator", default="-", help="passphrase word separator (default '-')")
    p_gen.add_argument("--capitalize", action="store_true", help="capitalize passphrase words")
    p_gen.add_argument("--add-number", action="store_true", help="append a random digit to the passphrase")
    p_gen.add_argument(
        "--show-strength", action="store_true", help="show a strength estimate for each result"
    )
    p_gen.set_defaults(func=_run_generate)

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
