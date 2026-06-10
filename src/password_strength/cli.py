import argparse
import sys

from .checker import PasswordChecker


def _safe_print(label: str, value: str) -> None:
    try:
        print(f"{label} : {value}")
    except UnicodeEncodeError:
        safe = value.encode(sys.stdout.encoding, errors="replace").decode(
            sys.stdout.encoding
        )
        print(f"{label} : {safe}")


def _render_result(password: str, verbose: bool) -> None:
    checker = PasswordChecker()
    result = checker.check(password)

    _safe_print("Password", password)
    print(f"Strength : {result.strength.value}")
    print(f"Score    : {result.score}/{result.max_score}")
    print(f"Entropy  : {result.entropy:.2f} bits")

    if verbose and result.feedback:
        print("Feedback :")
        for tip in result.feedback:
            print(f"           - {tip}")

    print()


def _interactive_mode(verbose: bool) -> None:
    print("Password Strength Checker — interactive mode (Ctrl+C to exit)\n")
    try:
        while True:
            try:
                password = input("Enter password: ")
                _render_result(password, verbose)
            except EOFError:
                break
    except KeyboardInterrupt:
        print("\nBye.")
        sys.exit(0)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Evaluate password strength with entropy analysis and feedback."
    )
    parser.add_argument(
        "password",
        nargs="?",
        help="Password to check (omit for pipe or interactive mode)",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Show improvement suggestions",
    )
    parser.add_argument(
        "-i",
        "--interactive",
        action="store_true",
        help="Run in interactive loop",
    )
    args = parser.parse_args()

    if args.interactive:
        _interactive_mode(args.verbose)
        return

    if args.password:
        _render_result(args.password, args.verbose)
        return

    if not sys.stdin.isatty():
        for line in sys.stdin:
            line = line.strip()
            if line:
                _render_result(line, args.verbose)
        return

    _interactive_mode(args.verbose)


if __name__ == "__main__":
    main()
