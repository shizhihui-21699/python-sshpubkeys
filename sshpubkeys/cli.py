"""Command line interface for auditing authorized_keys files.

Audits an existing authorized_keys file against a key policy, prints
per-line findings, and writes a new file containing only the compliant
lines. The original file is never modified: comments, empty lines and
rejected/kept key lines are all copied verbatim.
"""

import argparse
import sys

from .exceptions import InvalidKeyError
from .keys import KEY_POLICIES, KeyPolicy, AuthorizedKeysFile


def build_parser():
    parser = argparse.ArgumentParser(
        prog="sshpubkeys-audit",
        description="Audit an authorized_keys file against a key policy and write a cleaned copy.",
    )
    parser.add_argument("input_file", help="authorized_keys file to audit (the file is not modified)")
    parser.add_argument("output_file", help="path for the new file containing only compliant lines")
    parser.add_argument(
        "--policy",
        choices=sorted(KEY_POLICIES),
        default=KeyPolicy.DEFAULT,
        help="key policy to audit against (default: %(default)s)",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="overwrite the output file if it already exists",
    )
    return parser


def audit_file(input_path, output_path, policy_name, force=False):
    """Audit input_path and write compliant lines to output_path.

    Returns an integer process exit code: 0 if every key line is
    compliant, 1 if at least one line was rejected, 2 on usage/IO errors.
    """
    if input_path == output_path:
        print("error: output file must be different from the input file", file=sys.stderr)
        return 2
    try:
        with open(input_path, "r", encoding="utf-8") as in_file:
            original_lines = in_file.readlines()
    except OSError as ex:
        print(f"error: unable to read {input_path}: {ex}", file=sys.stderr)
        return 2

    key_file = AuthorizedKeysFile(original_lines, policy=policy_name)

    rejected_numbers = {item.line_number for item in key_file.rejected_lines}

    for item in key_file.rejected_lines:
        print(f"line {item.line_number}: rejected ({item.error.__class__.__name__}): {item.reason}")
    print(
        f"audit complete: {len(key_file.keys)} compliant, {len(key_file.rejected_lines)} rejected, "
        f"{len(key_file.comment_lines)} comment lines, {len(key_file.empty_lines)} empty lines"
    )

    try:
        with open(output_path, "w" if force else "x", encoding="utf-8") as out_file:
            for line_number, raw_line in enumerate(original_lines, start=1):
                if line_number in rejected_numbers:
                    continue
                out_file.write(raw_line)
    except FileExistsError:
        print(f"error: output file {output_path} already exists (use --force to overwrite)", file=sys.stderr)
        return 2
    except OSError as ex:
        print(f"error: unable to write {output_path}: {ex}", file=sys.stderr)
        return 2

    print(f"wrote {output_path}")
    return 1 if key_file.rejected_lines else 0


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return audit_file(args.input_file, args.output_file, args.policy, force=args.force)
    except InvalidKeyError as ex:  # pragma: no cover - defensive, parse errors are per-line
        print(f"error: {ex}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
