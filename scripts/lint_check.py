"""Zero-dependency Python 3.13 AST, syntax, and style lint checker for SentinelForge CI."""
import ast
from pathlib import Path
import sys
from typing import List


def check_file(path: Path) -> List[str]:
    """Validate syntax, compilation, indentation, and static safety rules on a Python file."""
    issues: List[str] = []
    source = path.read_text(encoding="utf-8")

    for line_no, line in enumerate(source.splitlines(), start=1):
        if "\t" in line[: len(line) - len(line.lstrip(" \t"))]:
            issues.append(f"{path}:{line_no}: tab indentation is forbidden")

    try:
        tree = ast.parse(source, filename=str(path))
        compile(tree, str(path), "exec")
    except SyntaxError as exc:
        issues.append(f"{path}:{exc.lineno}: SyntaxError: {exc.msg}")
        return issues

    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            if any(alias.name == "*" for alias in node.names):
                issues.append(f"{path}:{node.lineno}: wildcard import is forbidden")
        elif isinstance(node, ast.ExceptHandler) and node.type is None:
            issues.append(f"{path}:{node.lineno}: bare except is forbidden")
    return issues


def run_lint(root: Path) -> List[str]:
    """Scan src/, tests/, and scripts/ under root and return any lint violations."""
    violations: List[str] = []
    for folder in ("src", "tests", "scripts"):
        target = root / folder
        if not target.exists():
            continue
        for py_file in sorted(target.rglob("*.py")):
            violations.extend(check_file(py_file))
    return violations


def main(argv: List[str] | None = None) -> int:
    root = Path(argv[0]) if argv else Path(__file__).resolve().parent.parent
    violations = run_lint(root)
    if violations:
        for item in violations:
            print(item, file=sys.stderr)
        print(f"Lint failed with {len(violations)} issue(s).", file=sys.stderr)
        return 1
    print("SentinelForge lint check passed (0 issues).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
