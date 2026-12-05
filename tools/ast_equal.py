"""Check that a formatting or refactoring step changed no behaviour in the parsed code: compare the syntax trees of two copies
of the tree, file by file. Docstrings are compared after cleaning. Usage: python tools/ast_equal.py OLD_DIR NEW_DIR. Exit 1 on a difference."""

import ast, inspect, os, sys


def norm(src: str) -> str:
    tree = ast.parse(src)
    for n in ast.walk(tree):
        if (
            isinstance(n, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
            and n.body
            and isinstance(n.body[0], ast.Expr)
            and isinstance(n.body[0].value, ast.Constant)
            and isinstance(n.body[0].value.value, str)
        ):
            n.body[0].value.value = inspect.cleandoc(n.body[0].value.value)
    return ast.dump(tree)


def main(old: str, new: str) -> int:
    bad = 0
    for root, _, files in os.walk(old):
        for f in files:
            if f.endswith(".py"):
                a = os.path.join(root, f)
                b = os.path.join(new, os.path.relpath(a, old))
                if not os.path.exists(b) or norm(open(a, encoding="utf-8").read()) != norm(
                    open(b, encoding="utf-8").read()
                ):
                    print("DIFFERENT", os.path.relpath(a, old))
                    bad += 1
    print("files with a different syntax tree:", bad)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
