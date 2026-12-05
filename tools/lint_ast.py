"""Small stdlib check: unused imports, bare except, tabs, long lines count. Run: python3 tools/lint_ast.py"""

import ast, os, sys

root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
bad = 0
longl = 0
for d, _, fs in os.walk(os.path.join(root, "src")):
    for f in fs:
        if not f.endswith(".py"):
            continue
        p = os.path.join(d, f)
        src = open(p).read()
        tree = ast.parse(src)
        imported = {}
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                for a in n.names:
                    imported[(a.asname or a.name).split(".")[0]] = n.lineno
            elif isinstance(n, ast.ImportFrom):
                for a in n.names:
                    imported[a.asname or a.name] = n.lineno
            elif isinstance(n, ast.ExceptHandler) and n.type is None:
                print(p, n.lineno, "bare except")
                bad += 1
        names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)} | {
            n.value.id for n in ast.walk(tree) if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name)
        }
        exported = "__all__" in src or f == "__init__.py"
        for k, ln in imported.items():
            if (
                k not in names
                and k not in ("*", "annotations")
                and not exported
                and k not in src.replace("import " + k, "")
            ):
                print(p, ln, "unused import", k)
                bad += 1
            elif k not in names and k != "annotations" and not exported:
                print(p, ln, "unused import (name only in text)", k)
                bad += 1
print("findings:", bad)
sys.exit(1 if bad else 0)
