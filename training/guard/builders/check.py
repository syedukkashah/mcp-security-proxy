import json, sys, ast
for path in sys.argv[1:]:
    nb = json.load(open(path)); bad = 0
    for i, c in enumerate(nb["cells"]):
        if c["cell_type"] != "code": continue
        src = "".join(c["source"])
        src = "\n".join(l for l in src.split("\n") if not l.lstrip().startswith(("%", "!")))
        try: ast.parse(src)
        except SyntaxError as e: bad += 1; print(path, "cell", i, e)
    print(path, "code cells:", sum(c["cell_type"]=="code" for c in nb["cells"]), "syntax errors:", bad)
