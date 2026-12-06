import json
from pathlib import Path
OUT_DIR = Path(__file__).resolve().parent.parent / "notebooks"   # generated notebooks land in training/guard/notebooks/
def md(s): return {"cell_type": "markdown", "metadata": {}, "source": s.strip("\n")}
def code(s): return {"cell_type": "code", "metadata": {}, "execution_count": None, "outputs": [], "source": s.strip("\n")}
def write(path, cells):
    nb = {"cells": cells, "metadata": {"kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"},
          "language_info": {"name": "python"}}, "nbformat": 4, "nbformat_minor": 5}
    for c in nb["cells"]:
        src = c["source"]; c["source"] = [l + "\n" for l in src.split("\n")]; c["source"][-1] = c["source"][-1].rstrip("\n")
    OUT_DIR.mkdir(exist_ok=True)
    with open(OUT_DIR / path, "w", encoding="utf-8") as f: json.dump(nb, f, indent=1, ensure_ascii=False); f.write("\n")
    print("written", OUT_DIR / path)
