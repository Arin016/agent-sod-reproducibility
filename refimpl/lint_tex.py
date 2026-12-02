"""Static checks for the LaTeX source (no TeX engine needed)."""
import re, sys
from pathlib import Path
P = Path(__file__).resolve().parent.parent / "paper"
tex = (P / "agent-sod-report.tex").read_text()
extra = "".join((P / f).read_text() for f in ("results.tex", "tables.tex") if (P / f).exists())
full = tex + extra
bib = (P / "references.bib").read_text()
errs = []
body = re.sub(r"(?<!\\)%.*", "", full)
# environments
stack = []
for m in re.finditer(r"\\(begin|end)\{([^}]+)\}", body):
    if m.group(1) == "begin":
        stack.append(m.group(2))
    else:
        if not stack or stack[-1] != m.group(2):
            errs.append(f"env mismatch at \\end{{{m.group(2)}}} (open: {stack[-3:]})")
        else:
            stack.pop()
if stack:
    errs.append(f"unclosed envs: {stack}")
# braces
depth = 0
for i, ch in enumerate(re.sub(r"\\[{}]", "", body)):
    depth += ch == "{"
    depth -= ch == "}"
    if depth < 0:
        errs.append("brace underflow"); break
if depth:
    errs.append(f"unbalanced braces: {depth}")
# refs
labels = set(re.findall(r"\\label\{([^}]+)\}", body))
for r in set(re.findall(r"\\ref\{([^}]+)\}", body)):
    if r not in labels:
        errs.append(f"undefined ref {r}")
# cites
keys = set(re.findall(r"@\w+\{([^,]+),", bib))
for group in re.findall(r"\\cite\{([^}]+)\}", body):
    for k in group.split(","):
        if k.strip() not in keys:
            errs.append(f"missing bib key {k.strip()}")
# macros used vs defined (custom ones only)
defined = set(re.findall(r"\\newcommand\{\\(\w+)\}", full)) | set(re.findall(r"\\newtheorem\{(\w+)\}", full))
known = set("""linewidth pi url begin end documentclass usepackage addbibresource appto bibsetup raggedright setlist setlength
parindent parskip emergencystretch raggedbottom newtheorem theoremstyle newcommand operatorname mathit texttt detokenize
input title author date maketitle section subsection paragraph label ref cite emph textbf textsc item noindent
centering small footnotesize tabcolsep toprule midrule bottomrule addlinespace caption appendix printbibliography
mathbin cdots land lor sqcap bigsqcap textstyle exists iff neq bot top in subseteq subsetneq cup bigcup Rightarrow
rightharpoonup to qquad text quad sigma diamond rho phi kappa gamma emptyset ge le times sum mathop qedhere
dots ldots arabic sqcup rightarrow cap le notin dagger infty frac vert mid colon cdot pm leftarrow mapsto
""".split())
for m in set(re.findall(r"(?<!\\)\\([A-Za-z]+)", body.replace("\\\\", " "))):
    if m not in defined and m not in known and m not in {"textbackslash"}:
        errs.append(f"unknown macro \\{m}")
print("\n".join(errs) if errs else "lint OK")
sys.exit(1 if errs else 0)
