"""Keep the copy/paste entry in README identical to the audited bootstrap script."""
from pathlib import Path
import sys

root = Path(__file__).resolve().parents[1]
body = "\n".join(line for line in (root / "bootstrap.sh").read_text(encoding="utf-8").splitlines() if not line.lstrip().startswith("#"))
if "'" in body:
    sys.exit("Bootstrap entry must use double quotes so it fits a literal sh -c block")
entry = "```sh\nsh -c '\n" + body + "\n'\n```"
start = "<!-- fanghu:entry:start -->"
end = "<!-- fanghu:entry:end -->"
path = root / "README.md"
text = path.read_text(encoding="utf-8")
before, rest = text.split(start, 1)
_, after = rest.split(end, 1)
updated = before + start + "\n" + entry + "\n" + end + after
if "--check" in sys.argv:
    if text != updated:
        sys.exit("README entry is stale; run python tools/sync_entry.py")
else:
    path.write_text(updated, encoding="utf-8", newline="\n")
print("README bootstrap entry verified")
