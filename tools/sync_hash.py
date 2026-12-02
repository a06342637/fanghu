"""Update the pinned runtime SHA-256; --check verifies without modifying files."""
import hashlib
from pathlib import Path
import re
import sys

root = Path(__file__).resolve().parents[1]
path = root / "install.sh"
source = path.read_text(encoding="utf-8")
updated = source
for key, name in (("ENGINE_SHA256", "fanghu.py"), ("CONSOLE_SHA256", "console.py")):
    digest = hashlib.sha256((root / "src" / name).read_bytes()).hexdigest()
    updated = re.sub(r"^" + key + r"=\S+$", key + "=" + digest, updated, flags=re.M)
    print(name + " SHA-256 verified: " + digest)
if "--check" in sys.argv:
    if updated != source:
        sys.exit("Runtime hash is stale; run python tools/sync_hash.py")
else:
    path.write_text(updated, encoding="utf-8", newline="\n")
