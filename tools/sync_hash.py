"""Update the pinned runtime SHA-256; --check verifies without modifying files."""
import hashlib
from pathlib import Path
import re
import sys

root = Path(__file__).resolve().parents[1]
digest = hashlib.sha256((root / "src/fanghu.py").read_bytes()).hexdigest()
path = root / "install.sh"
source = path.read_text(encoding="utf-8")
updated = re.sub(r"^ENGINE_SHA256=\S+$", "ENGINE_SHA256=" + digest, source, flags=re.M)
if "--check" in sys.argv:
    if updated != source:
        sys.exit("Runtime hash is stale; run python tools/sync_hash.py")
else:
    path.write_text(updated, encoding="utf-8", newline="\n")
print("Runtime SHA-256 verified: " + digest)
