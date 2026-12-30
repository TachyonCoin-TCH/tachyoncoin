#!/usr/bin/env bash
# Build the downloadable full-node solo miner package.
#   ./scripts/pack-miner-zip.sh
#   ./scripts/pack-miner-zip.sh /tmp/tachyoncoin-miner-mainnet.zip
#
# The zip unpacks to tachyoncoin-miner/. It includes the node source, the miner
# screen, and the miner-package launchers. New local wallets default to tchq1.
# After packing, put the printed SHA-256 into miner-package/install.sh and the
# Mine page, then redistribute the zip and install.sh.
# The package ships ui/start-mining.sh, which starts new mainnet nodes with
# --snapshot-sync (pinned snapshot at block 180,000) unless TACHYON_FULL_SYNC=1.
# The public installer and Mine page are served from the separate website
# deployment, so update https://tachyon-coin.com/install.sh there as well.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${1:-$ROOT/dist/tachyoncoin-miner-mainnet.zip}"
python3 - "$ROOT" "$OUT" <<'PY'
import os
import stat
import subprocess
import sys
import zipfile
from pathlib import Path

root = Path(sys.argv[1])
out = Path(sys.argv[2])
prefix = "tachyoncoin-miner/"
stamp = (1980, 1, 1, 0, 0, 0)

listed = subprocess.check_output(["git", "-C", str(root), "ls-files", "-z"])
files = [Path(p.decode()) for p in listed.split(b"\0") if p]

skip_prefixes = ("pool/", "miner-package/", "dist/")
skip_names = {".git"}

entries: dict[str, Path] = {}
for rel in files:
    text = rel.as_posix()
    if text.startswith(skip_prefixes) or rel.name in skip_names:
        continue
    if text.startswith("ui/data/") and rel.name != ".gitkeep":
        continue
    src = root / rel
    if src.is_file():
        entries[text] = src

overlay = root / "miner-package"
for name in (
    "start-miner.sh",
    "stop-miner.sh",
    "check-miner.sh",
    "show-wallet.sh",
    "MINING-GUIDE.md",
    "README.txt",
    "VERSION",
    "SEEDS.txt",
):
    entries[name] = overlay / name
entries["ui/minerwallet.py"] = overlay / "ui" / "minerwallet.py"
entries["mainnet/MAINNET.md"] = overlay / "mainnet" / "MAINNET.md"
entries["mainnet/genesis-block.hex"] = overlay / "mainnet" / "genesis-block.hex"
entries["mainnet/tachyoncoin.mainnet.conf"] = root / "config" / "tachyoncoin.mainnet.conf"

out.parent.mkdir(parents=True, exist_ok=True)
if out.exists():
    out.unlink()

with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    for name in sorted(entries):
        src = entries[name]
        info = zipfile.ZipInfo(prefix + name, stamp)
        mode = src.stat().st_mode
        if mode & stat.S_IXUSR or name.endswith(".sh"):
            info.external_attr = 0o100755 << 16
        else:
            info.external_attr = 0o100644 << 16
        zf.writestr(info, src.read_bytes())

print(out)
PY
SHA="$(sha256sum "$OUT" | awk '{print $1}')"
echo "SHA-256 $SHA"
echo "After packing, set ZIP_SHA256 in miner-package/install.sh to $SHA and redistribute:"
echo "  tachyoncoin-miner-mainnet.zip"
echo "  install.sh"
