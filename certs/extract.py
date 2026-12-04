from __future__ import annotations

import os
import zipfile
from pathlib import Path


ROOT = Path("/certs")

with zipfile.ZipFile(ROOT / "ca.zip") as bundle:
    bundle.extractall(ROOT)
with zipfile.ZipFile(ROOT / "certs.zip") as bundle:
    bundle.extractall(ROOT / "certs")

for directory, subdirectories, filenames in os.walk(ROOT):
    current = Path(directory)
    os.chown(current, 1000, 0)
    os.chmod(current, 0o755)
    for name in subdirectories:
        path = current / name
        os.chown(path, 1000, 0)
        os.chmod(path, 0o755)
    for name in filenames:
        path = current / name
        if path.name in {"ca.zip", "certs.zip"}:
            continue
        os.chown(path, 1000, 0)
        os.chmod(path, 0o640 if path.suffix == ".key" else 0o644)
