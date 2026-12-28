"""Build a portable Python application without external build dependencies."""
from pathlib import Path
import shutil
import tempfile
import zipapp

ROOT = Path(__file__).resolve().parents[1]

def build(target: Path) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="noctua-zipapp-") as td:
        root = Path(td)
        shutil.copy2(ROOT / "LICENSE", root / "LICENSE")
        shutil.copytree(ROOT / "noctua_doctor", root / "noctua_doctor",
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        (root / "__main__.py").write_text(
            "from noctua_doctor.core import main\nraise SystemExit(main())\n",
            encoding="utf-8")
        zipapp.create_archive(root, target, compressed=True, interpreter="/usr/bin/env python3")

if __name__ == "__main__":
    build(ROOT / "dist" / "noctua-doctor.pyz")
