"""Allow `python -m noctua_doctor` as well as the installed console command."""
from .core import main

if __name__ == "__main__":
    raise SystemExit(main())
