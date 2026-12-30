#!/usr/bin/env python3
"""Root entrypoint for Bothost.ru Python runner (`python main.py`)."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = str(Path(__file__).resolve().parent)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from app.main import main

if __name__ == "__main__":
    main()
