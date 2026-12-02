#!/usr/bin/env python3
"""CloudLabSeeker entry point. Run: python3 cloudlabseeker.py --help"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from cloudlabseeker.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
