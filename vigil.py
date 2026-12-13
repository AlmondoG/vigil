#!/usr/bin/env python3
"""Thin wrapper to run vigil as a script: python3 vigil.py [args]"""

import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from vigil.cli import main

if __name__ == "__main__":
    main()
