#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Allow `python -m wizeditor` to launch the GUI editor toolbox."""

from __future__ import annotations

import sys

from wizeditor.main import main

if __name__ == "__main__":
    sys.exit(main())
