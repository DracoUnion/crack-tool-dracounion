#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Allow `python -m wizpacker` to run the CLI."""

from __future__ import annotations

import sys

from wizpacker.main import main

if __name__ == "__main__":
    sys.exit(main())
