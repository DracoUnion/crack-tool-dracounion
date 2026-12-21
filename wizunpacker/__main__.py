#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Allow `python -m wizunpacker` to run the CLI."""

from __future__ import annotations

import sys

from wizunpacker.main import main

if __name__ == "__main__":
    sys.exit(main())
