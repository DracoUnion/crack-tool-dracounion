#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Allow `python -m wizjava` to launch the unified Java/bytecode CLI toolkit."""

from __future__ import annotations

import sys

from wizjava.main import main

if __name__ == "__main__":
    sys.exit(main())
