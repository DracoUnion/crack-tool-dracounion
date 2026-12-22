#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Allow `python -m wizpacket` to launch the unified network packet GUI tool."""

from __future__ import annotations

import sys

from wizpacket.main import main

if __name__ == "__main__":
    sys.exit(main())
