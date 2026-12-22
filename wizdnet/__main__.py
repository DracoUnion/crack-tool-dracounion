#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Allow `python -m wizdnet` to run the .NET CLI toolkit."""

from __future__ import annotations

import sys

from wizdnet.main import main

if __name__ == "__main__":
    sys.exit(main())
