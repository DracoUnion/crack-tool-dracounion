#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Allow `python -m wizcrypto` to run the CLI."""

from __future__ import annotations

import sys

from wizcrypto.main import main

if __name__ == "__main__":
    sys.exit(main())
