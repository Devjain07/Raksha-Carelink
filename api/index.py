"""Vercel Python Serverless Function entrypoint for RakshaCareLink."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from raksha_carelink.server import RakshaCareLinkHandler


class handler(RakshaCareLinkHandler):
    """Vercel serverless HTTP handler inheriting full WAF, CSRF, Rate Limiter, and API routes."""
    pass
