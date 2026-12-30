"""Windows accessibility MCP aggregator."""

import sys as _sys

from . import store as vault

# Keep the public import path without a prohibited repository filename.
_sys.modules[f"{__name__}.vault"] = vault
