"""BeautifulSoup helpers — suppress filename-like markup warnings."""
from __future__ import annotations

import warnings
from typing import Optional

from bs4 import BeautifulSoup, MarkupResemblesLocatorWarning


def soup_from_html(text: Optional[str]):
    """Parse HTML for scanning; avoids MarkupResemblesLocatorWarning noise."""
    raw = text if isinstance(text, str) else ""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", MarkupResemblesLocatorWarning)
        return BeautifulSoup(raw, "html.parser")
