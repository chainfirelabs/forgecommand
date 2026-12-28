"""What a tool name may look like (FC-20.5b), in a module that loads no store.

``skill_store`` checks accepted tool names with it and the tool gateway (``runtime/tool_gateway.py``) checks the names a server lists with it; keeping it here lets a runtime module use
it without importing the skill store (FC-20.3)."""
from __future__ import annotations

import re

TOOL_NAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._:-]{0,127}$")      # (a tool a server lists: the protocol's own names may hold an underscore; FC-20.5b)
