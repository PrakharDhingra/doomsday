"""Harmless demo of bulk file changes: creates 40 small NEW files.

    python demo_files.py <watched-folder>

It never touches existing files. Delete the doomsday_demo_* folder afterwards.
"""

import sys
import tempfile
from pathlib import Path

if len(sys.argv) != 2:
    sys.exit(__doc__)
folder = Path(tempfile.mkdtemp(prefix="doomsday_demo_", dir=sys.argv[1]))
for i in range(40):
    (folder / f"demo_{i}.txt").write_text("demo file")
print("Created 40 files in", folder)
