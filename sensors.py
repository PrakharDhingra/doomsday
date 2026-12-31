"""Extra agent sensors: bulk file changes and a decoy service."""

import asyncio
import os


class FileWatcher:
    """Counts files created, changed or deleted in one folder between checks."""

    def __init__(self, folder, limit=5000):
        if not os.path.isdir(folder):
            raise ValueError(f"not a folder: {folder}")
        self.folder, self.limit = folder, limit
        self.seen = self._snapshot()

    # Size and change time of every watched file.
    def _snapshot(self):
        files = {}
        for root, folders, names in os.walk(self.folder):
            folders.sort()  # same order every time, so the file limit is stable
            for name in sorted(names):
                path = os.path.join(root, name)
                try:
                    info = os.stat(path)
                except OSError:
                    continue
                files[path] = (info.st_mtime_ns, info.st_size)
                if len(files) >= self.limit:
                    return files
        return files

    # How many files differ since the last check.
    def changes(self):
        now = self._snapshot()
        count = sum(
            now.get(p) != self.seen.get(p) for p in now.keys() | self.seen.keys()
        )
        self.seen = now
        return count


async def start_decoy(port, hits):
    """Listen on a port nothing should use. Records who connects, sends nothing."""

    # Note who connected, then hang up.
    async def connected(reader, writer):
        hits.add(writer.get_extra_info("peername")[0])
        writer.close()

    return await asyncio.start_server(connected, "0.0.0.0", port)
