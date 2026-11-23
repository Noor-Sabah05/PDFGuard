import os
import re
import uuid
from pathlib import Path

NAME_PATTERN = re.compile(r"^[0-9a-f]{32}\.pdf$")


class StagingArea:
    """Private directory for uploaded files. Names are server-generated; client input never reaches the filesystem."""

    def __init__(self, directory: Path):
        self.directory = directory

    def new_name(self) -> str:
        return f"{uuid.uuid4().hex}.pdf"

    def path(self, name: str) -> Path:
        if not NAME_PATTERN.match(name):
            raise ValueError("invalid staged file name")
        return self.directory / name

    def part_path(self, name: str) -> Path:
        return self.path(name).with_name(name + ".part")

    def commit(self, name: str) -> None:
        os.replace(self.part_path(name), self.path(name))

    def discard(self, name: str) -> None:
        self.part_path(name).unlink(missing_ok=True)
        self.path(name).unlink(missing_ok=True)
