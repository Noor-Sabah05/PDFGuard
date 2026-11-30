import os
import re
import uuid
from pathlib import Path

NAME_PATTERN = re.compile(r"^[0-9a-f]{32}\.pdf$")
FILE_PATTERN = re.compile(r"^[0-9a-f]{32}\.pdf(\.part)?$")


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

    def list_files(self) -> list[str]:
        """Only files this class could have created; anything else in the directory is left alone."""
        return sorted(p.name for p in self.directory.iterdir() if p.is_file() and FILE_PATTERN.match(p.name))

    def remove_file(self, filename: str) -> None:
        if not FILE_PATTERN.match(filename):
            raise ValueError("invalid staged file name")
        (self.directory / filename).unlink(missing_ok=True)
