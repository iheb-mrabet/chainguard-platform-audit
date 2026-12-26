"""Bounded ZIP intake. No extractall, links, special files, or repository execution."""
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path, PurePosixPath
import re
import stat
import zipfile

MAX_UPLOAD = 10 * 1024 * 1024
MAX_EXPANDED = 24 * 1024 * 1024
MAX_FILE = 2 * 1024 * 1024
MAX_FILES = 1500
MAX_DEPTH = 20
IGNORED = {".git", "node_modules", ".venv", "__pycache__", "vendor", "dist", "build"}


class ArchiveError(ValueError):
    """Invalid or unsupported source archive."""


@dataclass(frozen=True)
class Snapshot:
    files: tuple[Path, ...]
    ignored: int


def extract_zip(data: bytes, root: Path) -> Snapshot:
    if not data or len(data) > MAX_UPLOAD:
        raise ArchiveError("source archive exceeds size limit")
    files: list[Path] = []
    ignored = 0
    seen: set[str] = set()
    total = 0
    try:
        with zipfile.ZipFile(BytesIO(data)) as archive:
            entries = archive.infolist()
            if len(entries) > MAX_FILES:
                raise ArchiveError("too many archive entries")
            for entry in entries:
                name = entry.filename
                p = PurePosixPath(name)
                mode = (entry.external_attr >> 16) & 0xFFFF
                if (not name or name.startswith("/") or "\\" in name or "\x00" in name
                        or any(part in ("", ".", "..") for part in name.rstrip("/").split("/"))
                        or len(p.parts) > MAX_DEPTH or len(name) > 400
                        or re.search(r"[:\x00-\x1f\x7f]", name)
                        or stat.S_IFMT(mode) not in (0, stat.S_IFREG, stat.S_IFDIR)
                        or entry.flag_bits & 1):
                    raise ArchiveError("unsafe archive entry")
                canonical = p.as_posix().casefold()
                if canonical in seen:
                    raise ArchiveError("duplicate archive entry")
                seen.add(canonical)
                if entry.is_dir():
                    continue
                total += entry.file_size
                if entry.file_size > MAX_FILE or total > MAX_EXPANDED:
                    raise ArchiveError("archive expansion limit exceeded")
                if any(part in IGNORED for part in p.parts):
                    ignored += 1
                    continue
                target = root.joinpath(*p.parts)
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(entry) as stream:
                    content = stream.read(MAX_FILE + 1)
                if len(content) != entry.file_size or len(content) > MAX_FILE:
                    raise ArchiveError("invalid archive entry length")
                with target.open("xb") as stream:
                    stream.write(content)
                files.append(target)
    except (OSError, zipfile.BadZipFile, RuntimeError, NotImplementedError) as exc:
        raise ArchiveError("invalid or conflicting source archive") from exc
    if not files:
        raise ArchiveError("archive has no source files")
    return Snapshot(tuple(sorted(files)), ignored)
