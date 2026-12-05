"""Private local key and artifact storage."""
import os
from pathlib import Path
from stat import S_ISREG
from tempfile import NamedTemporaryFile

from .engine import Rejected


def read_key(path: Path) -> bytes:
    try:
        # The operator configures this local file. Refuse links and shared permissions.
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            mode = os.fstat(stream.fileno()).st_mode
            if not S_ISREG(mode) or mode & 0o077:
                raise OSError
            key = stream.read(33)
            if len(key) != 32:
                raise OSError
            return key
    except OSError:
        raise Rejected("INVALID_KEY_FILE", "Use a private regular key file containing exactly 32 bytes.") from None


def save_candidate(destination: Path, raw: bytes):
    try:
        with NamedTemporaryFile(dir=destination.parent) as temporary:
            temporary.write(raw)
            temporary.flush()
            os.fsync(temporary.fileno())
            os.link(temporary.name, destination)
    except FileExistsError:
        raise Rejected("DESTINATION_EXISTS", "Choose an unused research destination.") from None
    except OSError:
        raise Rejected("WRITE_FAILED", "Choose a writable research destination.") from None


