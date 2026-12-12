"""Check the Git index for local data and literal mail credentials. Never print values."""
import re
import subprocess
import sys
from pathlib import PurePosixPath


MAIL = re.compile(
    rb"""(?im)^\s*(?:export\s+)?["']?(?:spring[._-])?(?:mail|smtp|email)[._-](?:password|passwd|pass|app[._-]?password)["']?\s*[:=]\s*([^\r\n]+)"""
)


def reason(path, data):
    p = PurePosixPath(path.lower())
    if (p.name == ".env" or p.name.startswith(".env.")) and p.name not in {
        ".env.example", ".env.sample", ".env.template"
    }:
        return "local environment"
    if p.name in {"cookies.txt", "cookies.sqlite", "cookies.json", "cookie.jar"}:
        return "cookie storage"
    if re.search(r"\.log(?:\.\d+)?(?:\.gz)?$", p.name):
        return "runtime log"
    if {"uploads", "upload-dir"} & set(p.parts[:-1]) and p.name != ".gitkeep":
        return "uploaded file"
    for value in MAIL.findall(data):
        value = value.strip().strip(b"""'" """)
        if not value or value.startswith(b"#"):
            continue
        if re.fullmatch(rb"\$\{[A-Za-z_]\w*:?\}|\$[A-Za-z_]\w*", value):
            continue
        return "literal mail credential"
    return None


def git(*args):
    return subprocess.check_output(["git", *args])


def check():
    # Read the staged blobs, including edits hidden by later working-tree changes.
    blocked = False
    for entry in git("ls-files", "--stage", "-z").split(b"\0"):
        if not entry:
            continue
        meta, name = entry.split(b"\t", 1)
        mode, oid, stage = meta.split()
        if stage != b"0":
            raise SystemExit("Resolve merge conflicts before checking the index.")
        if mode == b"160000":  # submodule
            continue
        path = name.decode("utf-8", "surrogateescape")
        finding = reason(path, git("cat-file", "blob", oid.decode("ascii")))
        if finding:
            print(f"{path!r} blocked ({finding})", file=sys.stderr)
            blocked = True
    return int(blocked)


def self_test():
    samples = [
        ("app.properties", b"spring.mail.password=" + b"synthetic example", True),
        ("config.yml", b"SMTP_PASSWORD: " + b"fake-test-only", True),
        ("app.properties", b"spring.mail.password=${MAIL_PASS:}", False),
        ("app.properties", b"spring.mail.password=${MAIL_PASS:fallback}", True),
        (".env.production", b"", True), (".env.example", b"", False),
        ("tmp/cookies.txt", b"", True), ("logs/service.log.1.gz", b"", True),
        ("app/uploads/example.pdf", b"", True), ("src/code.py", b"", False),
    ]
    for path, data, expected in samples:
        if bool(reason(path, data)) != expected:
            raise SystemExit(f"Unexpected result for {path}")
    print(f"{len(samples)} index checks passed.")


if __name__ == "__main__":
    self_test()
    sys.exit(check())
