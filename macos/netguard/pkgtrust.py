"""Shared checks for the mirror workflow and the privileged updater.

The approved version is bound to the exact package digest by CI. Only the
read-only CI runner expands PackageInfo. The Mac never extracts as root.
"""
import os
from pathlib import Path
import re
import stat


def version(text):
    if not isinstance(text, str) or not re.fullmatch(r"(?:0|[1-9][0-9]{0,5})(?:\.(?:0|[1-9][0-9]{0,5})){1,3}", text):
        raise ValueError("Unsupported release version")
    parts = tuple(map(int, text.split(".")))
    return parts + (0,) * (4 - len(parts))


def protected(path, folder=False):
    """Verify the file and each containing directory down to NetGuard's root."""
    path = Path(path)
    owner = os.geteuid()
    try:
        # Real installs use /Library/NetGuard. Unprivileged tests use a private root.
        root = Path("/Library/NetGuard") if owner == 0 else path.parent
        if not path.is_absolute() or ".." in path.parts or root not in path.parents:
            return False
        while True:
            info = path.lstat()
            if (not (stat.S_ISDIR if folder else stat.S_ISREG)(info.st_mode)
                    or info.st_uid != owner or info.st_mode & 0o022):
                return False
            if path == root:
                return True
            path, folder = path.parent, True
    except OSError:
        return False


def trusted(pin, prior):
    try:
        ver = pin["version"]
        parsed = version(ver)
        base = "https://github.com/fenghualu-bb/netguard/releases/download/claudeguard-%s/" % ver
        return bool((prior is None or ver == prior or parsed > version(prior))
                    and pin["upstream_tag"] == "v" + ver
                    and pin["url"] == base + "ClaudeGuard.pkg"
                    and pin["source_url"] == base + "ClaudeGuard-%s-source.tar.gz" % ver
                    and re.fullmatch("[0-9a-f]{64}", pin["sha256"])
                    and re.fullmatch("[0-9a-f]{64}", pin["source_sha256"])
                    and re.fullmatch("[0-9a-f]{40}", pin["upstream_commit"])
                    and re.fullmatch("[A-Z0-9]{10}", pin["installer_team_id"]))
    except (ValueError, TypeError, KeyError):
        return False


def signed(path, team, run):
    """Require a matching Developer ID Installer leaf and independent Gatekeeper approval."""
    if not re.fullmatch("[A-Z0-9]{10}", team):
        return False
    check = run(["/usr/sbin/pkgutil", "--check-signature", str(path)])
    leaves = re.findall(r"^[ \t]*1\. (Developer ID Installer: [^\r\n]+)$", check.stdout, re.M)
    if check.returncode or len(leaves) != 1 or not leaves[0].rstrip().endswith(" (" + team + ")"):
        return False
    assessment = run(["/usr/sbin/spctl", "--assess", "--type", "install", "-vv", str(path)])
    return (not assessment.returncode and
            "origin=" + leaves[0].rstrip() in (assessment.stdout + assessment.stderr).splitlines())
