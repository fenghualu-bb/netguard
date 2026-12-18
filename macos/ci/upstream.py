"""ClaudeGuard mirror policy. Never run or import release code here.

The only value forwarded to the publisher is a hash from the read-only discovery
job. Every job resolves the release afresh. Neither test nor signature workers
supply files, cache entries, version strings or URLs to the publishing worker.
"""
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from netguard import pkgtrust  # noqa: E402

UPSTREAM = "ivblz/ClaudeGuard"
REPO = "fenghualu-bb/netguard"
PKG = "ClaudeGuard.pkg"
PIN = Path("macos/upstream/claudeguard.json")
API = "https://api.github.com/repos/" + UPSTREAM
MAX_FILE = 150 * 1024 * 1024


class Refused(ValueError):
    pass


def require(ok, reason):
    if not ok:
        raise Refused(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def fetch(url, limit=2 * 1024 * 1024):
    # No credentials or release-supplied URLs. Only public HTTPS resources.
    return subprocess.run(["/usr/bin/curl", "-q", "-fsSL", "--proto", "=https", "--proto-redir", "=https",
                           "--retry", "2", "--max-filesize", str(limit), "--max-time", "90", url],
                          check=True, stdout=subprocess.PIPE, timeout=300).stdout


def api(path):
    return json.loads(fetch(API + path))


def version(text):
    try:
        return pkgtrust.version(text)
    except ValueError as exc:
        raise Refused(str(exc)) from exc


def tag_commit(tag):
    ref = api("/git/ref/tags/" + tag)
    require(ref["ref"] == "refs/tags/" + tag, "Wrong tag")
    obj = ref["object"]
    if obj["type"] == "tag":
        require(re.fullmatch("[a-f0-9]{40}", obj["sha"]), "Invalid annotated tag reference")
        annotated = api("/git/tags/" + obj["sha"])
        require(annotated["tag"] == tag and annotated["sha"] == obj["sha"], "Inconsistent annotated tag")
        obj = annotated["object"]
    require(obj["type"] == "commit" and re.fullmatch("[a-f0-9]{40}", obj["sha"]), "Missing tag commit")
    return obj["sha"]


def package_url(tag):
    return "https://github.com/%s/releases/download/%s/%s" % (UPSTREAM, tag, PKG)


def package_identity(release):
    assets = [a for a in release["assets"] if a["name"] == PKG]
    require(len(assets) == 1, "Expected one ClaudeGuard.pkg asset")
    asset = assets[0]
    require(asset.get("state") == "uploaded" and asset.get("browser_download_url") == package_url(release["tag_name"]),
            "Unexpected release asset origin")
    require(type(asset["id"]) is int and asset["id"] > 0 and
            re.fullmatch("sha256:[0-9a-f]{64}", asset.get("digest") or ""), "Missing asset identity or SHA-256")
    return {"asset_id": asset["id"], "sha256": asset["digest"][7:]}


def resolve(pinned, team):
    release = api("/releases/latest")
    tag = release["tag_name"]
    require(release.get("draft") is False and release.get("prerelease") is False and
            type(release["id"]) is int and release["id"] > 0, "Invalid release")
    require(isinstance(tag, str) and tag.startswith("v"), "Unsupported tag")
    ver = tag[1:]
    newer = version(ver) > version(pinned)
    commit = tag_commit(tag)
    data = fetch("https://codeload.github.com/%s/tar.gz/%s" % (UPSTREAM, commit), MAX_FILE)
    info = dict(tag=tag, version=ver, release_id=release["id"], commit=commit, source_sha256=digest(data))
    if newer and team:
        require(re.fullmatch("[A-Z0-9]{10}", team), "Invalid installer Team ID pin")
        info.update(package_identity(release), team=team)
    return info, data


def fingerprint(info):
    return digest(json.dumps(info, sort_keys=True).encode())


def unpack(data, directory, commit):
    # 3.9 has no portable tar extraction filter. Never materialize links or special files.
    root = "ClaudeGuard-" + commit
    remaining = MAX_FILE
    with tempfile.TemporaryFile() as stream:
        stream.write(data)
        stream.seek(0)
        with tarfile.open(fileobj=stream, mode="r:gz") as archive:
            for member in archive:
                parts = member.name.split("/")
                require(parts[0] == root and all(p not in ("", ".", "..") for p in parts), "Invalid source path")
                if member.isdir():
                    continue
                require(member.isfile() and len(parts) > 1, "Unexpected archive member")
                remaining -= member.size
                require(remaining >= 0, "Source is too large")
                destination = directory.joinpath(*parts[1:])
                destination.parent.mkdir(parents=True, exist_ok=True)
                with destination.open("xb") as out:
                    shutil.copyfileobj(archive.extractfile(member), out)


def verify_installer(path, team, ver):
    def run(args):
        return subprocess.run(args, check=True, capture_output=True, text=True, env=dict(os.environ, LC_ALL="C"))
    require(pkgtrust.signed(path, team, run), "Invalid package signature or Gatekeeper assessment")
    # Do not install the package. Reject relabelled old packages and ambiguous bundles.
    expanded = path.parent / "expanded"
    subprocess.run(["/usr/sbin/pkgutil", "--expand", str(path), str(expanded)], check=True, capture_output=True)
    components = list(expanded.rglob("PackageInfo"))
    require(len(components) == 1 and not components[0].is_symlink(), "Expected one signed package component")
    require(version(ET.parse(components[0]).getroot().get("version")) == version(ver), "Wrong signed version")


def prepare(mode, directory, team, expected):
    info, data = resolve(json.loads(PIN.read_text())["version"], team)
    if mode == "discover":
        with open(os.environ["GITHUB_OUTPUT"], "a") as stream:
            print("candidate=" + fingerprint(info), file=stream)
            print("promote=" + ("true" if info.get("team") else "false"), file=stream)
        if not team:
            print("::warning::Installer publisher pin missing. Compatibility only, no mirror or pull request.")
        print("Checked ClaudeGuard %s at %s" % (info["tag"], info["commit"]))
        return
    require(fingerprint(info) == expected, "Release, source, policy or package metadata changed during verification")
    if mode == "source":
        unpack(data, directory / "source", info["commit"])
        return
    require(mode in ("signature", "stage") and team and info.get("team") == team, "No trusted publisher")
    package = fetch(package_url(info["tag"]), MAX_FILE)
    require(digest(package) == info["sha256"], "Package digest mismatch")
    pkg = directory / PKG
    pkg.write_bytes(package)
    if mode == "signature":
        verify_installer(pkg, team, info["version"])
        return
    # The write-capable job never expands a package or extracts a source archive.
    (directory / source_name(info)).write_bytes(data)
    (directory / "candidate.json").write_text(json.dumps(info))


def source_name(info):
    return "ClaudeGuard-%s-source.tar.gz" % info["version"]


def gh(*args, payload=None):
    cmd = ["gh", *args]
    if payload is not None:
        cmd += ["--method", "POST", "--input", "-"]
    return subprocess.run(cmd, check=True, text=True, stdout=subprocess.PIPE,
                          input=json.dumps(payload) if payload is not None else None).stdout


def publish(directory, team, expected):
    require(os.environ.get("GITHUB_REPOSITORY") == REPO and os.environ.get("GITHUB_REF") == "refs/heads/main" and
            os.environ.get("GITHUB_EVENT_NAME") in ("schedule", "workflow_dispatch"), "Publishing disabled here")
    info = json.loads((directory / "candidate.json").read_text())
    require(fingerprint(info) == expected and team and info.get("team") == team, "Unverified candidate")
    ver = info["version"]
    require(version(ver) > version(json.loads(PIN.read_text())["version"]), "Not a forward version")
    source = source_name(info)
    files = {PKG: info["sha256"], source: info["source_sha256"]}
    for name, sha in files.items():
        require(digest((directory / name).read_bytes()) == sha, "Staged files changed")
    mirror = "claudeguard-" + ver
    branch = "upstream/" + mirror
    repo = "repos/" + REPO
    head = os.environ["GITHUB_SHA"]
    require(json.loads(gh("api", repo + "/commits/main"))["sha"] == head, "main advanced, retry on a fresh run")
    def exists(prefix):
        matches = json.loads(gh("api", repo + "/git/matching-refs/" + prefix))
        return any(item["ref"] == "refs/" + prefix for item in matches)

    if exists("heads/" + branch):
        print("Proposal branch exists. No changes made.")
        return
    if not exists("tags/" + mirror):
        gh("release", "create", mirror, *(str(directory / name) for name in files),
           "--repo", REPO, "--prerelease", "--target", head, "--title", "ClaudeGuard " + ver,
           "--notes", "Unmodified GPL-3.0 mirror of https://github.com/%s/tree/%s with source. Package SHA-256 %s"
           % (UPSTREAM, info["commit"], info["sha256"]))
    # An existing tag or asset is never overwritten or accepted by name alone.
    release = json.loads(gh("api", repo + "/releases/tags/" + mirror))
    require(release.get("tag_name") == mirror and release.get("draft") is False and
            len(release["assets"]) == len(files) and
            {a["name"]: a.get("digest") for a in release["assets"]} ==
            {name: "sha256:" + sha for name, sha in files.items()}, "Mirror contents differ")
    base = "https://github.com/%s/releases/download/%s/" % (REPO, mirror)
    pin = dict(kind="pkg", version=ver, url=base + PKG, sha256=info["sha256"], source_url=base + source,
               upstream_tag=info["tag"], upstream_commit=info["commit"], source_sha256=info["source_sha256"],
               installer_team_id=team, verified_at=datetime.date.today().isoformat())
    # Create the branch only after its commit is ready. Never force-update a pre-existing ref.
    tree = json.loads(gh("api", repo + "/git/commits/" + head))["tree"]["sha"]
    change = dict(path=str(PIN), mode="100644", type="blob", content=json.dumps(pin, indent=2) + "\n")
    tree = json.loads(gh("api", repo + "/git/trees", payload=dict(base_tree=tree, tree=[change])))["sha"]
    title = "macos: propose ClaudeGuard " + ver
    commit = json.loads(gh("api", repo + "/git/commits", payload=dict(message=title, tree=tree, parents=[head])))
    gh("api", repo + "/git/refs", payload=dict(ref="refs/heads/" + branch, sha=commit["sha"]))
    gh("pr", "create", "--draft", "--repo", REPO, "--base", "main", "--head", branch, "--title", title,
       "--body", "Review ClaudeGuard %s and its signed package before merging. Source commit %s. SHA-256 %s."
       % (info["tag"], info["commit"], info["sha256"]))


if __name__ == "__main__":
    require(os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted", "Expected GitHub-hosted runner")
    work = Path(os.environ["RUNNER_TEMP"]) / "upstream"
    team_id = os.environ.get("CLAUDEGUARD_INSTALLER_TEAM_ID", "")
    candidate = os.environ.get("CANDIDATE", "")
    if sys.argv[1] == "publish":
        publish(work, team_id, candidate)
    else:
        work.mkdir(mode=0o700)
        prepare(sys.argv[1], work, team_id, candidate)
