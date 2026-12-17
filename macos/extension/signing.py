"""Developer ID build helpers. Never export signing keys or register an extension."""
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import subprocess
import sys
import tempfile

HOST = "com.netguard.flowguard"
PROVIDER = HOST + ".filter"
NETWORK = "com.apple.developer.networking.networkextension"
INSTALL = "com.apple.developer.system-extension.install"
APPLICATION = "com.apple.application-identifier"
TEAM = "com.apple.developer.team-identifier"


class Invalid(Exception):
    pass


def require(condition, why):
    if not condition:
        raise Invalid(why)


def output(*args):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout


def entitlements(team, identifier):
    require(identifier in (HOST, PROVIDER), "Unexpected bundle identifier")
    result = {APPLICATION: team + "." + identifier, TEAM: team, NETWORK: ["content-filter-provider-systemextension"]}
    if identifier == HOST:
        result[INSTALL] = True
    return result


def select_identity(listing, team, selected):
    require(re.fullmatch("[A-Z0-9]{10}", team), "Expected a ten-character Team ID")
    candidates = set()
    for fingerprint, name in re.findall(r'(?m)^\s*\d+\) ([a-fA-F0-9]{40}) "([^"]+)"', listing):
        if name.startswith("Developer ID Application: ") and name.endswith(" (" + team + ")"):
            if not selected or selected.upper() == fingerprint.upper() or selected == name:
                candidates.add(fingerprint.upper())
    require(len(candidates) == 1, "Need one valid Developer ID Application identity for this team")
    return candidates.pop()


def validate_profile(profile, team, identifier, fingerprint, now):
    require(isinstance(profile, dict), "Malformed profile")
    require(isinstance(profile.get("ExpirationDate"), datetime) and profile["ExpirationDate"] > now,
            "Expired or undated profile")
    require(profile.get("TeamIdentifier") == [team], "Team mismatch")
    require(profile.get("ProvisionsAllDevices") is True and not profile.get("ProvisionedDevices"),
            "Need a Developer ID distribution profile")
    require(any(isinstance(cert, bytes) and hashlib.sha1(cert).hexdigest().upper() == fingerprint
                for cert in profile.get("DeveloperCertificates", [])), "Signing identity absent from profile")
    allowed = profile.get("Entitlements")
    require(isinstance(allowed, dict), "Missing profile entitlements")
    for key, value in entitlements(team, identifier).items():
        given = allowed.get(key)
        if isinstance(value, list):
            require(isinstance(given, list) and all(item in given for item in value), "Profile missing " + key)
        else:
            require(type(value) is type(given) and value == given, "Profile mismatch for " + key)


def credentials():
    require(not os.environ.get("GITHUB_ACTIONS"), "Do not sign in public CI")
    listing = output("/usr/bin/security", "find-identity", "-v", "-p", "codesigning").decode()
    require("Developer ID Application: " in listing, "No valid Developer ID Application signing identity in keychain")
    team = os.environ.get("NG_TEAM", "")
    fingerprint = select_identity(listing, team, os.environ.get("NG_IDENTITY", ""))
    profiles = {}
    for identifier, key in ((HOST, "NG_HOST_PROFILE"), (PROVIDER, "NG_FILTER_PROFILE")):
        path = Path(os.environ.get(key, ""))
        require(path.is_absolute() and path.is_file() and 0 < path.stat().st_size <= 4 * 1024**2,
                "Need an absolute profile path in " + key)
        # Decode the very same bytes that go into the bundle.
        blob = path.read_bytes()
        decoded = subprocess.run(["/usr/bin/security", "cms", "-D"], input=blob, capture_output=True, check=True)
        validate_profile(plistlib.loads(decoded.stdout), team, identifier, fingerprint, datetime.utcnow())
        profiles[identifier] = blob
    return team, fingerprint, profiles


def bundles(app):
    return [(PROVIDER, app / "Contents/Library/SystemExtensions" / (PROVIDER + ".systemextension")), (HOST, app)]


def read_signature(bundle):
    actual = plistlib.loads(output("/usr/bin/codesign", "-d", "--entitlements", "-", "--xml", str(bundle)))
    with tempfile.TemporaryDirectory() as directory:
        prefix = str(Path(directory) / "chain")
        output("/usr/bin/codesign", "-d", "--extract-certificates=" + prefix, str(bundle))
        digest = hashlib.sha1(Path(prefix + "0").read_bytes()).hexdigest().upper()
    return actual, digest


def verify(bundle, team, identifier, fingerprint):
    rule = ('anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists '
            'and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and '
            'certificate leaf[subject.OU] = "%s" and identifier "%s"' % (team, identifier))
    output("/usr/bin/codesign", "--verify", "--strict", "-R=" + rule, str(bundle))
    actual, digest = read_signature(bundle)
    require(actual == entitlements(team, identifier), "Signed entitlements differ from required set")
    require(digest == fingerprint, "Unexpected signing certificate")


def build(app, mode):
    signing = mode != "--unsigned"
    team, fingerprint, profiles = credentials() if signing else ("UNSIGNED00", None, {})
    if mode == "--preflight":
        print("Developer ID identity and both profiles match. No signing or upload.")
        return
    if mode == "--notarize":
        require(os.environ.get("NG_NOTARY_PROFILE"), "Missing NG_NOTARY_PROFILE keychain alias")
    for identifier, bundle in bundles(app):
        info = plistlib.loads((bundle / "Contents/Info.plist").read_bytes())
        require(info["CFBundleIdentifier"] == identifier, "Wrong bundle identifier")
        if identifier == PROVIDER:
            require(info["NetworkExtension"]["NEMachServiceName"] == team + "." + PROVIDER, "Mach service mismatch")
        name = "Host" if identifier == HOST else "Provider"
        ent = app.parent / (name + ".entitlements")
        ent.write_bytes(plistlib.dumps(entitlements(team, identifier)))
        if not signing:
            continue
        (bundle / "Contents/embedded.provisionprofile").write_bytes(profiles[identifier])
        output("/usr/bin/codesign", "--force", "--sign", fingerprint, "--options", "runtime",
               "--timestamp", "--entitlements", str(ent), str(bundle))
        verify(bundle, team, identifier, fingerprint)
    if mode != "--notarize":
        return
    # Explicit opt-in only. Send the signed bundle, never the repository or credentials.
    archive = app.parent / "submission.zip"
    output("/usr/bin/ditto", "-c", "-k", "--keepParent", str(app), str(archive))
    result = json.loads(output("/usr/bin/xcrun", "notarytool", "submit", str(archive),
                               "--keychain-profile", os.environ["NG_NOTARY_PROFILE"],
                               "--wait", "--timeout", "30m", "--output-format", "json"))
    require(result.get("status") == "Accepted", "Notarization not accepted. Check notarytool history")
    output("/usr/bin/xcrun", "stapler", "staple", str(app))
    output("/usr/bin/xcrun", "stapler", "validate", str(app))
    for identifier, bundle in bundles(app):
        verify(bundle, team, identifier, fingerprint)
    output("/usr/bin/ditto", "-c", "-k", "--keepParent", str(app), str(app.parent / "FlowGuard-VM.zip"))


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["--preflight"]:
            build(None, "--preflight")
        else:
            require(len(sys.argv) == 3 and sys.argv[1] in ("--unsigned", "--sign", "--notarize"),
                    "Use build.sh")
            app = Path(sys.argv[2])
            require(app.name == "NetGuard FlowGuard.app" and app.parent.name.startswith("flowguard.") and
                    app.resolve().parents[1] == Path(__file__).resolve().parents[2] / "build",
                    "Build folder required")
            build(app, sys.argv[1])
    except Invalid as exc:
        sys.exit(str(exc))
    except subprocess.CalledProcessError as exc:
        sys.exit("Command failed: " + Path(exc.cmd[0]).name + " " + exc.cmd[1] + " (exit %d)" % exc.returncode)
    except (ValueError, OSError, TypeError, KeyError, plistlib.InvalidFileException):
        sys.exit("Cannot validate signing input or build output")
