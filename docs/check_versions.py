"""Verify documentation against the version literals without importing either app."""

import argparse
import ast
from html import escape
from pathlib import Path
import plistlib
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "docs" / "assets"
PLATFORMS = {
    "macos": ("macOS", "macos/netguard/__init__.py", 55, "#b64b20"),
    "windows": ("Windows", "workbench.pyw", 67, "#166482"),
}


def literal(path, key):
    tree = ast.parse((ROOT / path).read_text(encoding="utf-8-sig"))
    values = [ast.literal_eval(n.value) for n in tree.body if isinstance(n, ast.Assign)
              and any(isinstance(t, ast.Name) and t.id == key for t in n.targets)]
    if len(values) != 1:
        raise ValueError(f"Expected one literal {key} in {path}")
    return values[0]


def version(path):
    value = literal(path, "VERSION")
    if not isinstance(value, str) or not re.fullmatch(r"\d+\.\d+\.\d+[-.a-zA-Z0-9]*", value):
        raise ValueError("Invalid version in " + path)
    return value


def badge(label, value, split, color):
    right = max(48, round(14 + len(value) * 6.4))
    width = split + right
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="24" viewBox="0 0 {width} 24" role="img" aria-label="{label} {escape(value)}">
  <title>{label} {escape(value)}</title>
  <clipPath id="round"><rect width="{width}" height="24" rx="5"/></clipPath>
  <g clip-path="url(#round)">
    <path fill="#293849" d="M0 0h{split}v24H0z"/>
    <path fill="{color}" d="M{split} 0h{right}v24H{split}z"/>
  </g>
  <g fill="white" text-anchor="middle" font-family="-apple-system,BlinkMacSystemFont,'Segoe UI',Helvetica,Arial,sans-serif" font-size="12" font-weight="600">
    <text x="{split / 2:g}" y="16.5">{label}</text>
    <text x="{split + right / 2:g}" y="16.5">{escape(value)}</text>
  </g>
</svg>
'''


def check(write_badges):
    errors = []
    for key, (label, source, split, color) in PLATFORMS.items():
        value = version(source)
        asset = ASSETS / (key + ".svg")
        expected = badge(label, value, split, color)
        if write_badges:
            asset.write_text(expected, encoding="utf-8")
        if not asset.is_file() or asset.read_text(encoding="utf-8") != expected:
            errors.append("Regenerate " + asset.name + " with --write-badges")
        for name in ("README.md", "README.en.md"):
            text = (ROOT / name).read_text(encoding="utf-8")
            marker = f'src="docs/assets/{key}.svg" alt="{label} {value}"'
            if text.count(marker) != 1:
                errors.append(f"{name} needs one badge for {label} {value}")
            if f"[`{value}`]" not in text:
                errors.append(f"{name} needs a visible {label} version link for {value}")
            if key == "macos" and f"/releases/tag/v{value}" not in text:
                errors.append(f"{name} needs a release link for v{value}")
        guide = ROOT / ("macos/README.md" if key == "macos" else "docs/WINDOWS.md")
        if value not in guide.read_text(encoding="utf-8").split("## ", 1)[0]:
            errors.append(f"{label} guide header needs {value}")
        if key == "macos":
            info = plistlib.loads((ROOT / "macos/app/Info.plist").read_bytes())
            if info.get("CFBundleShortVersionString") != value.split("-")[0]:
                errors.append(f"macOS app version must match {value}")
            build = literal(source, "BUILD")
            if type(build) is not int or build < 1 or info.get("CFBundleVersion") != str(build):
                errors.append(f"macOS app build must match BUILD = {build}")
            for name, build_label in (
                ("README.md", "构建"), ("README.en.md", "Build"),
                ("macos/README.md", "构建"), ("CHANGELOG.md", "构建"),
            ):
                text = (ROOT / name).read_text(encoding="utf-8")
                first = re.search(rf"{build_label} (\d+)", text)
                if not first or first.group(1) != str(build):
                    errors.append(f"{name} must show macOS build {build} first")
            tags = re.findall(r"^git clone --branch (\S+)", guide.read_text(encoding="utf-8"), re.M)
            if tags != ["v" + value]:
                errors.append(f"macOS source checkout must use tag v{value}")
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        headings = re.findall(rf"^## {label} (\S+)", changelog, re.M)
        if not headings or headings[0] != value:
            errors.append(f"First {label} entry in CHANGELOG.md should be {value}")
        print(f"{label} {value} ({source})")
    for error in errors:
        print(error, file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write-badges", action="store_true",
                        help="regenerate local SVGs before checking the text and links")
    sys.exit(check(parser.parse_args().write_badges))
