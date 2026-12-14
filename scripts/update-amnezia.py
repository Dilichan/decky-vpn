#!/usr/bin/env python3
"""Select and build updates for the bundled AmneziaWG components."""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
COMPONENTS = {"amneziawg-go": "amneziawg-go", "amneziawg-tools": "awg"}
TAG = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
OBJECT_ID = re.compile(r"[0-9a-f]{40}")


def run(*args, cwd=ROOT, capture=False, env=None):
    result = subprocess.run(args, cwd=cwd, check=True, text=True, env=env,
                            stdout=subprocess.PIPE if capture else None)
    return result.stdout.strip() if capture else None


def upstream(component):
    return f"https://github.com/amnezia-vpn/{component}"


def version(value):
    match = TAG.fullmatch(value)
    if not match:
        raise ValueError(f"Expected a stable version tag, got {value!r}")
    return tuple(map(int, match.groups()))


def binary_version(binary, component):
    first_line = run(binary, "--version", capture=True).splitlines()[0].split()
    if first_line[0] != component:
        raise ValueError(f"Unexpected version output from {binary}")
    version(first_line[1])
    return first_line[1]


def latest_tag(component, installed):
    refs = run("git", "ls-remote", "--tags", "--refs", upstream(component), capture=True)
    candidates = {}
    for line in refs.splitlines():
        object_id, ref = line.split()
        tag = ref.removeprefix("refs/tags/")
        if TAG.fullmatch(tag) and OBJECT_ID.fullmatch(object_id):
            candidates[tag] = object_id
    if not candidates:
        raise ValueError(f"No stable tags found for {component}")
    tag = max(candidates, key=version)
    if version(tag) > version(installed):
        return {"tag": tag, "object": candidates[tag]}
    return None


def check():
    updates = {}
    for component, binary in COMPONENTS.items():
        installed = binary_version(ROOT / "bin" / binary, component)
        update = latest_tag(component, installed)
        if update:
            updates[component] = update
    return updates


def build(component, update, work):
    tag = update["tag"]
    object_id = update["object"]
    version(tag)
    if not OBJECT_ID.fullmatch(object_id):
        raise ValueError(f"Invalid Git object ID for {component}")

    source = work / component
    source.mkdir()
    run("git", "init", "-q", cwd=source)
    run("git", "fetch", "-q", "--depth=1", upstream(component), f"refs/tags/{tag}", cwd=source)
    if run("git", "rev-parse", "FETCH_HEAD", cwd=source, capture=True) != object_id:
        raise ValueError(f"{component} tag {tag} moved after the update check")
    run("git", "checkout", "-q", "--detach", "FETCH_HEAD", cwd=source)

    if component == "amneziawg-go":
        # Upstream's Makefile generates version.go from git describe.
        (source / "version.go").write_text(f'package main\n\nconst Version = "{tag}"\n')
        binary = source / "amneziawg-go"
        env = {**os.environ, "CGO_ENABLED": "0", "GOOS": "linux", "GOARCH": "amd64", "GOAMD64": "v1"}
        run("go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-ldflags=-s -w", "-o", binary, ".",
            cwd=source, env=env)
        files = {binary.name: binary}
    else:
        src = source / "src"
        run("make", f"WIREGUARD_TOOLS_VERSION={tag[1:]}", cwd=src)
        files = {"awg": src / "wg", "awg-quick": src / "wg-quick" / "linux.bash"}

    installed = binary_version(files[COMPONENTS[component]], component)
    if installed != tag:
        raise ValueError(f"Built {component} {installed}, expected {tag}")
    return files


def apply(updates, notes):
    if not updates or updates.keys() - COMPONENTS.keys():
        raise ValueError("Expected an update plan for the bundled AmneziaWG components")

    package = ROOT / "package.json"
    manifest = json.loads(package.read_text())
    major, minor, patch = version(f'v{manifest["version"]}')
    manifest["version"] = f"{major}.{minor}.{patch + 1}"

    with tempfile.TemporaryDirectory(prefix="deckyvpn-amnezia-") as tmp:
        work = Path(tmp)
        files = {}
        changes = []
        for component, update in updates.items():
            old = binary_version(ROOT / "bin" / COMPONENTS[component], component)
            tag = update["tag"]
            if version(tag) <= version(old):
                raise ValueError(f"{component} is already at {old} or newer")
            files.update(build(component, update, work))
            changes.append(f"- [{component} {tag}]({upstream(component)}/tree/{update['object']}) "
                           f"(было {old})\n")
        for name, source in files.items():
            destination = ROOT / "bin" / name
            shutil.copyfile(source, destination)
            destination.chmod(0o755)

    package.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n")
    notes.write_text("Обновлены компоненты AmneziaWG для Steam Deck.\n\n" + "".join(changes))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", type=Path, help="build the components in a JSON plan produced by this script")
    parser.add_argument("--notes", type=Path, help="path for the generated release notes")
    args = parser.parse_args()
    if args.apply and args.notes:
        apply(json.loads(args.apply.read_text()), args.notes)
    elif not args.apply and not args.notes:
        print(json.dumps(check()))
    else:
        parser.error("--apply and --notes must be used together")
