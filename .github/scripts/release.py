#!/usr/bin/env python3
"""Plan a workspace release and optionally tag the commit at the tip of the chosen remote's main branch."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tomllib
from dataclasses import dataclass
from functools import total_ordering
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
NUMBER = r"(?:0|[1-9][0-9]*)"
IDENTIFIER = rf"(?:{NUMBER}|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
SEMVER_PATTERN = re.compile(rf"({NUMBER})\.({NUMBER})\.({NUMBER})(?:-({IDENTIFIER}(?:\.{IDENTIFIER})*))?")


class ReleaseError(Exception):
    """The release cannot proceed."""


@total_ordering
@dataclass(frozen=True)
class Version:
    """A semantic version with an optional pre-release, such as 0.2.0-beta.1. Build metadata is not accepted."""

    major: int
    minor: int
    patch: int
    pre: tuple[str, ...] = ()

    @classmethod
    def parse(cls, value: str) -> "Version":
        match = SEMVER_PATTERN.fullmatch(value)
        if match is None:
            raise ReleaseError(
                f"'{value}' is not a semantic version; expected MAJOR.MINOR.PATCH or MAJOR.MINOR.PATCH-PRE"
            )
        major, minor, patch, pre = match.groups()
        return cls(int(major), int(minor), int(patch), tuple(pre.split(".")) if pre else ())

    @property
    def core(self) -> tuple[int, int, int]:
        return (self.major, self.minor, self.patch)

    def precedence(self) -> tuple:
        """Order by semantic versioning's precedence rules: a pre-release sorts below its release, numeric
        identifiers sort numerically and below alphanumeric ones, and a longer list of equal leading identifiers
        sorts higher."""
        if not self.pre:
            return (self.core, (1,))
        identifiers = tuple((0, int(part), "") if part.isdigit() else (1, 0, part) for part in self.pre)
        return (self.core, (0, identifiers))

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Version):
            return NotImplemented
        return self.precedence() < other.precedence()

    def __str__(self) -> str:
        core = f"{self.major}.{self.minor}.{self.patch}"
        return f"{core}-{'.'.join(self.pre)}" if self.pre else core


def run(*command: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        cwd=ROOT,
        check=check,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def run_git(*arguments: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    """Include Git's diagnostic when a release command fails."""
    try:
        return run("git", *arguments, check=check)
    except subprocess.CalledProcessError as error:
        details = error.stderr.strip() or error.stdout.strip()
        command = "git " + " ".join(arguments)
        message = f"{command} failed"
        if details:
            message += f":\n{details}"
        raise ReleaseError(message) from error


def load_toml(path: Path) -> dict:
    with path.open("rb") as manifest:
        return tomllib.load(manifest)


def workspace_version() -> Version:
    manifest = load_toml(ROOT / "Cargo.toml")
    try:
        value = manifest["workspace"]["package"]["version"]
    except KeyError as error:
        raise ReleaseError("Cargo.toml has no workspace.package.version") from error
    if not isinstance(value, str):
        raise ReleaseError("workspace.package.version must be a string")
    return Version.parse(value)


def validate_workspace(version: Version) -> None:
    """Resolve the locked dependencies and check that all members inherit the workspace release metadata."""
    try:
        metadata_result = run(
            "cargo",
            "metadata",
            "--format-version",
            "1",
            "--locked",
        )
    except subprocess.CalledProcessError as error:
        details = error.stderr.strip() or error.stdout.strip()
        raise ReleaseError(f"cargo metadata failed:\n{details}") from error

    metadata = json.loads(metadata_result.stdout)
    members = set(metadata["workspace_members"])
    errors: list[str] = []

    for package in metadata["packages"]:
        if package["id"] not in members:
            continue

        manifest_path = Path(package["manifest_path"])
        package_manifest = load_toml(manifest_path)
        package_table = package_manifest.get("package", {})
        relative_path = manifest_path.relative_to(ROOT)

        for field in ("version", "repository", "license", "publish"):
            if package_table.get(field) != {"workspace": True}:
                errors.append(
                    f"{relative_path}: package.{field} must inherit from the workspace"
                )
        if package["version"] != str(version):
            errors.append(
                f"{relative_path}: effective version {package['version']} does not match {version}"
            )
        # Cargo represents an unpublished package with an empty list of allowed registries.
        if package["publish"] != []:
            errors.append(
                f"{relative_path}: effective publish {package['publish']} must be false; "
                "shimvm is not published on crates.io"
            )

    if errors:
        raise ReleaseError("workspace package metadata is not synchronized:\n- " + "\n- ".join(errors))


def classify_bump(previous: Version, current: Version) -> str:
    """Classify the step from the stable release `previous` to `current` by their core versions, which must take a
    canonical major, minor or patch step. A pre-release of `current` does not change the step."""
    if current.core <= previous.core:
        raise ReleaseError(f"version {current} must be greater than released version {previous}")
    if current.major > previous.major and current.minor == 0 and current.patch == 0:
        return "major"
    if (
        current.major == previous.major
        and current.minor > previous.minor
        and current.patch == 0
    ):
        return "minor"
    if (
        current.major == previous.major
        and current.minor == previous.minor
        and current.patch > previous.patch
    ):
        return "patch"
    raise ReleaseError(
        f"version {previous} -> {current} is not a canonical major, minor, or patch bump"
    )


def compatibility_release_type(previous: Version, current: Version, bump: str) -> str:
    """Classify the bump for API checks using Cargo's compatibility rules for pre-1.0 versions."""
    if previous.major == 0:
        if previous.minor == 0 and current.patch != previous.patch:
            return "major"
        if current.major != previous.major or current.minor != previous.minor:
            return "major"
    return bump


def release_tags() -> list[tuple[Version, str]]:
    tags: list[tuple[Version, str]] = []
    for tag in run("git", "tag", "--list", "v*").stdout.splitlines():
        try:
            version = Version.parse(tag.removeprefix("v"))
        except ReleaseError:
            continue
        tags.append((version, tag))
    return sorted(tags)


def assert_tag_is_ancestor(tag: str) -> None:
    result = run("git", "merge-base", "--is-ancestor", tag, "HEAD", check=False)
    if result.returncode != 0:
        raise ReleaseError(f"latest release tag {tag} is not an ancestor of HEAD")


def plan_release() -> dict[str, str]:
    current = workspace_version()
    validate_workspace(current)
    tags = release_tags()
    current_tag = f"v{current}"

    if not tags:
        return {
            "should_release": "true",
            "version": str(current),
            "tag": current_tag,
            "previous_tag": "",
            "bump": "initial",
            "release_type": "major",
        }

    latest_version, latest_tag = tags[-1]
    assert_tag_is_ancestor(latest_tag)

    matching_tag = next((tag for version, tag in tags if version == current), None)
    if matching_tag is not None:
        assert_tag_is_ancestor(matching_tag)
        if latest_version > current:
            raise ReleaseError(
                f"workspace version {current} is older than latest release {latest_version}"
            )
        return {
            "should_release": "false",
            "version": str(current),
            "tag": matching_tag,
            "previous_tag": latest_tag,
            "bump": "none",
            "release_type": "major",
        }

    if current <= latest_version:
        raise ReleaseError(f"version {current} must be greater than released version {latest_version}")
    plan = {"should_release": "true", "version": str(current), "tag": current_tag}
    # A pre-release promises no compatibility, so the API check allows any change to or from one. A stable release
    # is checked against the latest stable release, whatever pre-releases came between.
    if current.pre and latest_version.pre and current.core == latest_version.core:
        return plan | {"previous_tag": latest_tag, "bump": "prerelease", "release_type": "major"}
    stable = [(version, tag) for version, tag in tags if not version.pre]
    if not stable:
        return plan | {"previous_tag": "", "bump": "initial", "release_type": "major"}
    stable_version, stable_tag = stable[-1]
    bump = classify_bump(stable_version, current)
    release_type = "major" if current.pre else compatibility_release_type(stable_version, current, bump)
    return plan | {"previous_tag": stable_tag, "bump": bump, "release_type": release_type}


def prepare_local_tag(remote: str = "origin") -> dict[str, str]:
    """Require a clean main branch at the remote's commit and a version ready to tag."""
    if run_git("status", "--porcelain").stdout:
        raise ReleaseError("the worktree must be clean before creating a release tag")

    branch = run_git(
        "symbolic-ref", "--quiet", "--short", "HEAD", check=False
    ).stdout.strip()
    if branch != "main":
        source = branch or "detached HEAD"
        raise ReleaseError(f"release tags must be created from main, not {source}")

    run_git("fetch", "--tags", remote)

    head = run_git("rev-parse", "HEAD").stdout.strip()
    remote_main = run_git("rev-parse", f"refs/remotes/{remote}/main").stdout.strip()
    if head != remote_main:
        raise ReleaseError(
            f"local main must exactly match {remote}/main; update it with "
            f"`git pull --ff-only {remote} main`"
        )

    plan = plan_release()
    if plan["should_release"] != "true":
        raise ReleaseError(
            f"version {plan['version']} is already tagged as {plan['tag']}"
        )
    return plan


def create_and_push_tag(plan: dict[str, str], remote: str = "origin") -> None:
    """Push a signed, annotated release tag. If the push fails, try to remove the local tag."""
    tag = plan["tag"]
    tag_created = False
    try:
        run_git("tag", "--sign", tag, "--message", f"Release {tag}")
        tag_created = True
        run_git("push", remote, f"refs/tags/{tag}")
    except ReleaseError:
        if tag_created:
            run("git", "tag", "--delete", tag, check=False)
        raise


def write_github_output(path: Path, plan: dict[str, str]) -> None:
    with path.open("a", encoding="utf-8") as output:
        for key, value in plan.items():
            output.write(f"{key}={value}\n")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--github-output",
        type=Path,
        help="append the release plan to this GitHub Actions output file",
    )
    parser.add_argument(
        "--push-tag",
        action="store_true",
        help="validate, create, and push the version tag from a clean main checkout",
    )
    parser.add_argument(
        "--remote",
        default="origin",
        help="the remote whose main is tagged and that receives the tag (default: origin)",
    )
    args = parser.parse_args()

    if args.push_tag and args.github_output is not None:
        parser.error("--push-tag and --github-output cannot be used together")

    try:
        plan = prepare_local_tag(args.remote) if args.push_tag else plan_release()
        print(json.dumps(plan, indent=2))
        if args.push_tag:
            create_and_push_tag(plan, args.remote)
    except (ReleaseError, OSError, json.JSONDecodeError) as error:
        print(f"release validation failed: {error}", file=sys.stderr)
        return 1

    if args.github_output is not None:
        write_github_output(args.github_output, plan)
    if args.push_tag:
        print(f"Created and pushed signed tag {plan['tag']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
