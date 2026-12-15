#!/usr/bin/env python3

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


SCRIPT = Path(__file__).with_name("release.py")
SPEC = importlib.util.spec_from_file_location("release", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
release = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = release
SPEC.loader.exec_module(release)


class VersionTests(unittest.TestCase):
    def test_accepts_semver_and_prints_it_back(self) -> None:
        # Cargo metadata and the tag name are compared with the printed version.
        for value in ("12.34.56", "0.2.0-beta.1", "1.0.0-rc.1", "1.0.0-x-y.0.7a", "1.0.0-0.3.7"):
            with self.subTest(value=value):
                self.assertEqual(str(release.Version.parse(value)), value)

    def test_rejects_malformed_versions(self) -> None:
        for value in (
            "1.2",
            "01.2.3",
            "1.2.3-",
            "1.2.3-beta..1",
            "1.2.3-beta.01",
            "1.2.3-beta_1",
            "1.2.3-\u0661",
            "\uff11.2.3",
            "1.2.3+build.1",
            "1.2.3-beta.1+build.1",
        ):
            with self.subTest(value=value), self.assertRaises(release.ReleaseError):
                release.Version.parse(value)

    def test_orders_by_semver_precedence(self) -> None:
        # The example from semantic versioning 2.0.0, section 11, with a numeric pair that sorts differently as text.
        ordered = [
            "0.9.9",
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.beta",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0",
            "1.0.1-alpha",
        ]
        versions = [release.Version.parse(value) for value in ordered]
        self.assertEqual(sorted(reversed(versions)), versions)
        for lower, higher in zip(versions, versions[1:]):
            with self.subTest(lower=str(lower), higher=str(higher)):
                self.assertTrue(lower < higher and higher > lower and lower <= higher and higher >= lower)
                self.assertNotEqual(lower, higher)

    def test_classifies_canonical_bumps(self) -> None:
        cases = {
            ("1.2.3", "1.2.4"): "patch",
            ("1.2.3", "1.3.0"): "minor",
            ("1.2.3", "2.0.0"): "major",
            ("0.1.9", "0.2.0"): "minor",
            ("0.1.2", "0.2.0-beta.1"): "minor",
            ("1.2.3", "2.0.0-rc.1"): "major",
        }
        for (old, new), expected in cases.items():
            with self.subTest(old=old, new=new):
                self.assertEqual(
                    release.classify_bump(
                        release.Version.parse(old), release.Version.parse(new)
                    ),
                    expected,
                )

    def test_rejects_noncanonical_bumps(self) -> None:
        for old, new in (
            ("1.2.3", "1.2.3"),
            ("1.2.3", "1.3.1"),
            ("1.2.3", "2.1.0"),
            ("1.2.3", "1.2.3-rc.1"),
            ("1.2.3", "1.2.2-rc.1"),
            ("0.1.2", "0.2.1-beta.1"),
        ):
            with self.subTest(old=old, new=new), self.assertRaises(release.ReleaseError):
                release.classify_bump(release.Version.parse(old), release.Version.parse(new))

    def test_pre_one_compatibility_boundaries_are_breaking(self) -> None:
        cases = {
            ("0.1.1", "0.1.2"): "patch",
            ("0.1.1", "0.2.0"): "major",
            ("0.0.1", "0.0.2"): "major",
            ("1.1.0", "1.2.0"): "minor",
        }
        for (old, new), expected in cases.items():
            with self.subTest(old=old, new=new):
                previous = release.Version.parse(old)
                current = release.Version.parse(new)
                bump = release.classify_bump(previous, current)
                self.assertEqual(
                    release.compatibility_release_type(previous, current, bump), expected
                )


class WorkspaceValidationTests(unittest.TestCase):
    def test_accepts_inherited_workspace_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = root / "crates" / "example" / "Cargo.toml"
            manifest.parent.mkdir(parents=True)
            manifest.write_text(
                """\
[package]
name = "example"
version.workspace = true
repository.workspace = true
license.workspace = true
publish.workspace = true
""",
                encoding="utf-8",
            )
            metadata = {
                "workspace_members": ["example-id"],
                "packages": [
                    {
                        "id": "example-id",
                        "manifest_path": str(manifest),
                        "version": "0.1.0",
                        "publish": [],
                    }
                ],
            }
            result = subprocess.CompletedProcess(
                args=[], returncode=0, stdout=json.dumps(metadata), stderr=""
            )

            with (
                mock.patch.object(release, "ROOT", root),
                mock.patch.object(release, "run", return_value=result) as run,
            ):
                release.validate_workspace(release.Version.parse("0.1.0"))

            run.assert_called_once_with(
                "cargo",
                "metadata",
                "--format-version",
                "1",
                "--locked",
            )

    def test_rejects_package_metadata_that_is_not_inherited(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = root / "crates" / "example" / "Cargo.toml"
            manifest.parent.mkdir(parents=True)
            manifest.write_text(
                """\
[package]
name = "example"
version.workspace = true
repository.workspace = true
license.workspace = true
publish = false
""",
                encoding="utf-8",
            )
            metadata = {
                "workspace_members": ["example-id"],
                "packages": [
                    {
                        "id": "example-id",
                        "manifest_path": str(manifest),
                        "version": "0.1.0",
                        "publish": [],
                    }
                ],
            }
            result = subprocess.CompletedProcess(
                args=[], returncode=0, stdout=json.dumps(metadata), stderr=""
            )

            with (
                mock.patch.object(release, "ROOT", root),
                mock.patch.object(release, "run", return_value=result),
                self.assertRaisesRegex(release.ReleaseError, "package.publish"),
            ):
                release.validate_workspace(release.Version.parse("0.1.0"))


class GitReleaseTests(unittest.TestCase):
    def test_release_tags_returns_version_tags_in_precedence_order(self) -> None:
        result = subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout="v2.0.0\nv0.2.0\nv1.0.0-rc.1\nv1.0.0-beta.11\nv1.0.0-beta.2\nnot-a-release\nv1.0.0+build\n",
            stderr="",
        )
        with mock.patch.object(release, "run", return_value=result):
            self.assertEqual(
                [tag for _, tag in release.release_tags()],
                ["v0.2.0", "v1.0.0-beta.2", "v1.0.0-beta.11", "v1.0.0-rc.1", "v2.0.0"],
            )

    def test_ancestor_check_rejects_unrelated_tag(self) -> None:
        result = subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="")
        with (
            mock.patch.object(release, "run", return_value=result) as run,
            self.assertRaisesRegex(release.ReleaseError, "not an ancestor"),
        ):
            release.assert_tag_is_ancestor("v1.2.3")
        run.assert_called_once_with(
            "git", "merge-base", "--is-ancestor", "v1.2.3", "HEAD", check=False
        )

    def test_plan_bootstraps_when_no_tags_exist(self) -> None:
        current = release.Version.parse("0.1.0")
        with (
            mock.patch.object(release, "workspace_version", return_value=current),
            mock.patch.object(release, "validate_workspace") as validate,
            mock.patch.object(release, "release_tags", return_value=[]),
        ):
            plan = release.plan_release()

        validate.assert_called_once_with(current)
        self.assertEqual(plan["should_release"], "true")
        self.assertEqual(plan["tag"], "v0.1.0")
        self.assertEqual(plan["bump"], "initial")

    def test_plan_skips_an_already_released_version(self) -> None:
        current = release.Version.parse("0.1.0")
        with (
            mock.patch.object(release, "workspace_version", return_value=current),
            mock.patch.object(release, "validate_workspace"),
            mock.patch.object(release, "release_tags", return_value=[(current, "v0.1.0")]),
            mock.patch.object(release, "assert_tag_is_ancestor") as ancestor,
        ):
            plan = release.plan_release()

        ancestor.assert_has_calls([mock.call("v0.1.0"), mock.call("v0.1.0")])
        self.assertEqual(plan["should_release"], "false")
        self.assertEqual(plan["tag"], "v0.1.0")

    def test_plan_classifies_the_next_release(self) -> None:
        previous = release.Version.parse("0.1.0")
        current = release.Version.parse("0.1.1")
        with (
            mock.patch.object(release, "workspace_version", return_value=current),
            mock.patch.object(release, "validate_workspace"),
            mock.patch.object(
                release, "release_tags", return_value=[(previous, "v0.1.0")]
            ),
            mock.patch.object(release, "assert_tag_is_ancestor"),
        ):
            plan = release.plan_release()

        self.assertEqual(plan["should_release"], "true")
        self.assertEqual(plan["previous_tag"], "v0.1.0")
        self.assertEqual(plan["bump"], "patch")
        self.assertEqual(plan["release_type"], "patch")

    def test_plan_skips_an_already_released_prerelease(self) -> None:
        stable = release.Version.parse("0.1.2")
        current = release.Version.parse("0.2.0-beta.1")
        with (
            mock.patch.object(release, "workspace_version", return_value=current),
            mock.patch.object(release, "validate_workspace"),
            mock.patch.object(
                release,
                "release_tags",
                return_value=[(stable, "v0.1.2"), (current, "v0.2.0-beta.1")],
            ),
            mock.patch.object(release, "assert_tag_is_ancestor"),
        ):
            plan = release.plan_release()

        self.assertEqual(plan["should_release"], "false")
        self.assertEqual(plan["tag"], "v0.2.0-beta.1")

    @staticmethod
    def plan(current: str, *tags: str) -> dict[str, str]:
        """Plan `current` against the given release tags, which must already be ancestors of HEAD."""
        versions = sorted((release.Version.parse(tag.removeprefix("v")), tag) for tag in tags)
        with (
            mock.patch.object(release, "workspace_version", return_value=release.Version.parse(current)),
            mock.patch.object(release, "validate_workspace"),
            mock.patch.object(release, "release_tags", return_value=versions),
            mock.patch.object(release, "assert_tag_is_ancestor"),
        ):
            return release.plan_release()

    def test_plan_starts_a_prerelease_from_the_latest_release(self) -> None:
        plan = self.plan("0.2.0-beta.1", "v0.1.0", "v0.1.1", "v0.1.2")
        self.assertEqual(plan["should_release"], "true")
        self.assertEqual(plan["tag"], "v0.2.0-beta.1")
        self.assertEqual(
            (plan["previous_tag"], plan["bump"], plan["release_type"]), ("v0.1.2", "minor", "major")
        )

    def test_plan_steps_between_prereleases_of_one_version(self) -> None:
        plan = self.plan("0.2.0-rc.1", "v0.1.2", "v0.2.0-beta.1")
        self.assertEqual(
            (plan["previous_tag"], plan["bump"], plan["release_type"]),
            ("v0.2.0-beta.1", "prerelease", "major"),
        )

    def test_plan_checks_a_release_against_the_latest_release_before_its_prereleases(self) -> None:
        cases = {
            ("1.1.0", "v1.0.0", "v1.1.0-beta.1", "v1.1.0-rc.1"): ("v1.0.0", "minor", "minor"),
            ("1.0.1", "v1.0.0", "v1.0.1-rc.1"): ("v1.0.0", "patch", "patch"),
            ("0.2.0", "v0.1.2", "v0.2.0-beta.1"): ("v0.1.2", "minor", "major"),
        }
        for (current, *tags), expected in cases.items():
            with self.subTest(current=current, tags=tags):
                plan = self.plan(current, *tags)
                self.assertEqual((plan["previous_tag"], plan["bump"], plan["release_type"]), expected)

    def test_plan_measures_a_new_version_from_the_latest_release(self) -> None:
        plan = self.plan("0.3.0-beta.1", "v0.1.2", "v0.2.0-beta.1")
        self.assertEqual(
            (plan["previous_tag"], plan["bump"], plan["release_type"]), ("v0.1.2", "minor", "major")
        )
        for current in ("0.2.1", "0.2.1-rc.1"):
            with (
                self.subTest(current=current),
                self.assertRaisesRegex(release.ReleaseError, "not a canonical"),
            ):
                self.plan(current, "v0.1.2", "v0.2.0-beta.1")

    def test_plan_rejects_a_version_below_the_latest_prerelease(self) -> None:
        with self.assertRaisesRegex(release.ReleaseError, "must be greater"):
            self.plan("0.2.0-beta.5", "v0.1.2", "v0.2.0-rc.1")

    def test_plan_without_a_release_starts_from_nothing(self) -> None:
        plan = self.plan("1.0.0", "v1.0.0-rc.1")
        self.assertEqual((plan["previous_tag"], plan["bump"], plan["release_type"]), ("", "initial", "major"))

    def test_plan_rejects_a_version_older_than_latest_tag(self) -> None:
        current = release.Version.parse("0.1.0")
        latest = release.Version.parse("0.2.0")
        with (
            mock.patch.object(release, "workspace_version", return_value=current),
            mock.patch.object(release, "validate_workspace"),
            mock.patch.object(
                release,
                "release_tags",
                return_value=[(current, "v0.1.0"), (latest, "v0.2.0")],
            ),
            mock.patch.object(release, "assert_tag_is_ancestor"),
            self.assertRaisesRegex(release.ReleaseError, "older than latest release"),
        ):
            release.plan_release()


class LocalTagTests(unittest.TestCase):
    @staticmethod
    def result(stdout: str = "", returncode: int = 0) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            args=[], returncode=returncode, stdout=stdout, stderr=""
        )

    def test_prepare_local_tag_requires_clean_main_at_origin_main(self) -> None:
        plan = {"should_release": "true", "version": "0.2.0", "tag": "v0.2.0"}
        with (
            mock.patch.object(
                release,
                "run",
                side_effect=[
                    self.result(),
                    self.result("main\n"),
                    self.result(),
                    self.result("abc123\n"),
                    self.result("abc123\n"),
                ],
            ) as run,
            mock.patch.object(release, "plan_release", return_value=plan),
        ):
            self.assertEqual(release.prepare_local_tag(), plan)

        self.assertEqual(
            run.call_args_list,
            [
                mock.call("git", "status", "--porcelain", check=True),
                mock.call(
                    "git", "symbolic-ref", "--quiet", "--short", "HEAD", check=False
                ),
                mock.call("git", "fetch", "--tags", "origin", check=True),
                mock.call("git", "rev-parse", "HEAD", check=True),
                mock.call(
                    "git", "rev-parse", "refs/remotes/origin/main", check=True
                ),
            ],
        )

    def test_prepare_local_tag_uses_the_given_remote(self) -> None:
        plan = {"should_release": "true", "version": "0.2.0", "tag": "v0.2.0"}
        with (
            mock.patch.object(
                release,
                "run",
                side_effect=[
                    self.result(),
                    self.result("main\n"),
                    self.result(),
                    self.result("abc123\n"),
                    self.result("abc123\n"),
                ],
            ) as run,
            mock.patch.object(release, "plan_release", return_value=plan),
        ):
            self.assertEqual(release.prepare_local_tag("public"), plan)

        self.assertIn(mock.call("git", "fetch", "--tags", "public", check=True), run.call_args_list)
        self.assertIn(
            mock.call("git", "rev-parse", "refs/remotes/public/main", check=True),
            run.call_args_list,
        )

    def test_create_and_push_tag_pushes_to_the_given_remote(self) -> None:
        with mock.patch.object(release, "run", return_value=self.result()) as run:
            release.create_and_push_tag(
                {"should_release": "true", "version": "0.2.0", "tag": "v0.2.0"}, "public"
            )

        self.assertEqual(
            run.call_args_list[-1],
            mock.call("git", "push", "public", "refs/tags/v0.2.0", check=True),
        )

    def test_prepare_local_tag_rejects_a_dirty_worktree(self) -> None:
        with (
            mock.patch.object(
                release, "run", return_value=self.result(" M Cargo.toml\n")
            ),
            self.assertRaisesRegex(release.ReleaseError, "worktree must be clean"),
        ):
            release.prepare_local_tag()

    def test_prepare_local_tag_rejects_detached_head(self) -> None:
        with (
            mock.patch.object(
                release,
                "run",
                side_effect=[self.result(), self.result(returncode=1)],
            ),
            self.assertRaisesRegex(release.ReleaseError, "detached HEAD"),
        ):
            release.prepare_local_tag()

    def test_prepare_local_tag_rejects_an_outdated_main(self) -> None:
        with (
            mock.patch.object(
                release,
                "run",
                side_effect=[
                    self.result(),
                    self.result("main\n"),
                    self.result(),
                    self.result("local\n"),
                    self.result("remote\n"),
                ],
            ),
            self.assertRaisesRegex(release.ReleaseError, "exactly match origin/main"),
        ):
            release.prepare_local_tag()

    def test_create_and_push_tag_creates_a_signed_tag(self) -> None:
        with mock.patch.object(release, "run", return_value=self.result()) as run:
            release.create_and_push_tag(
                {"should_release": "true", "version": "0.2.0", "tag": "v0.2.0"}
            )

        self.assertEqual(
            run.call_args_list,
            [
                mock.call(
                    "git",
                    "tag",
                    "--sign",
                    "v0.2.0",
                    "--message",
                    "Release v0.2.0",
                    check=True,
                ),
                mock.call(
                    "git", "push", "origin", "refs/tags/v0.2.0", check=True
                ),
            ],
        )

    def test_create_and_push_tag_removes_local_tag_when_push_fails(self) -> None:
        failure = subprocess.CalledProcessError(
            returncode=128,
            cmd=["git", "push"],
            stderr="push rejected",
        )
        with (
            mock.patch.object(
                release,
                "run",
                side_effect=[self.result(), failure, self.result()],
            ) as run,
            self.assertRaisesRegex(release.ReleaseError, "push rejected"),
        ):
            release.create_and_push_tag(
                {"should_release": "true", "version": "0.2.0", "tag": "v0.2.0"}
            )

        self.assertEqual(
            run.call_args_list[-1],
            mock.call("git", "tag", "--delete", "v0.2.0", check=False),
        )


if __name__ == "__main__":
    unittest.main()
