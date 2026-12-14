"""Shared manual update state and installer validation."""

from tests.support import env  # noqa: F401

import base64
import hashlib
import io
import json
import ssl
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from decky_vpn_core import updates
from decky_vpn_core.plugin import Plugin


def sample_installer(extra_files=()):
    files = [
        ("decky-vpn/plugin.json", b'{"name":"decky-vpn"}'),
        ("decky-vpn/package.json", b'{"version":"1.10.0"}'),
        ("decky-vpn/main.py", b''),
        ("decky-vpn/dist/index.js", b''),
        *extra_files,
    ]
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w:gz") as tar:
        for name, data in files:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    payload = archive.getvalue()
    digest = hashlib.sha256(payload).hexdigest().encode()
    return (b'#S #!/usr/bin/env bash\n#S VERSION="1.10.0"\n#S PAYLOAD_SHA256="' + digest
            + b'"\n#P ' + base64.b64encode(payload) + b'\n')


class ReleaseTests(unittest.TestCase):
    def test_version_order_and_installer_identity(self):
        asset = {"name": "DeckyVPN-1.10.0.desktop", "state": "uploaded", "digest": f"sha256:{'a' * 64}",
                 "browser_download_url": "https://example.com"}
        metadata = {"tag_name": "v1.10.0", "assets": [asset]}
        release = updates._release_from_metadata("1.9.0", metadata)
        self.assertEqual(release.url, f"{updates.RELEASES}/download/v1.10.0/DeckyVPN-1.10.0.desktop")
        self.assertIsNone(updates._release_from_metadata("1.10.0", metadata))
        self.assertIsNone(updates._release_from_metadata("1.11.0", metadata))
        self.assertIsNone(updates._release_from_metadata("1.9.0", {"tag_name": "v1.10.0-rc.1", "prerelease": True}))
        asset.pop("digest")
        with self.assertRaises(ValueError):
            updates._release_from_metadata("1.9.0", metadata)

    def test_validates_release_and_rejects_paths_outside_the_plugin(self):
        for bad_checksum, bad_path in ((False, False), (True, False), (False, True)):
            with self.subTest(bad_checksum=bad_checksum, bad_path=bad_path):
                desktop = sample_installer([("decky-vpn/../escaped", b"x")] if bad_path else [])
                digest = "a" * 64 if bad_checksum else hashlib.sha256(desktop).hexdigest()
                release = updates.Release("1.10.0", f"{updates.RELEASES}/download/example", digest)
                with tempfile.TemporaryDirectory() as temporary, patch.object(updates, "urlopen", return_value=io.BytesIO(desktop)):
                    stage = Path(temporary)
                    if bad_checksum or bad_path:
                        with self.assertRaises(ValueError):
                            updates._prepare_installer(release, stage)
                        self.assertFalse((stage / "escaped").exists())
                        self.assertFalse((stage / "install.sh").exists())
                    else:
                        updates._prepare_installer(release, stage)
                        self.assertTrue((stage / "install.sh").is_file())

    def test_github_requests_use_system_tls_context(self):
        metadata = {"tag_name": "v1.10.0", "assets": []}
        desktop = sample_installer()
        digest = hashlib.sha256(desktop).hexdigest()
        metadata["assets"].append({"name": "DeckyVPN-1.10.0.desktop", "state": "uploaded",
                                   "digest": f"sha256:{digest}"})
        with tempfile.TemporaryDirectory() as temporary:
            stage = Path(temporary)
            (stage / "package.json").write_text('{"version":"1.3.6"}')
            bundle = stage / "ca-bundle.pem"
            bundle.touch()
            with patch.object(updates, "_PLUGIN_DIR", stage), \
                    patch.object(updates, "SYSTEM_CA_BUNDLES", (stage / "missing.pem", bundle)), \
                    patch.object(ssl, "create_default_context") as context, \
                    patch.object(updates, "urlopen", side_effect=(io.BytesIO(json.dumps(metadata).encode()),
                                                                io.BytesIO(desktop))) as fetch:
                release = updates._latest_release()
                updates._prepare_installer(release, stage)
            self.assertEqual(release.version, "1.10.0")
            self.assertEqual(context.call_count, 2)
            for call in context.call_args_list:
                self.assertEqual(call.kwargs, {"cafile": str(bundle)})
            for call in fetch.call_args_list:
                self.assertIs(call.kwargs["context"], context.return_value)

    def test_pending_update_is_shared_and_cannot_be_queued_twice(self):
        plugin = Plugin()
        release = updates.Release("1.10.0", f"{updates.RELEASES}/download/example", "a" * 64)
        self.assertFalse(env.run(plugin.install_update(release.version))["ok"])
        with tempfile.TemporaryDirectory() as temporary, \
                patch.object(updates, "_STATE_DIR", Path(temporary)), \
                patch.object(updates, "_ensure_state_dirs"), \
                patch.object(updates, "_latest_release", return_value=release), \
                patch.object(updates, "_prepare_installer") as prepare, \
                patch.object(updates, "_queue_installer") as queue:
            self.assertEqual(env.run(plugin.check_updates())["update"]["version"], release.version)
            self.assertFalse(env.run(plugin.install_update("1.11.0"))["ok"])
            self.assertEqual(env.run(plugin.install_update(release.version))["update"]["phase"], "installing")
            self.assertFalse(env.run(plugin.install_update(release.version))["ok"])
            self.assertFalse(env.run(plugin.check_updates())["ok"])
            stage = queue.call_args.args[0]
            prepare.assert_called_once_with(release, stage)
            queue.assert_called_once_with(stage)
            stage.rmdir()
            self.assertTrue(plugin._update_status()["failed"])
