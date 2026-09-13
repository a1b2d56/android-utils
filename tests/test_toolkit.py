import os
import sys
import unittest
import tempfile
from pathlib import Path

# Add project root to sys.path
sys.path.insert(0, str(Path(__file__).parent.parent.resolve()))

import UnpackImage
import BuildImage
import fix_context


class TestToolkit(unittest.TestCase):

    def test_is_erofs_detection(self):
        """Verify EROFS magic byte detection at offset 1024."""
        with tempfile.NamedTemporaryFile(delete=False) as tf:
            tf.write(b"\x00" * 1024)
            tf.write(b"\xE2\xE1\xF5\xE0")  # EROFS magic
            tf.write(b"\x00" * 512)
            temp_path = Path(tf.name)

        try:
            self.assertTrue(UnpackImage.is_erofs_image(temp_path))

            # Non-EROFS test
            with tempfile.NamedTemporaryFile(delete=False) as tf2:
                tf2.write(b"\x00" * 2048)
                non_erofs_path = Path(tf2.name)

            self.assertFalse(UnpackImage.is_erofs_image(non_erofs_path))
            non_erofs_path.unlink()
        finally:
            temp_path.unlink()

    def test_fix_logd_caps(self):
        """Ensure oversized logd capabilities are sanitized properly."""
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", delete=False) as tf:
            tf.write("system/bin/logd 0 1036 0755 capabilities=0x4000040000040\n")
            temp_path = Path(tf.name)

        try:
            UnpackImage.fix_logd_caps(temp_path)
            content = temp_path.read_text(encoding="utf-8")
            self.assertIn("0x440000040", content)
            self.assertNotIn("0x4000040000040", content)
        finally:
            temp_path.unlink()

    def test_parse_avb_info(self):
        """Verify parsing AVB metadata output from avbtool."""
        sample_avb = """
Minimum libavb version:   1.0
Header Block:             256 bytes
Authentication Block:     576 bytes
Auxiliary Block:          3136 bytes
Algorithm:                SHA256_RSA4096
Hash Algorithm:           sha256
Partition Name:           my_product
Salt:                     d4b8e3a2f1c09876543210abcdef9876
Prop: com.android.build.my_product.fingerprint -> 'OnePlus/PJD110/OP595DL1:14/UKQ1.230924.001:user/release-keys'
"""
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", delete=False) as tf:
            tf.write(sample_avb)
            temp_path = Path(tf.name)

        try:
            meta = BuildImage.parse_avb_info(temp_path)
            self.assertEqual(meta["algorithm"], "SHA256_RSA4096")
            self.assertEqual(meta["hash_algorithm"], "sha256")
            self.assertEqual(meta["partition_name"], "my_product")
            self.assertEqual(len(meta["props"]), 1)
            self.assertEqual(meta["props"][0][0], "com.android.build.my_product.fingerprint")
        finally:
            temp_path.unlink()

    def test_sanitize_build_configs_root_entry(self):
        """Verify root '/' entry is injected into fs_config if missing."""
        with tempfile.TemporaryDirectory() as td:
            config_dir = Path(td)
            name = "test_part"
            fs_config = config_dir / f"{name}_fs_config"
            file_contexts = config_dir / f"{name}_file_contexts"

            fs_config.write_text(f"{name} 0 0 0755\n{name}/app 0 0 0755\n", encoding="utf-8")
            file_contexts.write_text(f"/{name}(/.*)? u:object_r:system_file:s0\n", encoding="utf-8")

            ok, msg = BuildImage.sanitize_build_configs(config_dir, name)
            self.assertTrue(ok)

            fs_content = fs_config.read_text(encoding="utf-8")
            self.assertTrue(fs_content.startswith("/ 0 0 0755\n"))

    def test_sanitize_file_contexts_non_ascii(self):
        """Ensure non-ASCII lines are stripped from file_contexts so libselinux doesn't abort."""
        with tempfile.TemporaryDirectory() as td:
            config_dir = Path(td)
            name = "vendor"
            fs_config = config_dir / f"{name}_fs_config"
            file_contexts = config_dir / f"{name}_file_contexts"

            fs_config.write_text(f"/ 0 0 0755\n{name} 0 0 0755\n", encoding="utf-8")
            file_contexts.write_text(
                f"/{name}(/.*)? u:object_r:vendor_file:s0\n"
                f"/{name}/bin/sh u:object_r:vendor_shell_exec:s0\n"
                f"/{name}/theme/微信扫一扫\\.png u:object_r:vendor_file:s0\n",
                encoding="utf-8"
            )

            ok, msg = BuildImage.sanitize_build_configs(config_dir, name)
            self.assertTrue(ok)

            fc_content = file_contexts.read_text(encoding="utf-8")
            self.assertIn("vendor_shell_exec", fc_content)
            # The Chinese line must be stripped to prevent libselinux failure
            self.assertNotIn("微信扫一扫", fc_content)

    def test_escape_selinux_path(self):
        """Test regex character escaping for SELinux file contexts."""
        raw_path = "app/test.package+name[1].apk"
        escaped = fix_context.escape_selinux_path(raw_path)
        self.assertEqual(escaped, r"app/test\.package\+name\[1\]\.apk")


if __name__ == "__main__":
    unittest.main()