import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.resolve()))

import cfgsync

FS = [
    "/ 0 2000 0755",
    "vendor_a/ 0 2000 0755",
    "vendor_a/bin 0 2000 0755",
    "vendor_a/bin/hw 0 2000 0755",
    "vendor_a/bin/hw/x-service 0 2000 0755",
    "vendor_a/bin/hw/y-service 0 2000 0755",
    "vendor_a/etc 0 2000 0755",
    "vendor_a/etc/old.conf 0 0 0644",
    "vendor_a/lib64 0 0 0755",
    "vendor_a/lib64/liba.so 0 0 0644",
    "vendor_a/lib64/libb.so 0 0 0644",
]
FC = [
    "/vendor_a(/.*)? u:object_r:system_file:s0",
    "/vendor_a u:object_r:vendor_file:s0",
    "/vendor_a/bin u:object_r:vendor_file:s0",
    "/vendor_a/bin/hw u:object_r:vendor_file:s0",
    "/vendor_a/bin/hw/x-service u:object_r:hal_x_default_exec:s0",
    "/vendor_a/bin/hw/y-service u:object_r:hal_y_default_exec:s0",
    "/vendor_a/etc u:object_r:vendor_configs_file:s0",
    "/vendor_a/etc/old\\.conf u:object_r:vendor_configs_file:s0",
    "/vendor_a/lib64 u:object_r:vendor_file:s0",
    "/vendor_a/lib64/liba\\.so u:object_r:vendor_file:s0",
    "/vendor_a/lib64/libb\\.so u:object_r:vendor_file:s0",
]


class TestCfgSync(unittest.TestCase):

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.cfg = self.tmp / "config"
        self.cfg.mkdir()
        (self.cfg / "vendor_a_fs_config").write_bytes(("\r\n".join(FS) + "\r\n").encode())
        (self.cfg / "vendor_a_file_contexts").write_bytes(("\r\n".join(FC) + "\r\n").encode())
        self.root = self.tmp / "vendor_a"
        for line in FS[2:]:
            rel = line.split()[0][len("vendor_a/"):]
            p = self.root / rel
            if line.split()[3] == "0755" and "." not in rel and "service" not in rel:
                p.mkdir(parents=True, exist_ok=True)
            else:
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("x")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def plan_by_key(self, **kw):
        res = cfgsync.plan(self.cfg, "vendor_a", self.root, **kw)
        return res, {n[0]: n for n in res["new"]}

    def test_complete_config_has_nothing_to_do(self):
        res, new = self.plan_by_key()
        self.assertEqual(new, {})
        self.assertEqual(res["stale"], [])

    def test_new_files_copy_their_neighbours(self):
        (self.root / "lib64" / "libc.so").write_text("x")
        (self.root / "etc" / "conf.d").mkdir()
        (self.root / "etc" / "conf.d" / "a.xml").write_text("x")
        _, new = self.plan_by_key()
        key, kind, uid, gid, mode, label, how, check = new["vendor_a/lib64/libc.so"]
        self.assertEqual((uid, gid, mode, label, check), ("0", "0", "0644", "u:object_r:vendor_file:s0", False))
        self.assertEqual(new["vendor_a/etc/conf.d"][2:6], ("0", "2000", "0755", "u:object_r:vendor_configs_file:s0"))
        self.assertEqual(new["vendor_a/etc/conf.d/a.xml"][5], "u:object_r:vendor_configs_file:s0")

    def test_mixed_labels_are_flagged(self):
        (self.root / "bin" / "hw" / "z-service").write_text("x")
        _, new = self.plan_by_key()
        n = new["vendor_a/bin/hw/z-service"]
        self.assertTrue(n[7])
        self.assertEqual(n[2:5], ("0", "2000", "0755"))

    def test_known_attributes_win(self):
        (self.root / "lib64" / "libc.so").write_text("x")
        known = {"vendor_a/lib64/libc.so": ("1000", "1000", "0600", "u:object_r:same_process_hal_file:s0")}
        _, new = self.plan_by_key(known=known)
        self.assertEqual(new["vendor_a/lib64/libc.so"][2:6], known["vendor_a/lib64/libc.so"])

    def test_apply_writes_lines_prunes_and_backs_up(self):
        (self.root / "lib64" / "libc.so").write_text("x")
        (self.root / "etc" / "old.conf").unlink()
        res = cfgsync.plan(self.cfg, "vendor_a", self.root)
        self.assertEqual(res["stale"], ["vendor_a/etc/old.conf"])
        bak = cfgsync.apply(res, self.cfg, "vendor_a")
        self.assertTrue((bak / "vendor_a_fs_config").exists())

        fs = (self.cfg / "vendor_a_fs_config").read_bytes()
        fc = (self.cfg / "vendor_a_file_contexts").read_bytes()
        self.assertNotIn(b"\n", fs.replace(b"\r\n", b""))  # CRLF kept
        self.assertIn(b"vendor_a/lib64/libc.so 0 0 0644\r\n", fs)
        self.assertNotIn(b"old.conf", fs)
        self.assertIn(b"/vendor_a/lib64/libc\\.so u:object_r:vendor_file:s0\r\n", fc)

        res2 = cfgsync.plan(self.cfg, "vendor_a", self.root)
        self.assertEqual((res2["new"], res2["stale"]), ([], []))

    def test_name_helpers(self):
        self.assertEqual(cfgsync.android_name("ab"), "a:b")
        self.assertEqual(cfgsync.fc_escape("libc++_shared.so"), "libc\\+\\+_shared\\.so")
        self.assertEqual(cfgsync.fc_unescape("libc\\+\\+_shared\\.so"), "libc++_shared.so")


if __name__ == "__main__":
    unittest.main()
