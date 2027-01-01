import contextlib
import gzip
import io
import tempfile
import unittest
from pathlib import Path

import weblog_hunt


class DamagedLogTest(unittest.TestCase):
    def test_a_damaged_compressed_log_is_an_error(self):
        data = bytearray(gzip.compress(b"x" * 20000))
        data[20:40] = b"\xff" * 20
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "access.log.gz"
            path.write_bytes(bytes(data))
            with contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(weblog_hunt.main([str(path)]), 2)
        self.assertIn("weblog-hunt:", err.getvalue())

if __name__ == "__main__":
    unittest.main()
