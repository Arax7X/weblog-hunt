import contextlib
import io
import tempfile
import unittest
from pathlib import Path

import weblog_hunt


def line(ip, url):
    return f'{ip} - - [01/Jan/2027:10:00:00 +0000] "GET {url} HTTP/1.1" 404 12\n'


class AddressListTest(unittest.TestCase):
    def test_each_address_once_and_nothing_else(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "access.log"
            path.write_text(line("203.0.113.5", "/.env") + line("203.0.113.5", "/.git/config")
                            + line("not-an-address", "/.env"), encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                weblog_hunt.main([str(path), "--addresses"])
        self.assertEqual(out.getvalue(), "203.0.113.5\n")

if __name__ == "__main__":
    unittest.main()
