import contextlib
import io
import tempfile
import unittest
from pathlib import Path

import weblog_hunt


def run(*statuses):
    lines = [f'203.0.113.5 - - [01/Jan/2027:10:00:00 +0000] "GET /.env HTTP/1.1" {s} 12\n' for s in statuses]
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "access.log"
        path.write_text("".join(lines), encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = weblog_hunt.main([str(path), "--answered-only"])
    return code, out.getvalue()


class AnsweredOnlyTest(unittest.TestCase):
    def test_refused_attempts_do_not_fail_the_job(self):
        self.assertEqual(run(404), (0, "0 finding(s)\n"))
        self.assertEqual(run(404, 200)[0], 1)

if __name__ == "__main__":
    unittest.main()
