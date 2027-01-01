import unittest

import weblog_hunt


def line(url, status=404, ip="203.0.113.5", method="GET", agent="Mozilla/5.0"):
    return f'{ip} - - [01/Jan/2027:10:00:00 +0000] "{method} {url} HTTP/1.1" {status} 12 "-" "{agent}"\n'


def kinds(*lines, **kw):
    return [g["kind"] for g in weblog_hunt.scan(lines, **kw)[0]]


class HuntTest(unittest.TestCase):
    def test_attacks(self):
        cases = {"/p?id=1%20UNION%20SELECT%201": "sql-injection", "/f?n=..%252F..%252Fetc": "path-traversal",
                 "/s?q=%3Cscript%3E": "script-injection", "/.env": "secret-probe",
                 "/x?c=;cat%20/tmp/a": "command-injection"}
        for url, kind in cases.items():
            with self.subTest(url):
                self.assertIn(kind, kinds(line(url)))

    def test_ordinary_traffic(self):
        self.assertEqual(kinds(line("/products?name=union+jack&page=2", 200), line("/environment", 200)), [])

    def test_answered_is_counted(self):
        found, _ = weblog_hunt.scan([line("/.env"), line("/.env", 200)])
        self.assertEqual((found[0]["count"], found[0]["answered"]), (2, 1))

    def test_password_guessing(self):
        lines = [line("/login", 401, method="POST")] * 10
        self.assertEqual(kinds(*lines), ["password-guessing"])
        self.assertEqual(kinds(*lines[:9]), [])

    def test_unreadable_lines_are_counted(self):
        self.assertEqual(weblog_hunt.scan(["nonsense\n", "\n"])[1], 1)

    def test_ignored_network(self):
        net = weblog_hunt.ipaddress.ip_network("203.0.113.0/24")
        self.assertEqual(kinds(line("/.env"), ignore=[net]), [])
        self.assertEqual(kinds(line("/.env", ip="198.51.100.1"), ignore=[net]), ["secret-probe"])


if __name__ == "__main__":
    unittest.main()
