import unittest

import weblog_hunt


def post(status):
    return f'203.0.113.5 - - [01/Jan/2027:10:00:00 +0000] "POST /wp-login.php HTTP/1.1" {status} 12\n'


def login_findings(lines):
    return [g for g in weblog_hunt.scan(lines)[0] if g["kind"] == "password-guessing"]


class LoginAfterGuessingTest(unittest.TestCase):
    def test_a_login_that_follows_the_guesses_is_marked_answered(self):
        self.assertEqual(login_findings([post(200)] * 10 + [post(302)])[0]["answered"], 1)

    def test_an_ordinary_login_is_not(self):
        self.assertEqual(login_findings([post(302)]), [])
        self.assertEqual(login_findings([post(200)] * 10)[0]["answered"], 0)

if __name__ == "__main__":
    unittest.main()
