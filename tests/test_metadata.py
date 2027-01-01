import unittest

import weblog_hunt


class MetadataTest(unittest.TestCase):
    def test_a_request_for_the_cloud_metadata_address_is_found(self):
        line = ('203.0.113.5 - - [01/Jan/2027:10:00:00 +0000] '
                '"GET /fetch?url=http%3A%2F%2F169.254.169.254%2Flatest HTTP/1.1" 200 12\n')
        found = weblog_hunt.scan([line])[0]
        self.assertEqual([(g["kind"], g["answered"]) for g in found], [("cloud-metadata", 1)])

if __name__ == "__main__":
    unittest.main()
