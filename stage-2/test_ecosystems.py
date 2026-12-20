import unittest

from validation import Failure, version


class TestVersions(unittest.TestCase):
    def test_order(self):
        cases = {
            "plain": "1.9.9 1.10.0 2.0.0",
            "wren": "1.0.0-a 1.0.0-a.1 1.0.0-z 1.0.0-0 1.0.0-10 1.0.0",
            "heron": "1.dev0 1a1 1b0 1rc1 1rc10 1 1.post0 1.0.0.1 1!0",
            "crane": "1~~ 1~rc1 1 1-2 1A 1a 1. 1.2 1.10 1+ 2 1:0",
        }
        for eco, words in cases.items():
            keys = [version(eco, v) for v in words.split()]
            self.assertEqual(keys, sorted(set(keys)), eco)
        for eco, a, b in (("wren", "1.0.0+001", "1.0.0+abc"),
                          ("heron", "0!1.0.0", "1"), ("crane", "01.002-00", "1.2"),
                          ("crane", "1a", "1a0")):
            self.assertEqual(version(eco, a), version(eco, b))

    def test_invalid(self):
        for eco, words in {
            "wren": ["1.0.0-01", "1.0.0+", "1.0.0-x..y", "1.0.0+" + "a"*59],
            "heron": ["1.0.0.0.0.0", "01!0", "2rc", "2b1.post0", "1.dev01"],
            "crane": ["0-", "1-2-3", "v1", "01:2", "1234567890", "1-0000000000"],
        }.items():
            for word in words:
                with self.assertRaises(Failure, msg=word):
                    version(eco, word)
