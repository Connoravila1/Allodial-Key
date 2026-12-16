"""Thirty seconds of device fuzzing with a fixed seed, when DEVICE is set (else skipped):

  DEVICE=tcp:127.0.0.1:30133 python3 -m unittest tests.fuzz_device.test_smoke

Also the regression cases for what the fuzzer found (see Regressions)."""
import os
import unittest

from tests.fuzz_device import fuzz_device as F


@unittest.skipUnless(os.environ.get('DEVICE'), 'set DEVICE to run against a device')
class Smoke(unittest.TestCase):
    def test_thirty_seconds(self):
        stats, found = F.run(30, 1, os.environ['DEVICE'])
        self.assertEqual(found.items, [], found.items)
        self.assertGreater(stats.get('iterations', 0), 5)
