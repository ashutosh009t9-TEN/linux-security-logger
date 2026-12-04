import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("security_logger", Path(__file__).parents[1] / "src/security_logger.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

class ClassifierTests(unittest.TestCase):
    def test_failed_ssh(self):
        self.assertEqual(module.classify("Failed password for root from 192.0.2.1"), ("ssh_login_failed", "high"))
    def test_successful_ssh(self):
        self.assertEqual(module.classify("Accepted publickey for alice"), ("ssh_login_success", "medium"))
    def test_unrelated(self):
        self.assertIsNone(module.classify("system boot complete"))

if __name__ == "__main__":
    unittest.main()
