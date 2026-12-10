import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / 'src'))

from main import load_config
from tests import TEST_CONFIG
from sinks import get_wrapper_bypasses, get_wrapper_sinks
from wrapper_audit import audit_wrapper

FIXTURES = Path(__file__).parent / 'fixtures'


class SinkSiteTests(unittest.TestCase):

    def setUp(self):
        self.specification = load_config(TEST_CONFIG)

    def test_wrapper_sinks_skip_ignored_receivers_and_excluded_files(self):
        records = get_wrapper_sinks(FIXTURES / 'project', self.specification)

        self.assertEqual([(record.path.name, record.line) for record in records], [('sites.py', 3), ('sites.py', 4)])
        self.assertEqual({(record.enclosing_class, record.enclosing_function) for record in records}, {('Report', 'run')})
        self.assertTrue(all(record.query_expression and record.parameters_expression for record in records))

    def test_bypasses_skip_the_wrapper_class(self):
        records = get_wrapper_bypasses(FIXTURES / 'project', self.specification)

        self.assertEqual([(record.line, record.method_name) for record in records], [(5, 'execute')])
        self.assertIsNotNone(records[0].query_expression)


class WrapperAuditTests(unittest.TestCase):

    def audit(self, file_name):
        results = audit_wrapper(FIXTURES / 'wrappers' / file_name, 'DatabaseWrapper', ['execute'])
        return all(result.passed for result in results)

    def test_separate_parameters_pass(self):
        self.assertTrue(self.audit('safe.py'))

    def test_unsafe_or_unconfirmed_wrappers_fail(self):
        for file_name in ('formatted.py', 'reassigned.py', 'rebuilt_values.py', 'no_calls.py'):
            with self.subTest(file_name):
                self.assertFalse(self.audit(file_name))


if __name__ == '__main__':
    unittest.main()
