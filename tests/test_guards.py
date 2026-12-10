import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / 'src'))

from evaluator import build_query_models
from main import load_config
from tests import TEST_CONFIG
from project_index import build_project_index
from query_model import is_trusted
from sinks import get_wrapper_sinks

FIXTURES = (Path(__file__).parent / 'fixtures' / 'guards').resolve()


class GuardTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        specification = load_config(TEST_CONFIG)
        specification['package_roots'] = {'cases': FIXTURES}
        specification['trusted_lookups'] = ['schema']
        records = get_wrapper_sinks(FIXTURES, specification)
        cls.models = {
            record.enclosing_function: next(iter(models.values()))
            for record, models in build_query_models(records, build_project_index(specification), specification)
        }

    def test_proven_values_are_trusted(self):
        for function_name in ('guarded', 'required_column', 'clamped', 'operator'):
            with self.subTest(function_name):
                self.assertTrue(is_trusted(self.models[function_name]))

    def test_guards_do_not_apply_without_proof(self):
        for function_name in (
            'other_variable', 'reassigned', 'one_branch', 'unguarded_return', 'untrusted_lookup', 'recursion',
            'default_value', 'substring',
        ):
            with self.subTest(function_name):
                self.assertFalse(is_trusted(self.models[function_name]))


if __name__ == '__main__':
    unittest.main()
