import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / 'src'))

from evaluator import build_query_models
from main import load_config
from tests import TEST_CONFIG
from project_index import build_project_index
from query_model import get_holes, render
from sinks import get_wrapper_sinks

FIXTURES = Path(__file__).parent / 'fixtures' / 'evaluator'


def get_models(project_path, specification):
    records = get_wrapper_sinks(project_path, specification)
    return build_query_models(records, build_project_index(specification), specification)


class EvaluatorTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        specification = load_config(TEST_CONFIG)
        specification['package_roots'] = {'cases': FIXTURES.resolve()}
        cls.models = {
            record.enclosing_function: next(iter(models.values()))
            for record, models in get_models(FIXTURES.resolve(), specification)
        }

    def assert_renders(self, function_name, expected):
        self.assertEqual(render(self.models[function_name]), expected)

    def flags(self, function_name):
        return {flag for hole in get_holes(self.models[function_name]) for flag in hole.flags}

    def test_statements(self):
        self.assert_renders('assignment', 'SELECT 1 FROM t')
        self.assert_renders('branches', '(A|B)')
        self.assert_renders('optional_clause', 'SELECT 1[ WHERE x = %s]')
        self.assert_renders('matching', '(A|B)')
        self.assert_renders('attempted', '(A|B|C)')
        self.assert_renders('looping', 'SELECT <[{name}] ...>')
        self.assert_renders('appending_text', 'SELECT 1<, 2...>')
        self.assert_renders('ended_path', 'A')
        self.assert_renders('nested_in_call', 'SELECT 2')

    def test_string_building(self):
        self.assert_renders('formatting', 'a {table} b {table} c {table} d')
        self.assert_renders('placeholders', 'VALUES <(%s), ...>')
        self.assert_renders('comprehension', '<[{column}], ...>')

    def test_holes_follow_parameters(self):
        hole = next(get_holes(self.models['comprehension']))

        self.assertEqual(hole.origins, frozenset({'columns'}))

    def test_nothing_is_dropped(self):
        self.assertIn('may be changed by a call', self.flags('unresolved'))
        self.assertIn('class attribute', self.flags('unresolved'))
        self.assertIn('unsupported syntax', self.flags('unsupported'))
        self.assertIn('too many alternatives', self.flags('too_many'))


class ClassContextTests(unittest.TestCase):

    def test_each_subclass_gets_its_own_query(self):
        fixtures = (Path(__file__).parent / 'fixtures' / 'classes').resolve()
        specification = load_config(TEST_CONFIG)
        specification['package_roots'] = {'cases': fixtures}
        ((_, models),) = get_models(fixtures, specification)
        by_class = {name.rsplit('.', 1)[1]: render(template) for name, template in models.items()}

        # The constant branch is skipped for one class, and the constant list is unrolled for the other.
        self.assertEqual(by_class, {
            'Plain': 'SELECT COUNT(*) FROM plain',
            'Joined': 'SELECT COUNT(*) FROM joined JOIN a ON x = a.id JOIN b ON y = b.id',
        })


if __name__ == '__main__':
    unittest.main()
