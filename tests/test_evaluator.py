import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / 'src'))

from evaluator import build_query_models
from main import load_config
from project_index import build_project_index
from query_model import Choice, Literal, get_holes, render
from sinks import get_wrapper_sinks

FIXTURES = Path(__file__).parent / 'fixtures' / 'evaluator'
TEST_PROJECT = Path(__file__).parent.parent / 'test_project_directory'


def get_models(project_path, specification):
    records = get_wrapper_sinks(project_path, specification)
    return build_query_models(records, build_project_index(specification), specification)


class EvaluatorTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        specification = load_config()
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

        self.assertEqual(hole.parameters, frozenset({'columns'}))

    def test_nothing_is_dropped(self):
        self.assertIn('may be changed by a call', self.flags('unresolved'))
        self.assertIn('class attribute', self.flags('unresolved'))
        self.assertIn('unsupported syntax', self.flags('unsupported'))
        self.assertIn('too many alternatives', self.flags('too_many'))


@unittest.skipUnless(TEST_PROJECT.is_dir(), 'the test project is not present')
class TestProjectModelTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        specification = load_config()
        cls.models = {
            (record.path.name, record.line): models
            for record, models in get_models(specification['test_directory'], specification)
        }

    def only_model(self, site):
        (template,) = self.models[site].values()
        return template

    def untrusted_holes(self, line):
        return [
            hole
            for template in self.models[('virtual_doctype_base.py', line)].values()
            for hole in get_holes(template)
            if not hole.trusted
        ]

    def test_literal_queries(self):
        for site in (('order_receipt.py', 354), ('order_receipt.py', 377), ('schema_introspection.py', 44)):
            with self.subTest(site):
                self.assertIsInstance(self.only_model(site), Literal)

    def test_choice_and_placeholder_list(self):
        choice = self.only_model(('vendor_product.py', 74))

        self.assertIsInstance(choice, Choice)
        self.assertEqual(len(choice.options), 2)

        for template in self.models[('virtual_doctype_base.py', 587)].values():
            self.assertEqual(render(template), 'INSERT INTO #lookup_names (lookup_name) VALUES <(%s), ...>')

    def test_helpers_run_for_each_class(self):
        models = self.models[('virtual_doctype_base.py', 849)]
        by_class = {name.rsplit('.', 1)[1]: render(template) for name, template in models.items()}

        self.assertEqual(len(by_class), 5)
        self.assertIn('FROM Users', by_class['AscendUser'])
        self.assertIn('LEFT JOIN Categories AS cat ON Products.TopicID = cat.ID', by_class['AscendProduct'])

    def test_guarded_queries_have_no_untrusted_holes(self):
        for line in (507, 598, 752, 849):
            with self.subTest(line):
                self.assertEqual(self.untrusted_holes(line), [])

    def test_pagination_stays_untrusted(self):
        holes = self.untrusted_holes(807)

        self.assertEqual({hole.expression for hole in holes}, {'start', 'page_length'})
        self.assertEqual(set().union(*[hole.parameters for hole in holes]), {'start', 'page_length'})


if __name__ == '__main__':
    unittest.main()
