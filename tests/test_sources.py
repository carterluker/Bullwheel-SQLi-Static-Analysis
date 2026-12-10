import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / 'src'))

from classify import classify
from main import load_config
from project_index import build_project_index
from query_model import Choice, Hole, Literal, concatenate
from report import build_sarif, build_site_results
from sinks import get_wrapper_bypasses, get_wrapper_sinks

FIXTURES = (Path(__file__).parent / 'fixtures' / 'sources').resolve()
TEST_PROJECT = Path(__file__).parent.parent / 'test_project_directory'


def analyze(project_path, specification):
    records = get_wrapper_sinks(project_path, specification) + get_wrapper_bypasses(project_path, specification)
    return build_site_results(records, build_project_index(specification), specification)


class ClassifyTests(unittest.TestCase):

    def test_positions(self):
        hole = Hole('x', 1)

        for before, after, position in (
            ('', '', 'statement'), ('SELECT 1; ', '', 'statement'), ('SELECT * FROM ', '', 'identifier'),
            ('SELECT [', ']', 'identifier'), ('WHERE a = ', '', 'unquoted value'), ('OFFSET ', '', 'unquoted value'),
            ("WHERE a = '", "'", 'quoted literal'), ('ORDER BY a ', '', 'keyword'),
        ):
            with self.subTest(before):
                template = concatenate(Literal(before), hole, Literal(after))
                self.assertEqual(classify(template).positions, {hole: position})

    def test_the_most_dangerous_alternative_counts(self):
        hole = Hole('x', 1)
        template = concatenate(Choice((Literal("WHERE a = '"), Literal('SELECT * FROM '))), hole)

        self.assertEqual(classify(template).positions, {hole: 'identifier'})


class SourceTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        specification = load_config()
        specification['package_roots'] = {'cases': FIXTURES}
        cls.results = {result.record.enclosing_function: result for result in analyze(FIXTURES, specification)}

    def assert_result(self, function_name, severity, text=''):
        result = self.results[function_name]

        self.assertEqual(result.severity, severity, result.reason)
        self.assertIn(text, result.reason)

    def test_callers(self):
        self.assert_result('constant_helper', '', 'only constants')
        self.assert_result('inner_helper', 'medium', 'without a login')
        self.assert_result('recursive_helper', 'medium', 'unknown origin')
        self.assert_result('uncalled', 'medium', 'unknown origin')

    def test_direct_sources(self):
        self.assert_result('keyword_arguments', 'high', 'kwargs')
        self.assert_result('form_value', 'high', 'frappe.form_dict')
        self.assert_result('escaped', 'medium', 'MariaDB')
        self.assert_result('numeric', '', 'number')

    def test_other_checks(self):
        self.assert_result('quoted_placeholder', 'medium', 'inside quotes')
        self.assert_result('wildcard', 'note', 'LIKE')
        self.assert_result('bypass', 'high', 'bypasses the wrapper')
        self.assert_result('execution', 'note', 'EXEC')

    def test_sarif_structure(self):
        log = build_sarif(list(self.results.values()), [], FIXTURES, FIXTURES)

        self.assertEqual(log['version'], '2.1.0')
        run = log['runs'][0]
        rules = {rule['id'] for rule in run['tool']['driver']['rules']}

        for entry in run['results']:
            self.assertIn(entry['ruleId'], rules)
            self.assertIn(entry['level'], ('error', 'warning', 'note'))
            self.assertTrue(entry['message']['text'])
            self.assertGreater(entry['locations'][0]['physicalLocation']['region']['startLine'], 0)


@unittest.skipUnless(TEST_PROJECT.is_dir(), 'the test project is not present')
class TestProjectFindingTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        specification = load_config()
        cls.results = analyze(specification['test_directory'], specification)

    def test_only_pagination_is_a_finding(self):
        findings = [result for result in self.results if result.verdict == 'finding']

        self.assertEqual([(result.record.line, result.severity) for result in findings], [(807, 'high')])
        self.assertEqual({issue.source for issue in findings[0].issues}, {'start', 'page_length'})
        self.assertEqual(len(findings[0].issues), 2)

    def test_every_other_site_is_recorded_as_safe(self):
        safe = [result for result in self.results if result.verdict == 'safe']

        self.assertEqual(len(safe), 10)
        self.assertTrue(all(result.reason for result in safe))
        self.assertEqual([result.record.line for result in safe if result.issues], [74])


if __name__ == '__main__':
    unittest.main()
