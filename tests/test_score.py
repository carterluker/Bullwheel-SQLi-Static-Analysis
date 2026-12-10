import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / 'src'))

from main import load_config
from tests import TEST_CONFIG
from score import (
    NOT_A_SITE, SHARED_CODE, Finding, Site, evaluate, load_findings, load_root_causes, load_sites, parse_build_lines,
    resolve_path, score_findings, write_template,
)

FIXTURES = (Path(__file__).parent / 'fixtures' / 'score').resolve()
KNOWN_PATHS = {'orders.py', 'helpers.py', 'doctype/orders.py'}
TOOL = {'rules': ['*SQL*'], 'ignored_levels': ['note']}
HEADER = 'path,line,end_line,kind,function,query,label,pattern,source,build_lines,notes\n'


class ScoreTests(unittest.TestCase):

    def setUp(self):
        self.sites = load_sites(FIXTURES / 'labels.csv')
        self.findings = load_findings(FIXTURES / 'findings.sarif', TOOL, KNOWN_PATHS)

    def test_paths_and_filters(self):
        # The ignored level and the unrelated rule are dropped.
        self.assertEqual(self.findings, [
            Finding('orders.py', 22), Finding('helpers.py', 21), Finding('orders.py', 40),
            Finding('doctype/orders.py', 30),
        ])

    def test_ambiguous_path(self):
        with self.assertRaises(ValueError):
            resolve_path('orders.py', {'a/orders.py', 'b/orders.py'})

    def test_main_and_strict_rules(self):
        scores, errors = score_findings(self.sites, self.findings, strict=False)
        total = scores['all']

        # The helper line is a build line of the vulnerable site.
        self.assertEqual((total.tp, total.fp, total.fn, total.tn), (1, 3, 0, 1))
        self.assertEqual(total.risky_flagged, 1)
        self.assertEqual(scores[NOT_A_SITE].fp, 2)
        self.assertIn(('orders.py', 40, 'FP'), errors)

        strict_total = score_findings(self.sites, self.findings, strict=True)[0]['all']
        self.assertEqual((strict_total.tp, strict_total.fn), (0, 1))

    def test_duplicates_count_once(self):
        findings = [Finding('orders.py', 10), Finding('orders.py', 12), Finding('orders.py', 99)] * 2
        total = score_findings(self.sites, findings, strict=True)[0]['all']
        self.assertEqual((total.tp, total.fp), (1, 1))

    def test_shared_lines_count_once(self):
        shared = (('helpers.py', 1, 9),)
        safe_sites = [Site('a.py', line, line, 'safe', 'p', shared) for line in (1, 2, 3)]
        findings = [Finding('helpers.py', 5)] * 2

        scores, errors = score_findings(safe_sites, findings, strict=False)
        total = scores['all']
        self.assertEqual((total.tp, total.fp, total.tn), (0, 1, 3))
        self.assertEqual(scores[SHARED_CODE].fp, 1)
        self.assertEqual(errors, [('helpers.py', 5, 'FP')])

        # A vulnerable site sharing the line takes the credit, and the safe sites are not penalized.
        sites = safe_sites + [Site('a.py', 4, 4, 'vulnerable', 'p', shared)]
        total = score_findings(sites, findings, strict=False)[0]['all']
        self.assertEqual((total.tp, total.fp, total.tn), (1, 0, 3))

    def test_sink_call_wins_over_a_build_line(self):
        sites = [Site('a.py', 1, 1, 'safe', 'p', ()), Site('a.py', 9, 9, 'vulnerable', 'p', (('a.py', 1, 1),))]
        total = score_findings(sites, [Finding('a.py', 1)], strict=False)[0]['all']
        self.assertEqual((total.tp, total.fp, total.fn), (0, 1, 1))

    def test_no_positives(self):
        total = score_findings([Site('orders.py', 1, 1, 'safe', 'p', ())], [Finding('orders.py', 1)], False)[0]['all']
        self.assertEqual(total.recall, 'n/a (0/0)')
        self.assertEqual(total.precision, '0.00 (0/1)')
        self.assertEqual(total.f1, 'n/a')

    def test_bad_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'file.csv'

            for label in ('', 'vulnerabel'):
                path.write_text(f'{HEADER}a.py,1,1,wrapper,f,q,{label},,,,\n', encoding='utf-8')

                with self.assertRaises(ValueError):
                    load_sites(path)

            path.write_text('dataset,tool,path,line,cause\no,custom,a.py,1,bad luck\n', encoding='utf-8')

            with self.assertRaises(ValueError):
                load_root_causes(path)

        with self.assertRaises(ValueError):
            parse_build_lines('ten-12', 'a.py')

    def test_evaluate(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            (directory / 'evaluation.yaml').write_text(
                f"""
tools:
  codeql: {{rules: [py/sql-injection]}}
datasets:
  original:
    labels: '{(FIXTURES / 'labels.csv').as_posix()}'
    source_directory: '{(FIXTURES / 'source').as_posix()}'
    runs:
      codeql: {{tool: codeql, sarif: '{(FIXTURES / 'findings.sarif').as_posix()}'}}
""",
                encoding='utf-8',
            )
            (directory / 'root_causes.csv').write_text(
                'dataset,tool,path,line,cause\noriginal,codeql,orders.py,40,Guard not recognized\n', encoding='utf-8',
            )
            result_rows, error_rows = evaluate(directory / 'evaluation.yaml')

        self.assertEqual({row[2] for row in result_rows}, {'build or sink lines', 'sink call only'})
        self.assertIn(['original', 'codeql', 'orders.py', 40, 'FP', 'guard not recognized'], error_rows)

    def test_ignored_paths_are_dropped(self):
        labels = (FIXTURES / 'labels.csv').as_posix()
        sarif = (FIXTURES / 'findings.sarif').as_posix()

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'evaluation.yaml'
            path.write_text(
                f"""
ignored_paths: ['*orders.py', 'helpers.py']
tools:
  codeql: {{rules: [py/sql-injection]}}
datasets:
  original:
    labels: '{labels}'
    runs:
      codeql: {{tool: codeql, sarif: '{sarif}'}}
""",
                encoding='utf-8',
            )
            result_rows, _ = evaluate(path)

        totals = [row for row in result_rows if row[3] == 'all']
        self.assertEqual([(row[4], row[5]) for row in totals], [(0, 0), (0, 0)])

    def test_template(self):
        project = Path(__file__).parent / 'fixtures' / 'project'

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'labels.csv'
            count = write_template(project, path, load_config(TEST_CONFIG))
            self.assertGreater(count, 0)
            self.assertEqual(len(path.read_text(encoding='utf-8').splitlines()), count + 1)

            with self.assertRaises(FileExistsError):
                write_template(project, path, load_config(TEST_CONFIG))


if __name__ == '__main__':
    unittest.main()
