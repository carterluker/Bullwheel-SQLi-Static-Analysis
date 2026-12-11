'''Scores SARIF output from several tools against hand-labeled sink sites.'''

import argparse
import ast
import csv
import json
from dataclasses import dataclass
from fnmatch import fnmatch
from pathlib import Path
from urllib.parse import unquote, urlparse

import yaml

from main import load_config
from sinks import get_wrapper_bypasses, get_wrapper_sinks


EVALUATION_PATH = Path(__file__).parent.parent / 'evaluation' / 'evaluation.yaml'

TEMPLATE_COLUMNS = [
    'path', 'line', 'end_line', 'kind', 'function', 'query', 'label', 'pattern', 'source', 'build_lines', 'notes',
]
LABELS = ('safe', 'vulnerable', 'risky-but-guarded')
ROOT_CAUSES = (
    'missing source or sink model',
    'unmodeled call',
    'alias or container imprecision',
    'guard not recognized',
    'dynamic call',
    'second-order flow',
    # Added during evaluation, for causes the six above do not describe.
    'cross-function flow',  # the tool traces data only within one function
    'no data-flow analysis',  # the tool matches text without tracking where values come from
    'sink pattern too narrow',  # the tool's notion of a SQL string misses query fragments
    'missing propagator',  # the tool does not pass taint through a common operation, such as list.append
)
RESULT_COLUMNS = [
    'dataset', 'run', 'matching', 'pattern', 'tp', 'fp', 'fn', 'tn', 'precision', 'recall', 'f1', 'risky_flagged',
]
ERROR_COLUMNS = ['dataset', 'tool', 'path', 'line', 'error', 'cause']
NOT_A_SITE = '(not a sink site)'
SHARED_CODE = '(shared code)'


@dataclass(frozen=True)
class Site:
    path: str
    line: int
    end_line: int
    label: str
    pattern: str
    build_ranges: tuple


@dataclass(frozen=True)
class Finding:
    path: str
    line: int


@dataclass
class Score:
    tp: int = 0
    fp: int = 0
    fn: int = 0
    tn: int = 0
    risky_flagged: int = 0

    @property
    def precision(self) -> str:
        return format_ratio(self.tp, self.tp + self.fp)

    @property
    def recall(self) -> str:
        return format_ratio(self.tp, self.tp + self.fn)

    @property
    def f1(self) -> str:
        '''F1 means nothing when there is nothing to find.'''

        if not self.tp + self.fn:
            return 'n/a'

        return format_ratio(2 * self.tp, 2 * self.tp + self.fp + self.fn)


def format_ratio(count: int, total: int) -> str:
    '''Formats a ratio with the raw counts beside it.'''

    value = f'{count / total:.2f}' if total else 'n/a'

    return f'{value} ({count}/{total})'


# ─── Labels ───
def write_template(source_directory: Path, labels_path: Path, specification: dict) -> int:
    '''Writes a blank label sheet with one row per sink site, and returns the row count.'''

    source_directory = Path(source_directory).resolve()
    records = get_wrapper_sinks(source_directory, specification)
    records += get_wrapper_bypasses(source_directory, specification)
    Path(labels_path).parent.mkdir(parents=True, exist_ok=True)

    # Mode 'x' refuses to overwrite labels that were filled in by hand.
    with open(labels_path, 'x', encoding='utf-8', newline='') as file:
        writer = csv.writer(file)
        writer.writerow(TEMPLATE_COLUMNS)

        for record in records:
            writer.writerow([
                record.path.relative_to(source_directory).as_posix(),
                record.line,
                record.end_line,
                record.kind,
                record.enclosing_function,
                ast.unparse(record.query_expression) if record.query_expression else '',
                '', '', '', '', '',
            ])

    return len(records)


def parse_build_lines(text: str, sink_path: str) -> tuple:
    '''Parses ranges such as `590-602; helpers.py:20-25` into (path, start, end) tuples.'''

    ranges = []

    for part in filter(None, (part.strip() for part in text.split(';'))):
        path, _, lines = part.rpartition(':')
        start, _, end = lines.partition('-')

        try:
            ranges.append((path.strip().replace('\\', '/') or sink_path, int(start), int(end or start)))
        except ValueError:
            raise ValueError(f'Bad build_lines entry for {sink_path}: {part!r}') from None

    return tuple(ranges)


def load_sites(labels_path: Path) -> list[Site]:
    '''Reads a label sheet, rejecting any site without a known label.'''

    sites = []

    with open(labels_path, encoding='utf-8-sig', newline='') as file:
        for row in csv.DictReader(file):
            label = row['label'].strip().lower()

            if label not in LABELS:
                raise ValueError(f"{labels_path}: {row['path']}:{row['line']} has label {row['label']!r}")

            sites.append(Site(
                row['path'],
                int(row['line']),
                int(row['end_line'] or row['line']),
                label,
                row['pattern'].strip() or '(no pattern)',
                parse_build_lines(row['build_lines'], row['path']),
            ))

    return sites


# ─── SARIF ───
def get_uri_parts(uri: str) -> list[str]:
    '''Splits a SARIF URI or file path into its path components.'''

    parsed = urlparse(uri)
    path = parsed.path if parsed.scheme == 'file' else uri
    parts = unquote(path).replace('\\', '/').split('/')

    return [part for part in parts if part not in ('', '.')]


def resolve_path(uri: str, known_paths: set[str]) -> str:
    '''Returns the known file that the URI names, or the URI itself when none does.'''

    parts = get_uri_parts(uri)
    matches = {}

    for known_path in known_paths:
        known_parts = known_path.split('/')
        length = min(len(parts), len(known_parts))

        if length and parts[-length:] == known_parts[-length:]:
            matches[known_path] = (known_parts == parts, length)

    if not matches:
        return '/'.join(parts)

    best = max(matches.values())
    best_paths = sorted(path for path, rank in matches.items() if rank == best)

    if len(best_paths) > 1:
        raise ValueError(f'{uri} could be any of {best_paths}')

    return best_paths[0]


def get_level(result: dict, run: dict) -> tuple[str, str]:
    '''Returns the rule id and level of a SARIF result.'''

    driver_rules = run['tool']['driver'].get('rules', [])
    rules = list(driver_rules)

    for extension in run['tool'].get('extensions', []):
        rules += extension.get('rules', [])

    rule_id = result.get('ruleId') or result.get('rule', {}).get('id')

    if not rule_id and 'ruleIndex' in result:
        rule_id = driver_rules[result['ruleIndex']]['id']

    rule = next((rule for rule in rules if rule['id'] == rule_id), {})
    level = result.get('level') or rule.get('defaultConfiguration', {}).get('level') or 'warning'

    return rule_id or '', level


def load_findings(sarif_path: Path, tool: dict, known_paths: set[str]) -> list[Finding]:
    '''Returns the findings of a SARIF log that the tool's rules and levels keep.'''

    log = json.loads(Path(sarif_path).read_text(encoding='utf-8-sig'))
    patterns = [pattern.lower() for pattern in tool['rules']]
    findings = []

    for run in log['runs']:
        for result in run.get('results', []):
            rule_id, level = get_level(result, run)

            if level in tool.get('ignored_levels', []):
                continue

            if not any(fnmatch(rule_id.lower(), pattern) for pattern in patterns):
                continue

            location = result['locations'][0]['physicalLocation']
            path = resolve_path(location['artifactLocation']['uri'], known_paths)
            findings.append(Finding(path, location['region']['startLine']))

    return findings


# ─── Scoring ───
def attribute_finding(finding: Finding, sites: list[Site], strict: bool) -> tuple[list, str | None]:
    '''Returns the sites a finding flags, or else the pattern group to charge one false positive to.'''

    # A finding on a sink call belongs to that site, even if another site lists the line.
    on_sink = [site for site in sites if finding.path == site.path and site.line <= finding.line <= site.end_line]

    if on_sink:
        return on_sink, None

    building = [] if strict else [
        site for site in sites
        if any(finding.path == path and start <= finding.line <= end for path, start, end in site.build_ranges)
    ]

    if len(building) == 1:
        return building, None

    # On shared code, one warning must not count against every site that uses it.
    vulnerable = [site for site in building if site.label == 'vulnerable']

    if vulnerable:
        return vulnerable, None

    return [], SHARED_CODE if building else NOT_A_SITE


def score_findings(sites: list[Site], findings: list[Finding], strict: bool) -> tuple[dict, list]:
    '''Returns the scores by pattern ('all' included) and the list of errors as (path, line, kind).'''

    flagged = set()
    unattributed = {}

    for finding in findings:
        matched, group = attribute_finding(finding, sites, strict)
        flagged.update(matched)

        if group:
            unattributed[finding.path, finding.line] = group
    scores = {'all': Score()}
    errors = []

    for site in sites:
        positive = site.label == 'vulnerable'
        found = site in flagged
        outcome = ('tp' if found else 'fn') if positive else ('fp' if found else 'tn')

        for score in (scores['all'], scores.setdefault(site.pattern, Score())):
            setattr(score, outcome, getattr(score, outcome) + 1)
            score.risky_flagged += found and site.label == 'risky-but-guarded'

        if outcome in ('fp', 'fn'):
            errors.append((site.path, site.line, outcome.upper()))

    for (path, line), group in sorted(unattributed.items()):
        scores['all'].fp += 1
        scores.setdefault(group, Score()).fp += 1
        errors.append((path, line, 'FP'))

    return scores, errors


def load_root_causes(path: Path) -> dict:
    '''Reads the hand-assigned causes, keyed by (dataset, tool, path, line).'''

    if not path.exists():
        return {}

    causes = {}

    with open(path, encoding='utf-8-sig', newline='') as file:
        for row in csv.DictReader(file):
            cause = row['cause'].strip().lower()

            if cause and cause not in ROOT_CAUSES:
                raise ValueError(f"{path}: unknown root cause {row['cause']!r}; use one of {ROOT_CAUSES}")

            causes[row['dataset'], row['tool'], row['path'], int(row['line'])] = cause

    return causes


def evaluate(evaluation_path: Path) -> tuple[list, list]:
    '''Scores every run of every dataset, and returns the result rows and error rows.'''

    evaluation_path = Path(evaluation_path).resolve()
    directory = evaluation_path.parent
    evaluation = yaml.safe_load(evaluation_path.read_text(encoding='utf-8'))
    causes = load_root_causes(directory / 'root_causes.csv')
    result_rows = []
    error_rows = []

    for dataset_name, dataset in evaluation['datasets'].items():
        sites = load_sites(directory / dataset['labels'])
        known_paths = {site.path for site in sites}
        known_paths |= {path for site in sites for path, _, _ in site.build_ranges}

        # Listing every source file stops a file outside the labels from matching one with the same name.
        if 'source_directory' in dataset:
            source_directory = (directory / dataset['source_directory']).resolve()
            known_paths |= {path.relative_to(source_directory).as_posix() for path in source_directory.rglob('*.py')}

        for run_name, run in dataset['runs'].items():
            findings = load_findings(directory / run['sarif'], evaluation['tools'][run['tool']], known_paths)

            # Ignored paths are dropped for every tool alike.
            findings = [
                finding for finding in findings
                if not any(fnmatch(finding.path, pattern) for pattern in evaluation.get('ignored_paths', []))
            ]

            for matching, strict in (('build or sink lines', False), ('sink call only', True)):
                scores, errors = score_findings(sites, findings, strict)

                for pattern, score in scores.items():
                    result_rows.append([
                        dataset_name, run_name, matching, pattern, score.tp, score.fp, score.fn, score.tn,
                        score.precision, score.recall, score.f1, score.risky_flagged,
                    ])

                if not strict:
                    error_rows += [
                        [dataset_name, run_name, path, line, kind, causes.get((dataset_name, run_name, path, line), '')]
                        for path, line, kind in errors
                    ]

    return result_rows, error_rows


def write_csv(path: Path, columns: list[str], rows: list) -> None:
    with open(path, 'w', encoding='utf-8', newline='') as file:
        writer = csv.writer(file)
        writer.writerow(columns)
        writer.writerows(rows)


def run_scoring(evaluation_path: Path) -> None:
    '''Writes results.csv and errors.csv beside the evaluation file, and prints a summary.'''

    result_rows, error_rows = evaluate(evaluation_path)
    directory = Path(evaluation_path).resolve().parent
    write_csv(directory / 'results.csv', RESULT_COLUMNS, result_rows)
    write_csv(directory / 'errors.csv', ERROR_COLUMNS, error_rows)

    for dataset, run, matching, pattern, tp, fp, fn, tn, precision, recall, f1, risky_flagged in result_rows:
        if pattern == 'all':
            print(f'{dataset} / {run} ({matching}): TP {tp}, FP {fp}, FN {fn}, TN {tn}')
            print(f'  precision {precision}, recall {recall}, F1 {f1}, risky-but-guarded flagged {risky_flagged}')

    uncaused = sum(not row[-1] for row in error_rows)
    print(f'\n{len(error_rows)} errors, {uncaused} without a root cause')
    print(f'Written: {directory / "results.csv"}')
    print(f'Written: {directory / "errors.csv"}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)

    template = commands.add_parser('template', help='write a blank label sheet')
    template.add_argument('source_directory', type=Path)
    template.add_argument('labels_path', type=Path)

    score = commands.add_parser('score', help='score SARIF files against the labels')
    score.add_argument('evaluation_path', type=Path, nargs='?', default=EVALUATION_PATH)

    arguments = parser.parse_args()

    try:
        if arguments.command == 'template':
            count = write_template(arguments.source_directory, arguments.labels_path, load_config())
            print(f'Wrote {count} sites to {arguments.labels_path}')
        else:
            run_scoring(arguments.evaluation_path)
    except (OSError, ValueError) as error:
        parser.exit(1, f'error: {error}\n')


if __name__ == '__main__':
    main()
