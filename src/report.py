import ast
import csv
import json
from dataclasses import dataclass, field
from pathlib import Path

from callers import SourceTracer, Trace
from classify import classify
from evaluator import build_query_models, find_enclosing_function
from project_index import ProjectIndex, ResolvedFunction
from query_model import get_holes, render
from sinks import SinkRecord
from wrapper_audit import AuditResult


SITE_COLUMNS = ['path', 'line', 'end_line', 'column', 'kind', 'method', 'class', 'function', 'query', 'parameters']
FINDING_COLUMNS = [
    'path', 'line', 'column', 'kind', 'verdict', 'severity', 'reason', 'position', 'source', 'classes', 'query',
]

SEVERITIES = ('high', 'medium', 'note')
SARIF_LEVELS = {'high': 'error', 'medium': 'warning', 'note': 'note'}

# Halfond, Viegas and Orso attack types that each position allows.
ATTACK_TYPES = {
    'statement': ['piggy-backed queries', 'tautologies', 'union queries', 'inference'],
    'keyword': ['piggy-backed queries', 'tautologies', 'union queries', 'inference'],
    'unquoted value': ['tautologies', 'union queries', 'piggy-backed queries', 'inference'],
    'identifier': ['illegal/logically incorrect queries', 'union queries'],
    'quoted literal': ['tautologies', 'union queries'],
    'unclassified': ['not classified'],
}


# One reason that a sink site is reported.
@dataclass(frozen=True)
class Issue:
    severity: str
    rule: str
    message: str
    position: str = ''
    source: str = ''
    steps: tuple = ()


@dataclass
class SiteResult:
    record: SinkRecord
    classes: list
    queries: list
    flags: list
    issues: list = field(default_factory=list)
    reason: str = ''

    @property
    def severity(self) -> str:
        '''Returns the worst severity among the issues.'''

        return min((issue.severity for issue in self.issues), key=SEVERITIES.index, default='')

    @property
    def verdict(self) -> str:
        '''Returns 'finding' when something is wrong, and 'safe' otherwise.'''

        return 'finding' if any(issue.severity != 'note' for issue in self.issues) else 'safe'


def get_severity(trace: Trace, position: str) -> str:
    '''Rates an untrusted value by where it came from and where it lands.'''

    if trace.kind == 'unknown' or trace.escaped or position == 'quoted literal':
        return 'medium'

    return 'high'


def describe_hole(hole, position: str, trace: Trace) -> Issue:
    '''Creates the issue for one source reaching one hole.'''

    origin = 'request data' if trace.kind == 'direct' else 'data of unknown origin'
    message = f'{origin} from {trace.source} reaches {hole.expression} as {position}'

    if trace.escaped:
        message += ', escaped for MariaDB rather than SQL Server'

    if trace.allow_guest:
        message += ', without a login'

    return Issue(get_severity(trace, position), 'sql-injection', message, position, trace.source, trace.steps)


def analyze_site(
    record: SinkRecord,
    models: dict,
    parameter_origins: frozenset,
    index: ProjectIndex,
    tracer: SourceTracer,
) -> SiteResult:
    '''Decides what is wrong with one sink site, across every class that runs it.'''

    module = next(module for module in index.modules.values() if module.path == record.path)
    node = find_enclosing_function(module, record.line)
    function = None

    if node:
        class_name = f'{module.name}.{record.enclosing_class}' if record.enclosing_class else None
        function = ResolvedFunction(module.name, class_name, node)

    holes = [hole for template in models.values() for hole in get_holes(template)]
    result = SiteResult(
        record,
        sorted(name.rsplit('.', 1)[-1] for name in models if name),
        list(dict.fromkeys(render(template) for template in models.values())),
        sorted({flag for hole in holes for flag in hole.flags}),
    )
    issues = []
    like_placeholder = False

    for template in dict.fromkeys(models.values()):
        classification = classify(template)
        like_placeholder = like_placeholder or classification.like_placeholder

        for hole, position in classification.positions.items():
            if not tracer.specification['analysis']['classification']:
                position = 'unclassified'

            issues += [describe_hole(hole, position, trace) for trace in tracer.trace_origins(hole.origins, function)]

        if classification.quoted_placeholder:
            issues.append(Issue('medium', 'quoted-placeholder', 'a placeholder is written inside quotes'))

        if classification.dynamic_execution:
            issues.append(Issue('note', 'dynamic-execution', 'the query uses EXEC; review it by hand'))

    # Parameter binding keeps the value out of the SQL, but LIKE still reads its wildcards.
    if like_placeholder and any(trace.kind == 'direct' for trace in tracer.trace_origins(parameter_origins, function)):
        issues.append(Issue('note', 'like-wildcard', 'request data reaches LIKE, where wildcards still apply'))

    if record.kind == 'bypass':
        issues.append(Issue('medium', 'wrapper-bypass', f'{record.method_name}() bypasses the wrapper'))

    # The same hole in several class variants is one issue.
    unique_issues = {(issue.rule, issue.message): issue for issue in issues}
    result.issues = sorted(unique_issues.values(), key=lambda issue: SEVERITIES.index(issue.severity))

    if result.verdict == 'finding':
        result.reason = '; '.join(issue.message for issue in result.issues)
        return result

    cleared = sorted({flag for hole in holes if hole.trusted for flag in hole.flags})

    if any(not hole.trusted for hole in holes):
        result.reason = 'only constants reach it from its callers'
    elif cleared:
        result.reason = f"variable parts cleared: {', '.join(cleared)}"
    else:
        result.reason = 'constant query'

    result.reason = '; '.join([result.reason, *[issue.message for issue in result.issues]])

    return result


def build_site_results(records: list[SinkRecord], index: ProjectIndex, specification: dict) -> list[SiteResult]:
    '''Analyzes every sink site.'''

    parameter_origins = {}
    tracer = SourceTracer(index, specification)

    return [
        analyze_site(record, models, parameter_origins.get(record, frozenset()), index, tracer)
        for record, models in build_query_models(records, index, specification, parameter_origins)
    ]


def write_site_csv(records: list[SinkRecord], csv_path: Path, project_path: Path) -> None:
    '''Writes one row for each sink site, with paths relative to the project directory.'''

    with open(csv_path, 'w', encoding='utf-8', newline='') as file:
        writer = csv.writer(file)
        writer.writerow(SITE_COLUMNS)

        for record in records:
            writer.writerow([
                record.path.relative_to(project_path).as_posix(),
                record.line,
                record.end_line,
                record.column,
                record.kind,
                record.method_name,
                record.enclosing_class,
                record.enclosing_function,
                ast.unparse(record.query_expression) if record.query_expression else '',
                ast.unparse(record.parameters_expression) if record.parameters_expression else '',
            ])


def write_findings_csv(results: list[SiteResult], csv_path: Path, project_path: Path) -> None:
    '''Writes the verdict for every sink site, including the safe ones.'''

    with open(csv_path, 'w', encoding='utf-8', newline='') as file:
        writer = csv.writer(file)
        writer.writerow(FINDING_COLUMNS)

        for result in results:
            writer.writerow([
                result.record.path.relative_to(project_path).as_posix(),
                result.record.line,
                result.record.column,
                result.record.kind,
                result.verdict,
                result.severity,
                result.reason,
                ', '.join(dict.fromkeys(issue.position for issue in result.issues if issue.position)),
                ', '.join(dict.fromkeys(issue.source for issue in result.issues if issue.source)),
                ', '.join(result.classes),
                ' || '.join(result.queries),
            ])


def get_location(path: Path, line: int, project_path: Path, column: int = 1) -> dict:
    '''Returns a SARIF physical location.'''

    uri = path.relative_to(project_path).as_posix() if path.is_relative_to(project_path) else path.name

    return {
        'physicalLocation': {
            'artifactLocation': {'uri': uri},
            'region': {'startLine': max(line, 1), 'startColumn': column},
        }
    }


def build_sarif_result(result: SiteResult, issue: Issue, project_path: Path) -> dict:
    '''Returns the SARIF entry for one issue at one sink.'''

    record = result.record
    entry = {
        'ruleId': issue.rule,
        'level': SARIF_LEVELS[issue.severity],
        'message': {'text': issue.message},
        'locations': [get_location(record.path, record.line, project_path, record.column)],
        'properties': {
            'severity': issue.severity,
            'queries': result.queries,
            'classes': result.classes,
            'position': issue.position,
            'attackTypes': ATTACK_TYPES.get(issue.position, []),
            'explanationFlags': result.flags,
        },
    }

    if issue.steps:
        sink_step = {
            'location': {
                **get_location(record.path, record.line, project_path, record.column),
                'message': {'text': f'{record.method_name}() runs the query'},
            }
        }
        steps = [
            {'location': {**get_location(step.path, step.line, project_path), 'message': {'text': step.message}}}
            for step in issue.steps
        ]
        entry['codeFlows'] = [{'threadFlows': [{'locations': [*steps, sink_step]}]}]

    return entry


def build_sarif(results: list[SiteResult], audit_results: list[AuditResult], wrapper_path: Path, project_path: Path) -> dict:
    '''Returns the findings as a SARIF 2.1.0 log.'''

    entries = [build_sarif_result(result, issue, project_path) for result in results for issue in result.issues]
    entries += [
        {
            'ruleId': 'unsafe-wrapper',
            'level': 'error',
            'message': {'text': f'{audit.function_name}(): {audit.reason}'},
            'locations': [get_location(wrapper_path, audit.line, project_path)],
        }
        for audit in audit_results if not audit.passed
    ]
    rules = sorted({entry['ruleId'] for entry in entries})

    return {
        '$schema': 'https://json.schemastore.org/sarif-2.1.0.json',
        'version': '2.1.0',
        'runs': [{
            'tool': {'driver': {'name': 'pymssql-static-analysis', 'rules': [{'id': rule} for rule in rules]}},
            'results': entries,
        }],
    }


def write_sarif(log: dict, sarif_path: Path) -> None:
    '''Writes a SARIF log as JSON.'''

    Path(sarif_path).write_text(json.dumps(log, indent=2), encoding='utf-8')
