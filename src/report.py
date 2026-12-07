import ast
import csv
from pathlib import Path

from sinks import SinkRecord


SITE_COLUMNS = ['path', 'line', 'column', 'kind', 'method', 'class', 'function', 'query', 'parameters']


def write_site_csv(records: list[SinkRecord], csv_path: Path, project_path: Path) -> None:
    '''Writes one row for each sink site, with paths relative to the project directory.'''

    with open(csv_path, 'w', encoding='utf-8', newline='') as file:
        writer = csv.writer(file)
        writer.writerow(SITE_COLUMNS)

        for record in records:
            writer.writerow([
                record.path.relative_to(project_path).as_posix(),
                record.line,
                record.column,
                record.kind,
                record.method_name,
                record.enclosing_class,
                record.enclosing_function,
                ast.unparse(record.query_expression) if record.query_expression else '',
                ast.unparse(record.parameters_expression) if record.parameters_expression else '',
            ])
