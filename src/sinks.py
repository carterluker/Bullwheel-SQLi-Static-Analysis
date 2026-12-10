import ast
from collections.abc import Iterator
from dataclasses import dataclass
from fnmatch import fnmatch
from pathlib import Path


# The keyword names that wrapper and pymssql methods give the query and its parameters.
QUERY_KEYWORDS = ('query', 'operation', 'procname')
PARAMETERS_KEYWORDS = ('values', 'params', 'params_seq', 'parameters')


@dataclass(frozen=True)
class SinkRecord:
    path: Path
    line: int
    end_line: int
    column: int
    method_name: str
    enclosing_class: str | None
    enclosing_function: str | None
    query_expression: ast.expr | None
    parameters_expression: ast.expr | None
    kind: str


def walk_with_context(
    node: ast.AST,
    class_name: str | None = None,
    function_name: str | None = None,
) -> Iterator[tuple[ast.AST, str | None, str | None]]:
    '''Yields every node with the names of the class and function that enclose it.'''

    for child in ast.iter_child_nodes(node):
        yield child, class_name, function_name

        if isinstance(child, ast.ClassDef):
            yield from walk_with_context(child, child.name, None)
        elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield from walk_with_context(child, class_name, child.name)
        else:
            yield from walk_with_context(child, class_name, function_name)


def get_argument(call: ast.Call, keyword_names: tuple[str, ...], position: int) -> ast.expr | None:
    '''Returns a call argument passed by one of the keyword names or at the position.'''

    for keyword in call.keywords:
        if keyword.arg in keyword_names:
            return keyword.value

    return call.args[position] if len(call.args) > position else None


def find_method_calls(
    project_path: Path,
    method_names: list[str],
    kind: str,
    excluded_files: list[str],
    ignored_receivers: list[str] = [],
    ignored_class_name: str | None = None,
) -> list[SinkRecord]:
    '''Returns a record for each call of the given methods in the project directory.'''

    records = []

    # Search only Python source files, including those in subdirectories.
    for source_path in Path(project_path).rglob('*.py'):

        if any(fnmatch(source_path.name, pattern) for pattern in excluded_files):
            continue

        parsed_file = ast.parse(source_path.read_text(encoding='utf-8'), filename=str(source_path))

        for node, class_name, function_name in walk_with_context(parsed_file):

            # A method call, such as `database.sql(...)`.
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
                continue

            if node.func.attr not in method_names:
                continue

            # The receiver is the expression before the method, such as `database` or `frappe.db`.
            if ast.unparse(node.func.value) in ignored_receivers:
                continue

            if ignored_class_name and class_name == ignored_class_name:
                continue

            records.append(SinkRecord(
                path=source_path,
                line=node.lineno,
                end_line=node.end_lineno,
                column=node.col_offset + 1,
                method_name=node.func.attr,
                enclosing_class=class_name,
                enclosing_function=function_name,
                query_expression=get_argument(node, QUERY_KEYWORDS, 0),
                parameters_expression=get_argument(node, PARAMETERS_KEYWORDS, 1),
                kind=kind,
            ))

    return sorted(records, key=lambda record: (record.path, record.line, record.column))


def get_wrapper_sinks(project_path: Path, specification: dict) -> list[SinkRecord]:
    '''Returns a record for each call of the pymssql wrapper's SQL sink method.'''

    return find_method_calls(
        project_path,
        [specification['wrapper_sink_method']],
        'wrapper',
        specification['excluded_files'],
        ignored_receivers=specification['ignored_receivers'],
    )


def get_wrapper_bypasses(project_path: Path, specification: dict) -> list[SinkRecord]:
    '''Returns a record for each direct pymssql call made outside the wrapper class.'''

    return find_method_calls(
        project_path,
        specification['pymssql_methods'],
        'bypass',
        specification['excluded_files'],
        ignored_class_name=specification['wrapper_class_name'],
    )
