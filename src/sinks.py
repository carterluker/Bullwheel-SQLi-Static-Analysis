import ast
from pathlib import Path


def find_method_calls(
    project_path: str,
    method_names: list[str],
    ignored_receivers: list[str] = [],
    ignored_class_name: str | None = None,
) -> list[tuple[Path, int, str]]:
    '''Returns the file, line and method name of each call of the given methods in the project directory.'''

    method_calls = []

    # Search only Python source files, including those in subdirectories.
    for source_path in Path(project_path).rglob('*.py'):

        parsed_file = ast.parse(source_path.read_text(encoding='utf-8'), filename=str(source_path))

        # Every node inside the ignored class, if this file defines it.
        ignored_nodes = {
            inner_node
            for node in ast.walk(parsed_file)
            if isinstance(node, ast.ClassDef) and node.name == ignored_class_name
            for inner_node in ast.walk(node)
        }

        for node in ast.walk(parsed_file):

            # A method call, such as `database.sql(...)`.
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)) or node in ignored_nodes:
                continue

            # The receiver is the expression before the method, such as `database` or `frappe.db`.
            if node.func.attr in method_names and ast.unparse(node.func.value) not in ignored_receivers:
                method_calls.append((source_path, node.lineno, node.func.attr))

    return sorted(method_calls)


def get_wrapper_sinks(project_path: str, sink_method: str, ignored_receivers: list[str]) -> list[tuple[Path, int, str]]:
    '''Returns the location of each call of the pymssql wrapper's SQL sink method.'''

    return find_method_calls(project_path, [sink_method], ignored_receivers=ignored_receivers)


def get_wrapper_bypasses(project_path: str, pymssql_methods: list[str], wrapper_class_name: str) -> list[tuple[Path, int, str]]:
    '''Returns the location of each direct pymssql call made outside the wrapper class.'''

    return find_method_calls(project_path, pymssql_methods, ignored_class_name=wrapper_class_name)
