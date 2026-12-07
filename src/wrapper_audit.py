import ast
from dataclasses import dataclass
from pathlib import Path

from sinks import PARAMETERS_KEYWORDS, QUERY_KEYWORDS, get_argument


@dataclass(frozen=True)
class AuditResult:
    line: int
    function_name: str
    passed: bool
    reason: str


def get_names(expression: ast.AST) -> set[str]:
    '''Returns every variable name used in an expression.'''

    return {node.id for node in ast.walk(expression) if isinstance(node, ast.Name)}


def formats_a_string(expression: ast.expr) -> bool:
    '''Determines if an expression builds a string by formatting.'''

    return any(
        isinstance(node, ast.JoinedStr)
        or (isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod))
        or (isinstance(node, ast.Attribute) and node.attr in ('format', 'join'))
        for node in ast.walk(expression)
    )


def check_execute_call(call: ast.Call, function: ast.FunctionDef) -> str | None:
    '''Returns why a call may let values reach the query text, or None when it is safe.'''

    parameter_names = {
        parameter.arg for parameter in function.args.posonlyargs + function.args.args + function.args.kwonlyargs
    }
    rebound_names = {
        node.id for node in ast.walk(function) if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load)
    }
    query = get_argument(call, QUERY_KEYWORDS, 0)
    parameters = get_argument(call, PARAMETERS_KEYWORDS, 1)

    # A literal query is safe. Otherwise it must be the caller's query, passed through untouched.
    if not isinstance(query, ast.Constant):
        if not (isinstance(query, ast.Name) and query.id in parameter_names):
            return 'the query is not a parameter of the method'
        if query.id in rebound_names:
            return 'the query is modified before it is executed'

    if parameters is None:
        return None

    if formats_a_string(parameters) or not get_names(parameters) <= parameter_names - get_names(query):
        return 'the query parameters are not passed through separately'

    # Reassigning the parameters may only rearrange what the caller passed.
    for node in ast.walk(function):
        if isinstance(node, ast.Assign) and any(get_names(target) & get_names(parameters) for target in node.targets):
            if formats_a_string(node.value) or not get_names(node.value) <= parameter_names:
                return 'the query parameters are rebuilt before they are passed on'

    return None


def audit_wrapper(wrapper_path: Path, class_name: str, pymssql_methods: list[str]) -> list[AuditResult]:
    '''Checks that every pymssql call in the wrapper class keeps parameters out of the query text.'''

    parsed_file = ast.parse(Path(wrapper_path).read_text(encoding='utf-8'), filename=str(wrapper_path))

    functions = [
        item
        for node in ast.walk(parsed_file) if isinstance(node, ast.ClassDef) and node.name == class_name
        for item in node.body if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]

    results = []

    for function in functions:
        for node in ast.walk(function):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in pymssql_methods:
                reason = check_execute_call(node, function)
                results.append(AuditResult(node.lineno, function.name, reason is None, reason or 'passed'))

    # Finding nothing to check means the wrapper's behavior is unconfirmed, not safe.
    if not results:
        results.append(AuditResult(0, class_name, False, 'no pymssql calls found in the wrapper class'))

    return results
