import ast

from query_model import Hole, Literal, choose
from values import NONE, Constant, ListValue, Tracked, get_witnesses, is_value_trusted, strip


# Environment key for the values proven allow-listed on the current path.
PROVEN = '#proven'

# Environment key for (narrowed value, original value) pairs.
NARROWED = '#narrowed'


def narrow(name: str, narrowed: object, environment: dict) -> None:
    '''Replaces a variable with a narrower value, remembering what it was.'''

    environment[NARROWED] = environment.get(NARROWED, ()) + ((narrowed, environment[name]),)
    environment[name] = narrowed


def widen(values: list, pairs: tuple) -> object | None:
    '''Returns the value that all the others were narrowed from, if there is one.'''

    parents = {id(narrowed): original for narrowed, original in pairs}

    def comes_from(value: object, original: object) -> bool:
        while value is not original and id(value) in parents:
            value = parents[id(value)]

        return value is original

    return next((candidate for candidate in values if all(comes_from(value, candidate) for value in values)), None)


def get_static_value(value: object) -> tuple[bool, object]:
    '''Returns whether a value is fully known, and what it is.'''

    if isinstance(value, Literal):
        return True, value.text

    if isinstance(value, Constant):
        return True, value.value

    return False, None


def get_truth(value: object) -> bool | None:
    '''Returns the truthiness of a value, or None when it cannot be told.'''

    known, constant = get_static_value(value)

    if known:
        return bool(constant)

    if isinstance(value, ListValue):
        if not value.items:
            return False

        # A plain literal item is always there, so the list cannot be empty.
        if any(isinstance(item, Literal) and item.text for item in value.items):
            return True

    return None


def prove(witnesses: tuple, environment: dict, line: int) -> None:
    '''Marks values as allow-listed, along with every name that holds one of them.'''

    environment[PROVEN] = environment.get(PROVEN, ()) + witnesses

    for name, value in list(environment.items()):
        if not name.startswith('#') and any(value is witness for witness in witnesses) and not is_value_trusted(value):
            narrow(name, Hole(name, line, flags=('allow-listed',), trusted=True), environment)


def limit_to(name: str, constants: list, environment: dict, line: int) -> None:
    '''Narrows a variable to the constants it was just compared against.'''

    if name not in environment or not constants or not all(isinstance(constant, str) for constant in constants):
        return

    environment[PROVEN] = environment.get(PROVEN, ()) + (environment[name],)
    narrowed = choose([Literal(constant) for constant in sorted(constants)])

    # Too many alternatives are summarized, but all of them are still constants.
    if isinstance(narrowed, Hole):
        narrowed = Hole(name, line, flags=('allow-listed',), trusted=True)

    narrow(name, narrowed, environment)


def assume_none_test(evaluator, test: ast.Compare, environment: dict, truth: bool) -> dict | None:
    '''Applies `x is None` or `x is not None`.'''

    value = evaluator.evaluate(test.left, environment)
    expects_none = isinstance(test.ops[0], ast.Is) == truth

    if value is NONE:
        return environment if expects_none else None

    # A literal, constant or list is certainly not None.
    if isinstance(value, (Literal, Constant, ListValue)):
        return None if expects_none else environment

    if not expects_none and evaluator.specification['analysis']['guards']:
        prove(get_witnesses(value), environment, test.lineno)

    return environment


def assume_comparison(evaluator, test: ast.Compare, environment: dict, truth: bool) -> dict | None:
    '''Applies `==`, `!=`, `in` or `not in`.'''

    operation = test.ops[0]
    left = evaluator.evaluate(test.left, environment)
    right = evaluator.evaluate(test.comparators[0], environment)
    left_known, left_constant = get_static_value(left)
    right_known, right_constant = get_static_value(right)
    membership = isinstance(operation, (ast.In, ast.NotIn))

    # Whether this branch is the one where the two sides match.
    matches = isinstance(operation, (ast.Eq, ast.In)) == truth

    if isinstance(right, ListValue) and all(isinstance(item, Literal) for item in right.items):
        right_known, right_constant = True, tuple(item.text for item in right.items)

    if left_known and right_known:
        found = left_constant in right_constant if membership else left_constant == right_constant
        return environment if found == matches else None

    name = test.left.id if isinstance(test.left, ast.Name) else None

    if not evaluator.specification['analysis']['guards']:
        return environment

    if matches and name and right_known:
        # Membership in a string is a substring test, which proves nothing.
        if not membership:
            limit_to(name, [right_constant], environment, test.lineno)
        elif not isinstance(right_constant, str):
            limit_to(name, list(right_constant), environment, test.lineno)

    # A key found in a trusted mapping is allow-listed.
    elif matches and membership and isinstance(strip(right), Hole) and 'configuration mapping' in strip(right).flags:
        prove((left,), environment, test.lineno)

    return environment


def assume_all(evaluator, tests: list[ast.expr], environment: dict, truth: bool) -> dict | None:
    '''Applies several conditions that must all have the same truth.'''

    for test in tests:
        environment = assume(evaluator, test, environment, truth)

        if environment is None:
            break

    return environment


def assume(evaluator, test: ast.expr, environment: dict, truth: bool) -> dict | None:
    '''Returns the environment where a condition has the given truth, or None when it cannot.'''

    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return assume(evaluator, test.operand, environment, not truth)

    if isinstance(test, ast.BoolOp):
        if isinstance(test.op, ast.And) == truth:
            return assume_all(evaluator, test.values, environment, truth)

        # Any one of the conditions may decide it, after all those before it did not.
        paths = []

        for position, value in enumerate(test.values):
            path = assume_all(evaluator, test.values[:position], dict(environment), not truth)

            if path is not None:
                paths.append(assume(evaluator, value, path, truth))

        return evaluator.merge(paths)

    if isinstance(test, ast.Compare) and len(test.ops) == 1:
        operation = test.ops[0]
        comparator = test.comparators[0]

        if isinstance(operation, (ast.Is, ast.IsNot)) and isinstance(comparator, ast.Constant) and comparator.value is None:
            return assume_none_test(evaluator, test, environment, truth)

        if isinstance(operation, (ast.Eq, ast.NotEq, ast.In, ast.NotIn)):
            return assume_comparison(evaluator, test, environment, truth)

    value = evaluator.evaluate(test, environment)
    known = get_truth(value)

    if known is not None:
        return environment if known == truth else None

    if truth and isinstance(value, Tracked) and evaluator.specification['analysis']['guards']:
        prove(value.witnesses, environment, test.lineno)

    return environment
