from dataclasses import dataclass

from query_model import Hole, Literal, choose, get_holes, is_trusted


# Two names for the same list are not linked, so a change through one is not seen through the other.
@dataclass(frozen=True, eq=False)
class ListValue:
    items: tuple


# A known constant that is not a string, such as None, a number or a class attribute's list.
@dataclass(frozen=True, eq=False)
class Constant:
    value: object


# A value that may be None. When it is not, each witness has been proven to be allow-listed.
@dataclass(frozen=True, eq=False)
class Tracked:
    value: object
    witnesses: tuple = ()


NONE = Constant(None)


def wrap(constant: object) -> object:
    '''Returns the value for a Python constant.'''

    if isinstance(constant, str):
        return Literal(constant)

    return NONE if constant is None else Constant(constant)


def strip(value: object) -> object:
    '''Returns a value without its guard information.'''

    return value.value if isinstance(value, Tracked) else value


def get_witnesses(value: object) -> tuple:
    '''Returns what a value proves when it is not None.'''

    return value.witnesses if isinstance(value, Tracked) else ()


def get_templates(value: object) -> tuple:
    '''Returns the templates a value is made of.'''

    value = strip(value)

    if isinstance(value, Constant):
        return ()

    return value.items if isinstance(value, ListValue) else (value,)


def get_origins(value: object) -> frozenset:
    '''Returns the function parameters that a value depends on.'''

    return frozenset().union(*[hole.origins for template in get_templates(value) for hole in get_holes(template)])


def get_untrusted_origins(value: object) -> frozenset:
    '''Returns the origins of the parts of a value that have not been proven harmless.'''

    return frozenset().union(*[
        hole.origins for template in get_templates(value) for hole in get_holes(template) if not hole.trusted
    ])


def is_value_trusted(value: object) -> bool:
    '''Determines if nothing untrusted can be part of a value.'''

    return all(map(is_trusted, get_templates(value)))


def as_template(value: object, name: str = 'value', line: int = 0) -> object:
    '''Returns a value as a string template.'''

    value = strip(value)

    if isinstance(value, Constant):
        if value.value is None or isinstance(value.value, (int, float)):
            return Literal(str(value.value))

        return Hole(name, line, flags=('configuration',), trusted=True)

    if isinstance(value, ListValue):
        return Hole(name, line, get_origins(value), ('list used as text',), is_value_trusted(value))

    return value


def intersect(witness_groups: list[tuple]) -> tuple:
    '''Returns the witnesses present in every group, compared by identity.'''

    if not witness_groups:
        return ()

    first, *others = witness_groups

    return tuple(witness for witness in first if all(any(witness is other for other in group) for group in others))


def merge_lists(lists: list[ListValue]) -> ListValue:
    '''Combines the lists left by alternative paths, marking what only some of them added.'''

    length = 0

    while all(len(value.items) > length for value in lists) and all(
        value.items[length] == lists[0].items[length] for value in lists
    ):
        length += 1

    remainders = list(dict.fromkeys(value.items[length:] for value in lists))

    if len(remainders) == 1:
        added = remainders[0]
    elif max(map(len, remainders)) == 1:
        added = (choose([remainder[0] if remainder else Literal('') for remainder in remainders]),)
    else:
        added = tuple(choose([item, Literal('')]) for remainder in remainders for item in remainder)

    return ListValue(lists[0].items[:length] + added)


def combine(values: list, name: str = 'value') -> object:
    '''Combines the values that alternative paths produce.'''

    if all(value is values[0] for value in values):
        return values[0]

    present = [value for value in values if value is not NONE]

    if not present:
        return NONE

    witnesses = intersect([get_witnesses(value) for value in present])
    stripped = [strip(value) for value in present]

    if all(value is stripped[0] for value in stripped):
        combined = stripped[0]
    elif all(isinstance(value, ListValue) for value in stripped):
        combined = merge_lists(stripped)
    else:
        combined = choose([as_template(value, name) for value in stripped])

    # A value that is sometimes None must stay open to an `is None` test.
    may_be_none = len(present) < len(values) or any(isinstance(value, Tracked) for value in values)

    return Tracked(combined, witnesses) if may_be_none or witnesses else combined
