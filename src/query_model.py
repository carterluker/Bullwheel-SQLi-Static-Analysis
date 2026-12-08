from collections.abc import Iterator
from dataclasses import dataclass


# Alternatives beyond this many are summarized by a single hole.
MAXIMUM_OPTIONS = 8


@dataclass(frozen=True)
class Literal:
    text: str


@dataclass(frozen=True)
class Hole:
    expression: str
    line: int
    parameters: frozenset = frozenset()
    flags: tuple = ()
    trusted: bool = False


@dataclass(frozen=True)
class Concatenation:
    parts: tuple


@dataclass(frozen=True)
class Choice:
    options: tuple


@dataclass(frozen=True)
class Repeat:
    item: object
    separator: str = ''


EMPTY = Literal('')


def get_children(template: object) -> tuple:
    '''Returns the templates directly inside a template.'''

    if isinstance(template, Concatenation):
        return template.parts

    if isinstance(template, Choice):
        return template.options

    return (template.item,) if isinstance(template, Repeat) else ()


def get_holes(template: object) -> Iterator[Hole]:
    '''Yields every hole in a template.'''

    if isinstance(template, Hole):
        yield template

    for child in get_children(template):
        yield from get_holes(child)


def concatenate(*templates: object) -> object:
    '''Joins templates end to end, merging neighbouring literal text.'''

    parts = []

    for template in templates:
        for part in template.parts if isinstance(template, Concatenation) else (template,):
            if part == EMPTY:
                continue

            if parts and isinstance(part, Literal) and isinstance(parts[-1], Literal):
                parts[-1] = Literal(parts[-1].text + part.text)
            else:
                parts.append(part)

    if not parts:
        return EMPTY

    return parts[0] if len(parts) == 1 else Concatenation(tuple(parts))


def choose(templates: list) -> object:
    '''Combines alternative templates, summarizing them when there are too many.'''

    options = []

    for template in templates:
        for option in template.options if isinstance(template, Choice) else (template,):
            if option not in options:
                options.append(option)

    if len(options) == 1:
        return options[0]

    if len(options) <= MAXIMUM_OPTIONS:
        return Choice(tuple(options))

    holes = [hole for option in options for hole in get_holes(option)]

    return Hole(
        'alternatives',
        min((hole.line for hole in holes), default=0),
        frozenset().union(*[hole.parameters for hole in holes]),
        ('too many alternatives', *sorted({flag for hole in holes for flag in hole.flags})),
        all(is_trusted(option) for option in options),
    )


def is_trusted(template: object) -> bool:
    '''Determines if every hole in a template has been proven harmless.'''

    return all(hole.trusted for hole in get_holes(template))


def render(template: object) -> str:
    '''Writes a template as text: {hole}, (either|or), [optional] and <repeated, ...>.'''

    if isinstance(template, Literal):
        return template.text

    if isinstance(template, Hole):
        return f'{{{template.expression}}}'

    if isinstance(template, Concatenation):
        return ''.join(map(render, template.parts))

    if isinstance(template, Repeat):
        return f'<{render(template.item)}{template.separator}...>'

    present = '|'.join(render(option) for option in template.options if option != EMPTY)

    return f'[{present}]' if EMPTY in template.options else f'({present})'
