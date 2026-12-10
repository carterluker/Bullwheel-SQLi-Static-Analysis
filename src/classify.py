import re
from dataclasses import dataclass, field

from query_model import Choice, Concatenation, Hole, Literal, Repeat


# Positions from most to least dangerous.
POSITIONS = ('statement', 'identifier', 'keyword', 'unquoted value', 'quoted literal')

# Tokens after which a hole is read as a value or as an identifier.
BEFORE_VALUE = (
    '=', '<', '>', '(', '+', '-', '*', '/', 'LIKE', 'IN', 'OFFSET', 'NEXT', 'TOP', 'VALUES', 'BETWEEN',
)
BEFORE_IDENTIFIER = (',', '.', 'SELECT', 'FROM', 'JOIN', 'INTO', 'UPDATE', 'TABLE', 'BY', 'AS', 'WHERE', 'ON')

TOKEN = re.compile(r"%s|%d|--[^\n]*|''|\w+|\S")


# The reading position in a query: inside quotes or brackets, and what came last.
@dataclass(frozen=True)
class State:
    quoted: bool = False
    bracketed: bool = False
    previous: str = 'start'


@dataclass
class Classification:
    positions: dict = field(default_factory=dict)
    quoted_placeholder: bool = False
    dynamic_execution: bool = False
    like_placeholder: bool = False


def get_token_class(token: str) -> str:
    '''Returns how a token affects what may follow it.'''

    if token == ';':
        return 'start'

    if token.upper() in BEFORE_VALUE:
        return 'value'

    if token.upper() in BEFORE_IDENTIFIER:
        return 'identifier'

    return 'keyword'


def read_text(text: str, state: State, classification: Classification) -> State:
    '''Advances the state over constant query text.'''

    quoted, bracketed, previous = state.quoted, state.bracketed, state.previous
    previous_token = ''

    for token in TOKEN.findall(text):
        if quoted:
            if token == "'":
                quoted = False
            elif token in ('%s', '%d'):
                classification.quoted_placeholder = True
        elif bracketed:
            bracketed = token != ']'
        elif token == "'":
            quoted = True
        elif token in ('[', '"'):
            bracketed = True
        elif token != "''" and not token.startswith('--'):
            if token.upper() in ('EXEC', 'EXECUTE', 'SP_EXECUTESQL'):
                classification.dynamic_execution = True

            if token == '%s' and previous_token.upper() == 'LIKE':
                classification.like_placeholder = True

            previous = get_token_class(token)
            previous_token = token

    return State(quoted, bracketed, previous)


def get_position(state: State) -> str:
    '''Returns the position of a hole read in a state.'''

    if state.quoted:
        return 'quoted literal'

    if state.bracketed:
        return 'identifier'

    return {'start': 'statement', 'value': 'unquoted value', 'identifier': 'identifier'}.get(state.previous, 'keyword')


def walk(template: object, states: set[State], classification: Classification) -> set[State]:
    '''Reads a template from each possible state, noting the position of every untrusted hole.'''

    if isinstance(template, Literal):
        return {read_text(template.text, state, classification) for state in states}

    if isinstance(template, Concatenation):
        for part in template.parts:
            states = walk(part, states, classification)

        return states

    if isinstance(template, Choice):
        return set().union(*[walk(option, states, classification) for option in template.options])

    if isinstance(template, Repeat):
        once = walk(template.item, states, classification)
        again = walk(template.item, walk(Literal(template.separator), once, classification), classification)

        # The item may appear any number of times, including none.
        return states | once | again

    if isinstance(template, Hole) and not template.trusted:
        found = classification.positions.setdefault(template, set())
        found.update(get_position(state) for state in states)

    # The text of a hole is unknown, so what follows it is read cautiously.
    return {State(state.quoted, state.bracketed, 'keyword') for state in states}


def classify(template: object) -> Classification:
    '''Returns where each untrusted hole sits and which risky constructs the query holds.'''

    classification = Classification()
    walk(template, {State()}, classification)

    # Report the most dangerous position that a hole can take.
    classification.positions = {
        hole: min(found, key=POSITIONS.index) for hole, found in classification.positions.items()
    }

    return classification
