import ast
import re
from string import Formatter

from conditions import NARROWED, PROVEN, assume, get_static_value, widen
from project_index import (
    UNKNOWN, ModuleInformation, ProjectIndex, ResolvedFunction, find_subclasses, resolve_attribute, resolve_call,
    resolve_name,
)
from query_model import EMPTY, Choice, Hole, Literal, Repeat, choose, concatenate
from sinks import SinkRecord
from values import (
    NONE, Constant, ListValue, Tracked, as_template, combine, get_origins, get_witnesses, intersect,
    is_value_trusted, strip, wrap,
)


FUNCTION_NODES = (ast.FunctionDef, ast.AsyncFunctionDef)

# Builtins that never change a list passed to them.
HARMLESS_CALLS = ('len', 'tuple', 'list', 'set', 'sorted', 'str', 'enumerate', 'reversed', 'isinstance')

# Calls that hand back the same elements they were given.
COPYING_CALLS = ('list', 'tuple', 'set', 'sorted', 'frozenset', 'reversed', 'dict.fromkeys')

# Methods that only read from a trusted value.
READING_METHODS = ('get', 'keys', 'values', 'items', 'lower', 'upper')

# Longest constant list that a loop is unrolled over, and deepest chain of helper calls followed.
MAXIMUM_UNROLLED = 20
MAXIMUM_DEPTH = 10

# A `%s` style placeholder in a string formatted with the `%` operator.
PERCENT_PLACEHOLDER = re.compile(r'(%%|%(?:\(\w+\))?[sdr])')


def join_items(items: tuple, separator: str) -> object:
    '''Builds the template for `separator.join(items)`.'''

    joined = []

    for position, item in enumerate(items):
        prefix = Literal(separator) if position else EMPTY

        if isinstance(item, Repeat):
            joined.append(concatenate(prefix, Repeat(item.item, separator)))
        elif isinstance(item, Choice) and EMPTY in item.options:
            joined.append(choose([concatenate(prefix, option) if option != EMPTY else EMPTY for option in item.options]))
        else:
            joined.append(concatenate(prefix, item))

    return concatenate(*joined)


def get_elements(value: ListValue) -> list:
    '''Returns the templates that can be an element of a list.'''

    return [item.item if isinstance(item, Repeat) else item for item in value.items if item != EMPTY]


class FunctionEvaluator:
    '''Runs one function body over templates, recording the query that reaches each sink.'''

    def __init__(
        self,
        index: ProjectIndex,
        specification: dict,
        module: ModuleInformation,
        receiver_class: str | None,
        sink_records: list[SinkRecord],
    ):
        self.index = index
        self.specification = specification
        self.module = module
        self.receiver_class = receiver_class
        self.sinks = {(record.line, record.column): record for record in sink_records}
        self.queries = {}
        self.parameter_origins = {}
        # Calls whose arguments the caller walk wants to see, and what each path passed.
        self.watched = {}
        self.captured = {}
        self.loop_exits = []
        self.returns = []
        self.call_stack = []

    # ─── Values ───

    def make_hole(self, expression: ast.AST, environment: dict, flag: str, trusted: bool = False) -> Hole:
        '''Creates a hole for an expression whose text is not known.'''

        names = {node.id for node in ast.walk(expression) if isinstance(node, ast.Name)}
        origins = frozenset().union(*[get_origins(environment[name]) for name in names if name in environment])

        return Hole(ast.unparse(expression), expression.lineno, origins | self.find_markers(expression), (flag,), trusted)

    def find_markers(self, expression: ast.AST) -> frozenset:
        '''Returns markers for request data read, or MariaDB escaping applied, in an expression.'''

        markers = set()

        for node in ast.walk(expression):
            if isinstance(node, ast.Attribute) and ast.unparse(node) in self.specification['sources']['request_values']:
                markers.add(f'request:{ast.unparse(node)}')
            elif isinstance(node, ast.Call) and ast.unparse(node.func) in self.specification['sanitizers']['mismatched']:
                markers.add(f'escaped:{ast.unparse(node.func)}')

        return frozenset(markers)

    def as_text(self, value: object, expression: ast.AST) -> object:
        '''Returns a value as a string template.'''

        return as_template(value, ast.unparse(expression), expression.lineno)

    def evaluate_text(self, expression: ast.expr, environment: dict) -> object:
        '''Evaluates an expression to a string template.'''

        return self.as_text(self.evaluate(expression, environment), expression)

    def look_up(self, expression: ast.Name, environment: dict) -> object:
        '''Returns the value of a local variable or module constant.'''

        if expression.id in environment:
            return environment[expression.id]

        owner_name, _, name = resolve_name(self.index, self.module, expression.id).rpartition('.')
        owner = self.index.modules.get(owner_name)
        constant = owner.constants.get(name, UNKNOWN) if owner else UNKNOWN

        if constant is UNKNOWN:
            return self.make_hole(expression, environment, 'unknown value')

        return wrap(constant)

    # ─── Expressions ───

    def evaluate(self, expression: ast.expr, environment: dict) -> object:
        '''Returns the value that an expression produces.'''

        if isinstance(expression, ast.Constant):
            return wrap(expression.value)

        if isinstance(expression, ast.Name):
            return self.look_up(expression, environment)

        if isinstance(expression, ast.NamedExpr):
            environment[expression.target.id] = value = self.evaluate(expression.value, environment)
            return value

        if isinstance(expression, ast.JoinedStr):
            return concatenate(*[self.evaluate_text(part, environment) for part in expression.values])

        if isinstance(expression, ast.FormattedValue):
            text = self.evaluate_text(expression.value, environment)
            plain = expression.conversion == -1 and expression.format_spec is None
            return text if plain else self.make_hole(expression.value, environment, 'formatted value')

        if isinstance(expression, (ast.List, ast.Tuple)):
            return self.evaluate_list(expression, environment)

        if isinstance(expression, (ast.ListComp, ast.GeneratorExp, ast.SetComp)):
            return self.evaluate_comprehension(expression, environment)

        if isinstance(expression, ast.BinOp):
            return self.evaluate_operation(expression, environment)

        if isinstance(expression, ast.IfExp):
            return self.evaluate_conditional(expression, environment)

        if isinstance(expression, ast.BoolOp):
            return choose([self.evaluate_text(value, environment) for value in expression.values])

        if isinstance(expression, ast.Call):
            return self.evaluate_call(expression, environment)

        if isinstance(expression, ast.Attribute):
            return self.evaluate_attribute(expression, environment)

        if isinstance(expression, ast.Subscript):
            return self.evaluate_subscript(expression, environment)

        # Visit the inner expressions anyway, since one of them may be a sink.
        for child in ast.iter_child_nodes(expression):
            if isinstance(child, ast.expr):
                self.evaluate(child, environment)

        return self.make_hole(expression, environment, 'unknown value')

    def evaluate_attribute(self, expression: ast.Attribute, environment: dict) -> object:
        '''Evaluates an attribute, looking up class attributes for the receiving class.'''

        base = expression.value

        if isinstance(base, ast.Name) and base.id in ('cls', 'self'):
            if self.receiver_class:
                if expression.attr == '__name__':
                    return Literal(self.receiver_class.rsplit('.', 1)[-1])

                constant = resolve_attribute(self.index, self.receiver_class, expression.attr)

                if constant is not UNKNOWN:
                    return wrap(constant)

            return self.make_hole(expression, environment, 'class attribute')

        value = strip(self.evaluate(base, environment))
        trusted = isinstance(value, Hole) and value.trusted

        return self.make_hole(expression, environment, 'unknown value', trusted)

    def evaluate_subscript(self, expression: ast.Subscript, environment: dict) -> object:
        '''Evaluates indexing and slicing.'''

        container = self.evaluate(expression.value, environment)
        stripped = strip(container)

        if isinstance(expression.slice, ast.Slice):
            # A slice holds some of the same elements.
            if isinstance(stripped, ListValue):
                return stripped

            return self.make_hole(expression, environment, 'unknown value', is_value_trusted(container))

        key = self.evaluate(expression.slice, environment)
        known, constant_key = get_static_value(key)

        if isinstance(container, Constant) and known:
            try:
                return wrap(container.value[constant_key])
            except (KeyError, IndexError, TypeError):
                return self.make_hole(expression, environment, 'unknown value')

        if isinstance(stripped, Hole) and stripped.trusted:
            hole = self.make_hole(expression, environment, 'configuration', trusted=True)

            if 'configuration mapping' in stripped.flags:
                return Tracked(hole, (key,))

            return Tracked(hole, get_witnesses(container)) if get_witnesses(container) else hole

        return self.make_hole(expression, environment, 'unknown value')

    def evaluate_conditional(self, expression: ast.IfExp, environment: dict) -> object:
        '''Evaluates `a if condition else b`.'''

        values = []

        for truth, branch in ((True, expression.body), (False, expression.orelse)):
            branch_environment = assume(self, expression.test, dict(environment), truth)

            if branch_environment is not None:
                values.append(self.evaluate(branch, branch_environment))

        if not values:
            return self.make_hole(expression, environment, 'unknown value')

        return combine(values, ast.unparse(expression))

    def evaluate_list(self, expression: ast.List | ast.Tuple, environment: dict) -> ListValue:
        '''Evaluates a list or tuple display.'''

        items = []

        for element in expression.elts:
            if isinstance(element, ast.Starred):
                value = strip(self.evaluate(element.value, environment))
                items += value.items if isinstance(value, ListValue) else [Repeat(self.as_text(value, element.value))]
            else:
                items.append(self.evaluate_text(element, environment))

        return ListValue(tuple(items))

    def evaluate_comprehension(self, expression: ast.expr, environment: dict) -> ListValue:
        '''Evaluates a comprehension as one repeated item.'''

        inner_environment = dict(environment)

        for generator in expression.generators:
            self.bind_element(generator.target, generator.iter, inner_environment)

            for condition in generator.ifs:
                inner_environment = assume(self, condition, inner_environment, True)

                if inner_environment is None:
                    return ListValue(())

        return ListValue((Repeat(self.evaluate_text(expression.elt, inner_environment)),))

    def evaluate_operation(self, expression: ast.BinOp, environment: dict) -> object:
        '''Evaluates `+`, `%` and `*` on strings and lists.'''

        left = strip(self.evaluate(expression.left, environment))
        right = strip(self.evaluate(expression.right, environment))

        if isinstance(expression.op, ast.Add):
            if isinstance(left, ListValue) and isinstance(right, ListValue):
                return ListValue(left.items + right.items)

            return concatenate(self.as_text(left, expression.left), self.as_text(right, expression.right))

        if isinstance(expression.op, ast.Mult):
            repeated = left if isinstance(left, ListValue) else right

            if isinstance(repeated, ListValue) and len(repeated.items) == 1:
                return ListValue((Repeat(repeated.items[0]),))

        if isinstance(expression.op, ast.Mod) and isinstance(left, Literal):
            return self.substitute_percent(left.text, right, expression, environment)

        trusted = is_value_trusted(left) and is_value_trusted(right)

        return self.make_hole(expression, environment, 'unsupported syntax', trusted)

    def substitute_percent(self, text: str, value: object, expression: ast.BinOp, environment: dict) -> object:
        '''Evaluates a literal string formatted with the `%` operator.'''

        arguments = list(value.items) if isinstance(value, ListValue) else [self.as_text(value, expression.right)]
        pieces = []

        for piece in PERCENT_PLACEHOLDER.split(text):
            if piece == '%%':
                pieces.append(Literal('%'))
            elif not PERCENT_PLACEHOLDER.fullmatch(piece):
                pieces.append(Literal(piece))
            elif arguments:
                pieces.append(arguments.pop(0))
            else:
                return self.make_hole(expression, environment, 'unsupported syntax')

        return concatenate(*pieces)

    def substitute_format(self, text: str, call: ast.Call, environment: dict) -> object:
        '''Evaluates `str.format` on a literal string.'''

        positional = [self.evaluate_text(argument, environment) for argument in call.args]
        named = {keyword.arg: self.evaluate_text(keyword.value, environment) for keyword in call.keywords}
        pieces = []
        automatic_position = 0

        for literal_text, field_name, format_spec, conversion in Formatter().parse(text):
            pieces.append(Literal(literal_text))

            if field_name is None:
                continue

            if field_name == '':
                field_name = str(automatic_position)
                automatic_position += 1

            position = int(field_name) if field_name.isdigit() else None

            if not format_spec and not conversion and position is not None and position < len(positional):
                pieces.append(positional[position])
            elif not format_spec and not conversion and field_name in named:
                pieces.append(named[field_name])
            else:
                pieces.append(self.make_hole(call, environment, 'formatted value'))

        return concatenate(*pieces)

    # ─── Calls ───

    def evaluate_call(self, call: ast.Call, environment: dict) -> object:
        '''Evaluates a call, recording it first when it is a sink.'''

        record = self.sinks.get((call.lineno, call.col_offset + 1))

        if record:
            self.record_query(record, call, environment)

        key = (call.lineno, call.col_offset + 1)

        if key in self.watched:
            bound = self.bind_parameters(self.watched[key], call, dict(environment))
            self.captured.setdefault(key, []).append(bound)

        function = call.func
        name = ast.unparse(function)

        if isinstance(function, ast.Attribute):
            value = self.evaluate_method(call, environment)

            if value is not None:
                return value

        if name in self.specification['sanitizers']['numeric'] or name == 'len':
            for argument in call.args:
                self.evaluate(argument, environment)

            return self.make_hole(call, environment, 'number', trusted=True)

        if name == 'str' and len(call.args) == 1:
            return self.evaluate_text(call.args[0], environment)

        if name in COPYING_CALLS and len(call.args) == 1:
            value = strip(self.evaluate(call.args[0], environment))

            if isinstance(value, ListValue) or (isinstance(value, Hole) and value.trusted):
                return value

        if isinstance(function, ast.Attribute) and function.attr in self.specification['trusted_lookups']:
            return Hole(ast.unparse(call), call.lineno, flags=('configuration mapping',), trusted=True)

        resolved = resolve_call(self.index, self.module, call, self.receiver_class)

        if not self.specification['analysis']['inline_helpers']:
            resolved = None

        if resolved and resolved.node not in self.call_stack and len(self.call_stack) < MAXIMUM_DEPTH:
            result = self.run_helper(resolved, call, environment)
        else:
            for argument in [*call.args, *[keyword.value for keyword in call.keywords]]:
                self.evaluate(argument, environment)

            result = self.make_hole(call, environment, 'unresolved call')

        self.mark_changed_lists(call, name, environment)

        return result

    def mark_changed_lists(self, call: ast.Call, name: str, environment: dict) -> None:
        '''Adds a hole to each list given to a call, since the call may change it.'''

        if name in HARMLESS_CALLS:
            return

        for argument in [*call.args, *[keyword.value for keyword in call.keywords]]:
            if isinstance(argument, ast.Name) and isinstance(environment.get(argument.id), ListValue):
                hole = self.make_hole(call, environment, 'may be changed by a call')
                environment[argument.id] = ListValue(environment[argument.id].items + (hole,))

    def evaluate_method(self, call: ast.Call, environment: dict) -> object:
        '''Evaluates string, list and lookup methods. Returns None for any other call.'''

        function = call.func
        method = function.attr

        if method in ('append', 'extend', 'insert', 'remove', 'sort', 'reverse', 'pop'):
            if isinstance(function.value, ast.Name) and function.value.id in environment:
                return self.change_list(call, environment)

        # Calls on the class itself are helpers, not methods of a value.
        if isinstance(function.value, ast.Name) and function.value.id in ('cls', 'self', 'dict'):
            return None

        receiver = self.evaluate(function.value, environment)
        stripped = strip(receiver)

        if method == 'join' and isinstance(stripped, Literal) and len(call.args) == 1:
            value = strip(self.evaluate(call.args[0], environment))

            if isinstance(value, ListValue):
                return join_items(value.items, stripped.text)

            return Repeat(self.as_text(value, call.args[0]), stripped.text)

        if method == 'format' and isinstance(stripped, Literal):
            return self.substitute_format(stripped.text, call, environment)

        if isinstance(receiver, Constant) and isinstance(receiver.value, dict) and method == 'get' and call.args:
            return self.look_up_constant(receiver.value, call, environment)

        if isinstance(stripped, Hole) and stripped.trusted and method in READING_METHODS:
            return self.read_trusted(receiver, call, environment)

        return None

    def look_up_constant(self, mapping: dict, call: ast.Call, environment: dict) -> object:
        '''Evaluates `.get` on a constant dictionary.'''

        key = self.evaluate(call.args[0], environment)
        default = self.evaluate(call.args[1], environment) if len(call.args) > 1 else NONE
        known, constant_key = get_static_value(key)

        if known:
            return wrap(mapping[constant_key]) if constant_key in mapping else default

        # Whatever the key is, the result is one of the constants or the default.
        found = self.make_hole(call.func.value, environment, 'configuration', trusted=True)

        if default is NONE:
            return Tracked(found, (key,))

        return choose([found, self.as_text(default, call.args[1])])

    def read_trusted(self, receiver: object, call: ast.Call, environment: dict) -> object:
        '''Evaluates a method that reads from a trusted value.'''

        arguments = [self.evaluate(argument, environment) for argument in call.args]
        result = self.make_hole(call, environment, 'configuration', trusted=True)

        if call.func.attr != 'get':
            return result

        # A default can be anything, so it counts toward the result.
        if len(arguments) > 1:
            return choose([result, self.as_text(arguments[1], call.args[1])])

        if arguments and 'configuration mapping' in strip(receiver).flags:
            return Tracked(result, (arguments[0],))

        return Tracked(result, get_witnesses(receiver))

    def bind_parameters(self, resolved: ResolvedFunction, call: ast.Call, environment: dict) -> dict:
        '''Returns a helper's starting environment, with its parameters bound to the call's arguments.'''

        arguments = resolved.node.args
        positional = [*arguments.posonlyargs, *arguments.args]

        if resolved.class_name and positional and positional[0].arg in ('self', 'cls'):
            positional = positional[1:]

        bound = {}
        extra_values = []

        for position, argument in enumerate(call.args):
            value = self.evaluate(argument, environment)

            if position < len(positional) and not isinstance(argument, ast.Starred):
                bound[positional[position].arg] = value
            else:
                extra_values.append(value)

        accepted = {parameter.arg for parameter in [*positional, *arguments.kwonlyargs]}

        for keyword in call.keywords:
            value = self.evaluate(keyword.value, environment)

            if keyword.arg in accepted:
                bound[keyword.arg] = value
            else:
                extra_values.append(value)

        defaults = dict(zip([parameter.arg for parameter in positional][::-1], arguments.defaults[::-1]))
        defaults.update(zip([parameter.arg for parameter in arguments.kwonlyargs], arguments.kw_defaults))

        # Anything not matched by name may reach any of the remaining parameters.
        extra_origins = frozenset().union(*map(get_origins, extra_values))

        for parameter in [*positional, arguments.vararg, *arguments.kwonlyargs, arguments.kwarg]:
            if parameter is None or parameter.arg in bound:
                continue

            if defaults.get(parameter.arg) is not None and not extra_values:
                bound[parameter.arg] = self.evaluate(defaults[parameter.arg], {})
            else:
                bound[parameter.arg] = Hole(parameter.arg, call.lineno, extra_origins, ('unmatched argument',))

        return bound

    def run_helper(self, resolved: ResolvedFunction, call: ast.Call, environment: dict) -> object:
        '''Runs a project function with the caller's arguments and returns what it returns.'''

        helper_environment = self.bind_parameters(resolved, call, environment)
        saved_state = (self.module, self.receiver_class, self.sinks, self.watched, self.returns, self.loop_exits)

        # Sinks inside a helper are recorded when the helper is evaluated on its own.
        self.module = self.index.modules[resolved.module_name]
        self.receiver_class = self.receiver_class if resolved.class_name else None
        self.sinks, self.watched, self.returns, self.loop_exits = {}, {}, [], []
        self.call_stack.append(resolved.node)

        end_environment = self.run(resolved.node.body, helper_environment)

        if end_environment is not None:
            self.returns.append((NONE, ()))

        returns = self.returns
        self.call_stack.pop()
        self.module, self.receiver_class, self.sinks, self.watched, self.returns, self.loop_exits = saved_state

        if not returns:
            return self.make_hole(call, environment, 'never returns', trusted=True)

        # A guarantee holds only if every return that is not None gives it.
        witnesses = intersect([witnesses for value, witnesses in returns if value is not NONE])
        result = combine([value for value, _ in returns], ast.unparse(call))

        if result is NONE or not witnesses:
            return Tracked(strip(result)) if isinstance(result, Tracked) else result

        return Tracked(strip(result), witnesses)

    def change_list(self, call: ast.Call, environment: dict) -> object:
        '''Applies a list method to a local variable.'''

        name = call.func.value.id
        method = call.func.attr
        current = strip(environment[name])
        items = current.items if isinstance(current, ListValue) else (self.as_text(current, call.func.value),)
        arguments = [self.evaluate(argument, environment) for argument in call.args]

        if method == 'append' and len(arguments) == 1:
            items += (self.as_text(arguments[0], call.args[0]),)
        elif method == 'extend' and len(arguments) == 1:
            added = strip(arguments[0])
            items += added.items if isinstance(added, ListValue) else (Repeat(self.as_text(added, call.args[0])),)
        elif method == 'insert' and len(arguments) == 2:
            items += (self.as_text(arguments[1], call.args[1]),)
        elif method not in ('sort', 'reverse'):
            items += (self.make_hole(call, environment, 'unsupported syntax'),)

        environment[name] = ListValue(items)

        return NONE

    def record_query(self, record: SinkRecord, call: ast.Call, environment: dict) -> None:
        '''Saves the query that a sink call receives on this path.'''

        # Match the record's argument within this tree, which was parsed separately.
        query = next(
            (
                argument
                for argument in [*call.args, *[keyword.value for keyword in call.keywords]]
                if record.query_expression and ast.dump(argument) == ast.dump(record.query_expression)
            ),
            None,
        )

        if query is None:
            template = Hole(ast.unparse(call), call.lineno, flags=('no query argument',))
        else:
            template = self.evaluate_text(query, dict(environment))

        key = (record.line, record.column)

        if record.parameters_expression:
            for argument in [*call.args, *[keyword.value for keyword in call.keywords]]:
                if ast.dump(argument) == ast.dump(record.parameters_expression):
                    origins = get_origins(self.evaluate(argument, dict(environment)))
                    self.parameter_origins[key] = self.parameter_origins.get(key, frozenset()) | origins

        self.queries[key] = choose([self.queries[key], template]) if key in self.queries else template

    # ─── Statements ───

    def bind_unknown(self, target: ast.AST, source: ast.AST, environment: dict, flag: str, trusted: bool = False) -> None:
        '''Gives every name in an assignment target a hole.'''

        hole = self.make_hole(source, environment, flag, trusted)

        for node in ast.walk(target):
            if isinstance(node, ast.Name):
                environment[node.id] = Hole(node.id, hole.line, hole.origins, hole.flags, hole.trusted)

    def bind_element(self, target: ast.expr, source: ast.expr, environment: dict) -> None:
        '''Binds a loop or comprehension target to an element of what it iterates over.'''

        # `for position, item in enumerate(items)` binds a number and an element.
        if (
            isinstance(source, ast.Call) and ast.unparse(source.func) == 'enumerate' and source.args
            and isinstance(target, ast.Tuple) and len(target.elts) == 2
        ):
            self.bind_unknown(target.elts[0], source, environment, 'number', trusted=True)
            self.bind_element(target.elts[1], source.args[0], environment)
            return

        iterated = strip(self.evaluate(source, environment))
        elements = get_elements(iterated) if isinstance(iterated, ListValue) else []

        if not isinstance(target, ast.Name) or not elements:
            self.bind_unknown(target, source, environment, 'loop item', is_value_trusted(iterated))
            return

        element = choose(elements)

        # A new object, so that a guard on this element does not apply to the others.
        if isinstance(element, Hole):
            element = Hole(target.id, element.line, element.origins, element.flags, element.trusted)

        environment[target.id] = element

    def assign(self, target: ast.expr, value: object, source: ast.AST, environment: dict) -> None:
        '''Updates the environment for one assignment target.'''

        if isinstance(target, ast.Name):
            environment[target.id] = value
        elif isinstance(target, (ast.Tuple, ast.List)):
            self.bind_unknown(target, source, environment, 'unpacked value', is_value_trusted(value))
        elif isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name):
            current = environment.get(target.value.id)

            # Replacing an element can put anything into the list.
            if isinstance(current, ListValue):
                hole = self.make_hole(source, environment, 'unsupported syntax')
                environment[target.value.id] = ListValue(current.items + (hole,))

    def merge(self, environments: list[dict | None]) -> dict | None:
        '''Combines the environments of alternative paths. None marks a path that has ended.'''

        live_environments = [environment for environment in environments if environment is not None]

        if not live_environments:
            return None

        merged = {}
        pairs = tuple(pair for environment in live_environments for pair in environment.get(NARROWED, ()))

        for name in dict.fromkeys(name for environment in live_environments for name in environment):
            if not name.startswith('#'):
                values = [environment[name] for environment in live_environments if name in environment]

                # Paths that only narrowed a value add up to the value itself again.
                original = widen(values, pairs)
                merged[name] = combine(values, name) if original is None else original

        merged[NARROWED] = pairs
        merged[PROVEN] = intersect([environment.get(PROVEN, ()) for environment in live_environments])

        return merged

    def run(self, statements: list[ast.stmt], environment: dict | None) -> dict | None:
        '''Runs statements in order, returning the environment that follows them.'''

        for statement in statements:
            if environment is None:
                break

            environment = self.run_statement(statement, environment)

        return environment

    def run_statement(self, statement: ast.stmt, environment: dict) -> dict | None:
        '''Runs one statement.'''

        if isinstance(statement, (ast.Assign, ast.AnnAssign)):
            if statement.value:
                value = self.evaluate(statement.value, environment)

                for target in statement.targets if isinstance(statement, ast.Assign) else [statement.target]:
                    self.assign(target, value, statement.value, environment)

        elif isinstance(statement, ast.AugAssign):
            left = statement.target

            if isinstance(left, ast.Name):
                left = ast.copy_location(ast.Name(id=left.id, ctx=ast.Load()), left)

            operation = ast.copy_location(ast.BinOp(left=left, op=statement.op, right=statement.value), statement)
            self.assign(statement.target, self.evaluate_operation(operation, environment), statement.value, environment)

        elif isinstance(statement, ast.Expr):
            self.evaluate(statement.value, environment)

            if isinstance(statement.value, ast.Call):
                if ast.unparse(statement.value.func) in self.specification['no_return_calls']:
                    return None

        elif isinstance(statement, ast.Return):
            value = self.evaluate(statement.value, environment) if statement.value else NONE
            self.returns.append((value, environment.get(PROVEN, ()) + get_witnesses(value)))
            return None

        elif isinstance(statement, ast.Raise):
            for child in ast.iter_child_nodes(statement):
                self.evaluate(child, environment)

            return None

        elif isinstance(statement, (ast.Break, ast.Continue)):
            if self.loop_exits:
                self.loop_exits[-1].append(environment)

            return None

        elif isinstance(statement, ast.If):
            return self.merge([
                self.run(branch, assume(self, statement.test, dict(environment), truth))
                for truth, branch in ((True, statement.body), (False, statement.orelse))
            ])

        elif isinstance(statement, (ast.For, ast.AsyncFor, ast.While)):
            return self.run_loop(statement, environment)

        elif isinstance(statement, (ast.With, ast.AsyncWith)):
            for item in statement.items:
                self.evaluate(item.context_expr, environment)

                if item.optional_vars:
                    self.bind_unknown(item.optional_vars, item.context_expr, environment, 'unknown value')

            return self.run(statement.body, environment)

        elif isinstance(statement, (ast.Try, ast.TryStar)):
            return self.run_try(statement, environment)

        elif isinstance(statement, ast.Match):
            return self.run_match(statement, environment)

        elif isinstance(statement, (*FUNCTION_NODES, ast.ClassDef)):
            environment[statement.name] = Hole(statement.name, statement.lineno, flags=('unknown value',))

        elif isinstance(statement, ast.Delete):
            for target in statement.targets:
                if isinstance(target, ast.Name):
                    environment.pop(target.id, None)

        elif not isinstance(statement, (ast.Pass, ast.Import, ast.ImportFrom, ast.Global, ast.Nonlocal)):
            for child in ast.iter_child_nodes(statement):
                if isinstance(child, ast.expr):
                    self.evaluate(child, environment)

        return environment

    def run_loop(self, statement: ast.For | ast.AsyncFor | ast.While, environment: dict) -> dict | None:
        '''Runs a loop, unrolling constant lists and otherwise marking what the body adds as repeated.'''

        if not isinstance(statement, ast.While) and isinstance(statement.target, ast.Name):
            iterated = self.evaluate(statement.iter, dict(environment))

            if (
                isinstance(iterated, Constant)
                and isinstance(iterated.value, (list, tuple))
                and len(iterated.value) <= MAXIMUM_UNROLLED
            ):
                return self.run_unrolled(statement, iterated.value, environment)

        body_environment = dict(environment)

        if isinstance(statement, ast.While):
            body_environment = assume(self, statement.test, body_environment, True)
        else:
            self.bind_element(statement.target, statement.iter, body_environment)

        self.loop_exits.append([])
        end_environment = self.run(statement.body, body_environment)
        after_body = self.merge([end_environment, *self.loop_exits.pop()])

        if after_body is None:
            return self.run(statement.orelse, environment)

        for name, value in after_body.items():
            if not name.startswith('#'):
                after_body[name] = self.repeat_additions(environment.get(name), value)

        # A guard inside the loop proves nothing when the loop does not run.
        return self.run(statement.orelse, {**environment, **after_body, PROVEN: environment.get(PROVEN, ())})

    def run_unrolled(self, statement: ast.For, elements: list, environment: dict) -> dict | None:
        '''Runs a loop body once for each element of a constant list.'''

        for element in elements:
            environment[statement.target.id] = wrap(element)
            self.loop_exits.append([])
            end_environment = self.run(statement.body, dict(environment))
            environment = self.merge([end_environment, *self.loop_exits.pop()])

            if environment is None:
                return None

        return self.run(statement.orelse, environment)

    def repeat_additions(self, before: object, after: object) -> object:
        '''Marks the list items or text that a loop body appended as repeated.'''

        if before is None or before is after:
            return after

        if isinstance(before, ListValue) and isinstance(after, ListValue):
            length = len(before.items)

            if after.items[:length] != before.items:
                return after

            added = [item if isinstance(item, Repeat) else Repeat(item) for item in after.items[length:]]
            return ListValue(before.items + tuple(added))

        other_values = (ListValue, Constant, Tracked)

        if isinstance(before, other_values) or isinstance(after, other_values) or before == after:
            return after

        before_parts = getattr(before, 'parts', (before,))
        after_parts = getattr(after, 'parts', (after,))
        last = before_parts[-1]
        count = len(before_parts)

        if concatenate(*after_parts[:count]) == before:
            return concatenate(before, Repeat(concatenate(*after_parts[count:])))

        # Appended literal text is merged into the last literal, so split it off again.
        if (
            isinstance(last, Literal)
            and len(after_parts) >= count
            and after_parts[:count - 1] == before_parts[:-1]
            and isinstance(after_parts[count - 1], Literal)
            and after_parts[count - 1].text.startswith(last.text)
        ):
            rest = Literal(after_parts[count - 1].text[len(last.text):])
            return concatenate(before, Repeat(concatenate(rest, *after_parts[count:])))

        return choose([before, after])

    def run_try(self, statement: ast.Try | ast.TryStar, environment: dict) -> dict | None:
        '''Runs a try statement. A handler may start before or after any of the body.'''

        body_environment = self.run(statement.body, dict(environment))
        handler_start = self.merge([environment, body_environment])
        paths = [self.run(statement.orelse, body_environment)]
        paths += [self.run(handler.body, dict(handler_start)) for handler in statement.handlers]
        merged = self.merge(paths)

        if merged is None:
            self.run(statement.finalbody, dict(handler_start))
            return None

        return self.run(statement.finalbody, merged)

    def run_match(self, statement: ast.Match, environment: dict) -> dict | None:
        '''Runs each case of a match statement as an alternative path.'''

        self.evaluate(statement.subject, environment)
        paths = []
        always_matches = False

        for case in statement.cases:
            case_environment = dict(environment)

            for node in ast.walk(case.pattern):
                name = getattr(node, 'name', None) or getattr(node, 'rest', None)

                if name:
                    case_environment[name] = self.make_hole(statement.subject, environment, 'matched value')

            always_matches = always_matches or (
                isinstance(case.pattern, ast.MatchAs) and case.pattern.pattern is None and case.guard is None
            )
            paths.append(self.run(case.body, case_environment))

        if not always_matches:
            paths.append(environment)

        return self.merge(paths)

    def run_function(self, function: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        '''Runs a function with its parameters left as holes.'''

        arguments = function.args
        parameters = [*arguments.posonlyargs, *arguments.args, arguments.vararg, *arguments.kwonlyargs, arguments.kwarg]
        environment = {
            parameter.arg: Hole(
                parameter.arg,
                function.lineno,
                frozenset() if parameter.arg in ('self', 'cls') else frozenset({parameter.arg}),
                ('parameter',),
            )
            for parameter in parameters if parameter
        }
        self.call_stack.append(function)
        self.run(function.body, environment)
        self.call_stack.pop()


def find_enclosing_function(module: ModuleInformation, line: int) -> ast.AST | None:
    '''Returns the innermost function containing a line.'''

    functions = [
        node for node in ast.walk(module.tree)
        if isinstance(node, FUNCTION_NODES) and node.lineno <= line <= node.end_lineno
    ]

    return max(functions, key=lambda node: node.lineno, default=None)


def get_receiver_classes(index: ProjectIndex, module: ModuleInformation, record: SinkRecord) -> list[str | None]:
    '''Returns the classes that a sink's method runs for: the subclasses, or else its own class.'''

    class_name = f'{module.name}.{record.enclosing_class}'

    if class_name not in index.classes:
        return [None]

    return find_subclasses(index, class_name) or [class_name]


def build_query_models(
    sink_records: list[SinkRecord],
    index: ProjectIndex,
    specification: dict,
    parameter_origins: dict | None = None,
) -> list[tuple[SinkRecord, dict]]:
    '''Returns each sink record with its query template for each class that can run it.'''

    modules = {module.path: module for module in index.modules.values()}
    groups = {}

    for record in sink_records:
        module = modules[record.path]
        function = find_enclosing_function(module, record.line)

        for class_name in get_receiver_classes(index, module, record):
            groups.setdefault((module.name, function, class_name), []).append(record)

    models = {record: {} for record in sink_records}

    for (module_name, function, class_name), records in groups.items():
        module = index.modules[module_name]
        evaluator = FunctionEvaluator(index, specification, module, class_name, records)

        if function:
            evaluator.run_function(function)
        else:
            evaluator.run(module.tree.body, {})

        for record in records:
            unreached = Hole('query', record.line, flags=('sink not reached',))
            models[record][class_name] = evaluator.queries.get((record.line, record.column), unreached)

            if parameter_origins is not None:
                origins = evaluator.parameter_origins.get((record.line, record.column), frozenset())
                parameter_origins[record] = parameter_origins.get(record, frozenset()) | origins

    return [(record, models[record]) for record in sink_records]
