import ast
from dataclasses import dataclass
from pathlib import Path

from evaluator import FUNCTION_NODES, FunctionEvaluator
from project_index import ProjectIndex, ResolvedFunction, find_subclasses, get_class_chain, resolve_call
from values import get_untrusted_origins, is_value_trusted


# Longest chain of callers followed before an origin is reported as unknown.
MAXIMUM_CALLER_DEPTH = 10


@dataclass(frozen=True)
class EntryPoint:
    description: str
    allow_guest: bool = False


@dataclass(frozen=True)
class Step:
    path: Path
    line: int
    message: str


# `kind` is 'direct' for request data and 'unknown' when the origin cannot be found.
@dataclass(frozen=True)
class Trace:
    kind: str
    source: str
    steps: tuple = ()
    allow_guest: bool = False
    escaped: bool = False


def find_project_functions(index: ProjectIndex) -> list[ResolvedFunction]:
    '''Returns every module function and class method in the project.'''

    functions = [
        ResolvedFunction(module.name, None, node)
        for module in index.modules.values()
        for node in module.functions.values()
    ]
    functions += [
        ResolvedFunction(information.module_name, information.qualified_name, node)
        for information in index.classes.values()
        for node in information.methods.values()
    ]

    return functions


def find_entry_points(index: ProjectIndex, specification: dict) -> dict[ast.AST, EntryPoint]:
    '''Returns the functions whose parameters come straight from a request.'''

    sources = specification['sources']
    entry_points = {}

    for function in find_project_functions(index):
        for decorator in function.node.decorator_list:
            target = decorator.func if isinstance(decorator, ast.Call) else decorator

            if ast.unparse(target) in sources['decorators']:
                allow_guest = isinstance(decorator, ast.Call) and any(
                    keyword.arg == 'allow_guest' and getattr(keyword.value, 'value', False)
                    for keyword in decorator.keywords
                )
                entry_points[function.node] = EntryPoint('whitelisted function', allow_guest)

        base_class = sources['entry_points']['base_class']
        is_document = function.class_name and any(
            name == base_class or name.endswith(f'.{base_class}')
            for name in get_class_chain(index, function.class_name)[1:]
        )

        if is_document and function.node.name in sources['entry_points']['methods']:
            entry_points[function.node] = EntryPoint('virtual DocType method')

    return entry_points


class SourceTracer:
    '''Follows an untrusted value from a function back to where it enters the program.'''

    def __init__(self, index: ProjectIndex, specification: dict):
        self.index = index
        self.specification = specification
        self.functions = find_project_functions(index)
        self.entry_points = find_entry_points(index, specification)

    def get_step(self, module_name: str, line: int, message: str) -> Step:
        '''Creates one step of a trace.'''

        return Step(self.index.modules[module_name].path, line, message)

    def get_receivers(self, function: ResolvedFunction) -> list[str | None]:
        '''Returns the classes that a function can run for.'''

        if function.class_name is None:
            return [None]

        return find_subclasses(self.index, function.class_name) or [function.class_name]

    def find_call_sites(self, target: ResolvedFunction) -> tuple[list, bool]:
        '''Returns the calls that run a function, and whether some other call might also run it.'''

        call_sites = []
        may_have_other_callers = False

        for caller in self.functions:
            module = self.index.modules[caller.module_name]

            for call in ast.walk(caller.node):
                if not isinstance(call, ast.Call):
                    continue

                for receiver_class in self.get_receivers(caller):
                    resolved = resolve_call(self.index, module, call, receiver_class)

                    if resolved and resolved.node is target.node:
                        call_sites.append((caller, receiver_class, call))

                    # `record.method()` cannot be resolved, but could be this method.
                    elif (
                        resolved is None and target.class_name
                        and isinstance(call.func, ast.Attribute) and call.func.attr == target.node.name
                    ):
                        may_have_other_callers = True

        return call_sites, may_have_other_callers

    def get_arguments(
        self,
        target: ResolvedFunction,
        caller: ResolvedFunction,
        receiver_class: str | None,
        call: ast.Call,
    ) -> list[dict]:
        '''Evaluates a caller and returns what each path passes to the target at one call.'''

        module = self.index.modules[caller.module_name]
        evaluator = FunctionEvaluator(self.index, self.specification, module, receiver_class, [])
        key = (call.lineno, call.col_offset + 1)
        evaluator.watched = {key: target}
        evaluator.run_function(caller.node)

        return evaluator.captured.get(key, [])

    def trace_parameter(
        self,
        function: ResolvedFunction,
        parameter: str,
        chain: tuple = (),
    ) -> list[Trace]:
        '''Returns where a parameter's untrusted values come from. An empty list means none do.'''

        location = f'{function.node.name}({parameter})'
        step = self.get_step(function.module_name, function.node.lineno, location)

        if function.node in self.entry_points:
            entry_point = self.entry_points[function.node]
            message = f'{location}: parameter of a {entry_point.description}'
            steps = (self.get_step(function.module_name, function.node.lineno, message),)
            return [Trace('direct', parameter, steps, entry_point.allow_guest)]

        chain = (*chain, function.node)
        call_sites, may_have_other_callers = self.find_call_sites(function)
        new_sites = [site for site in call_sites if site[0].node not in chain]
        traces = []

        # Without a caller outside this chain, nothing shows that the value is safe.
        if not new_sites or may_have_other_callers or len(chain) > MAXIMUM_CALLER_DEPTH:
            traces.append(Trace('unknown', parameter, (step,)))

        if len(chain) > MAXIMUM_CALLER_DEPTH:
            return traces

        for caller, receiver_class, call in new_sites:
            bound_arguments = self.get_arguments(function, caller, receiver_class, call)
            call_step = self.get_step(caller.module_name, call.lineno, f'{caller.node.name} calls {function.node.name}')

            if not bound_arguments:
                traces.append(Trace('unknown', parameter, (call_step, step)))

            for bound in bound_arguments:
                value = bound.get(parameter)

                if value is None or is_value_trusted(value):
                    continue

                for trace in self.trace_origins(get_untrusted_origins(value), caller, chain):
                    traces.append(Trace(
                        trace.kind, trace.source, (*trace.steps, call_step, step), trace.allow_guest, trace.escaped,
                    ))

        return list(dict.fromkeys(traces))

    def trace_origins(self, origins: frozenset, function: ResolvedFunction | None, chain: tuple = ()) -> list[Trace]:
        '''Returns the traces for the origins that a hole depends on.'''

        escaped = any(origin.startswith('escaped:') for origin in origins)
        traces = []
        remaining = sorted(origin for origin in origins if not origin.startswith('escaped:'))

        for origin in remaining:
            if origin.startswith('request:'):
                traces.append(Trace('direct', origin.removeprefix('request:')))
            elif function:
                traces += self.trace_parameter(function, origin, chain)

        if not remaining or (function is None and not traces):
            traces.append(Trace('unknown', 'value'))

        if escaped:
            traces = [
                Trace(trace.kind, trace.source, trace.steps, trace.allow_guest, True) for trace in traces
            ]

        return traces
