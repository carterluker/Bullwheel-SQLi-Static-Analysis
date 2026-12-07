import ast
from dataclasses import dataclass, field
from fnmatch import fnmatch
from pathlib import Path


# Marks a value that is not a known constant, which is different from a real None.
UNKNOWN = object()

# Methods that change the list, set or dictionary they are called on.
MUTATING_METHODS = (
    'add', 'append', 'clear', 'discard', 'extend', 'insert', 'pop',
    'popitem', 'remove', 'reverse', 'setdefault', 'sort', 'update',
)


@dataclass
class ClassInformation:
    qualified_name: str
    module_name: str
    node: ast.ClassDef
    attributes: dict
    methods: dict
    base_names: list[str] = field(default_factory=list)


@dataclass
class ModuleInformation:
    name: str
    path: Path
    tree: ast.Module
    imports: dict = field(default_factory=dict)
    wildcard_imports: list[str] = field(default_factory=list)
    constants: dict = field(default_factory=dict)
    functions: dict = field(default_factory=dict)
    classes: dict = field(default_factory=dict)


@dataclass
class ProjectIndex:
    modules: dict
    classes: dict


@dataclass(frozen=True)
class ResolvedFunction:
    module_name: str
    class_name: str | None
    node: ast.FunctionDef


def get_module_files(specification: dict) -> list[tuple[str, Path]]:
    '''Returns the module name and path of every analyzed source file.'''

    module_files = []

    for package, location in specification['package_roots'].items():

        # A root that is a single file is the module itself.
        if location.is_file():
            module_files.append((package, location))
            continue

        for source_path in sorted(location.rglob('*.py')):
            if any(fnmatch(source_path.name, pattern) for pattern in specification['excluded_files']):
                continue

            parts = [package, *source_path.relative_to(location).with_suffix('').parts]

            if parts[-1] == '__init__':
                parts.pop()

            module_files.append(('.'.join(parts), source_path))

    return module_files


def get_imported_names(node: ast.Import | ast.ImportFrom, module: ModuleInformation) -> list[tuple[str, str]]:
    '''Returns a (local name, full name) pair for each name bound by an import statement.'''

    if isinstance(node, ast.Import):
        # Without an alias, `import a.b` binds only `a`.
        return [
            (alias.asname, alias.name) if alias.asname else (alias.name.split('.')[0], alias.name.split('.')[0])
            for alias in node.names
        ]

    module_name = node.module

    # Make a relative import absolute. A package's own __init__.py starts one level lower.
    if node.level:
        package_parts = module.name.split('.')

        if module.path.name != '__init__.py':
            package_parts.pop()

        base_parts = package_parts[:len(package_parts) - (node.level - 1)]
        module_name = '.'.join(base_parts + ([node.module] if node.module else []))

    return [(alias.asname or alias.name, f'{module_name}.{alias.name}') for alias in node.names]


def evaluate_constant(expression: ast.expr) -> object:
    '''Returns the value of a constant expression, or UNKNOWN.'''

    constructors = {'frozenset': frozenset, 'set': set, 'tuple': tuple}

    if isinstance(expression, ast.Call) and isinstance(expression.func, ast.Name) and expression.func.id in constructors:
        if len(expression.args) > 1 or expression.keywords:
            return UNKNOWN

        values = [evaluate_constant(argument) for argument in expression.args]

        return UNKNOWN if UNKNOWN in values else constructors[expression.func.id](*values)

    try:
        return ast.literal_eval(expression)
    except (ValueError, TypeError, SyntaxError):
        return UNKNOWN


def get_assigned_constants(body: list[ast.stmt]) -> dict:
    '''Returns the value of each name assigned directly in a module or class body.'''

    constants = {}

    for statement in body:
        if isinstance(statement, ast.Assign):
            targets = statement.targets
        elif isinstance(statement, (ast.AnnAssign, ast.AugAssign)) and statement.value:
            targets = [statement.target]
        else:
            continue

        for target in targets:
            if isinstance(target, ast.Name):
                # A name assigned twice has no single value.
                reassigned = target.id in constants or isinstance(statement, ast.AugAssign)
                constants[target.id] = UNKNOWN if reassigned else evaluate_constant(statement.value)

    return constants


def find_mutations(tree: ast.Module) -> tuple[set[str], set[str]]:
    '''Returns the attribute names and variable names that a module changes after assignment.'''

    changed_expressions = []
    variable_names = set()

    for node in ast.walk(tree):
        if isinstance(node, (ast.Attribute, ast.Subscript)) and not isinstance(node.ctx, ast.Load):
            changed_expressions.append(node)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in MUTATING_METHODS:
            changed_expressions.append(node.func.value)
        elif isinstance(node, ast.Global):
            variable_names.update(node.names)

    attribute_names = set()

    for expression in changed_expressions:

        # `Class.name[key] = value` changes `name`.
        while isinstance(expression, ast.Subscript):
            expression = expression.value

        if isinstance(expression, ast.Attribute):
            attribute_names.add(expression.attr)
        elif isinstance(expression, ast.Name):
            variable_names.add(expression.id)

    return attribute_names, variable_names


def load_module(name: str, path: Path) -> ModuleInformation:
    '''Parses one source file and records what it defines and imports.'''

    tree = ast.parse(path.read_text(encoding='utf-8'), filename=str(path))
    module = ModuleInformation(name, path, tree, constants=get_assigned_constants(tree.body))

    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for local_name, full_name in get_imported_names(node, module):
                if local_name == '*':
                    module.wildcard_imports.append(full_name.removesuffix('.*'))
                else:
                    module.imports[local_name] = full_name

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            module.functions[node.name] = node
        elif isinstance(node, ast.ClassDef):
            methods = {
                item.name: item for item in node.body if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
            }
            module.classes[node.name] = ClassInformation(
                f'{name}.{node.name}', name, node, get_assigned_constants(node.body), methods
            )

    return module


def defines(module: ModuleInformation, name: str) -> bool:
    '''Determines if a module itself defines a name.'''

    return name in module.classes or name in module.functions or name in module.constants


def resolve_name(
    index: ProjectIndex,
    module: ModuleInformation,
    dotted_name: str,
    visited: set[tuple[str, str]] | None = None,
) -> str:
    '''Returns the full name that a name used in a module refers to, following imports and re-exports.'''

    visited = set() if visited is None else visited
    first_name, _, remaining_name = dotted_name.partition('.')

    if defines(module, first_name):
        return f'{module.name}.{dotted_name}'

    if first_name in module.imports:
        full_name = '.'.join(filter(None, [module.imports[first_name], remaining_name]))
    else:
        for wildcard_name in module.wildcard_imports:
            if wildcard_name in index.modules and defines(index.modules[wildcard_name], first_name):
                return f'{wildcard_name}.{dotted_name}'

        # A builtin or an undefined name.
        return dotted_name

    # Continue from the longest part of the name that is a project module.
    parts = full_name.split('.')

    for length in range(len(parts) - 1, 0, -1):
        module_name = '.'.join(parts[:length])
        rest = '.'.join(parts[length:])

        if module_name in index.modules and (module_name, rest) not in visited:
            visited.add((module_name, rest))
            target = index.modules[module_name]

            if parts[length] in target.imports and not defines(target, parts[length]):
                return resolve_name(index, target, rest, visited)

            break

    return full_name


def build_project_index(specification: dict) -> ProjectIndex:
    '''Indexes the modules, classes and constants of every analyzed source file.'''

    modules = {name: load_module(name, path) for name, path in get_module_files(specification)}
    classes = {
        information.qualified_name: information
        for module in modules.values()
        for information in module.classes.values()
    }
    index = ProjectIndex(modules, classes)

    for information in classes.values():
        module = modules[information.module_name]
        information.base_names = [resolve_name(index, module, ast.unparse(base)) for base in information.node.bases]

    # A value that is changed anywhere cannot be treated as a constant.
    for module in modules.values():
        attribute_names, variable_names = find_mutations(module.tree)

        for information in classes.values():
            for name in attribute_names & information.attributes.keys():
                information.attributes[name] = UNKNOWN

        for name in attribute_names:
            for other_module in modules.values():
                if name in other_module.constants and other_module.name in module.imports.values():
                    other_module.constants[name] = UNKNOWN

        for name in variable_names:
            owner_name, _, constant_name = resolve_name(index, module, name).rpartition('.')

            if owner_name in modules and constant_name in modules[owner_name].constants:
                modules[owner_name].constants[constant_name] = UNKNOWN

    return index


def get_class_chain(index: ProjectIndex, class_name: str) -> list[str]:
    '''Returns a class and its bases, depth-first from left to right.'''

    # This simplifies Python's method resolution order, which differs only with multiple inheritance.
    chain = []
    pending_names = [class_name]

    while pending_names:
        name = pending_names.pop(0)

        if name not in chain:
            chain.append(name)

            if name in index.classes:
                pending_names = index.classes[name].base_names + pending_names

    return chain


def find_subclasses(index: ProjectIndex, base_name: str) -> list[str]:
    '''Returns the full names of all classes descended from a class, given its full or short name.'''

    return sorted(
        class_name
        for class_name in index.classes
        if any(
            name == base_name or name.endswith(f'.{base_name}')
            for name in get_class_chain(index, class_name)[1:]
        )
    )


def resolve_attribute(index: ProjectIndex, class_name: str, attribute_name: str) -> object:
    '''Returns the constant value of a class attribute as seen by a class, or UNKNOWN.'''

    # Attributes set through setattr() are not seen.
    for name in get_class_chain(index, class_name):
        if name in index.classes and attribute_name in index.classes[name].attributes:
            return index.classes[name].attributes[attribute_name]

    return UNKNOWN


def resolve_method(index: ProjectIndex, class_name: str, method_name: str) -> ResolvedFunction | None:
    '''Returns the method that a class would run, with the class that defines it.'''

    for name in get_class_chain(index, class_name):
        if name in index.classes and method_name in index.classes[name].methods:
            information = index.classes[name]
            return ResolvedFunction(information.module_name, name, information.methods[method_name])

    return None


def resolve_call(
    index: ProjectIndex,
    module: ModuleInformation,
    call: ast.Call,
    receiver_class: str | None = None,
) -> ResolvedFunction | None:
    '''Returns the project function or method that a call runs, or None when it cannot be told.'''

    function = call.func

    if (
        receiver_class
        and isinstance(function, ast.Attribute)
        and isinstance(function.value, ast.Name)
        and function.value.id in ('cls', 'self')
    ):
        return resolve_method(index, receiver_class, function.attr)

    full_name = resolve_name(index, module, ast.unparse(function))
    owner_name, _, function_name = full_name.rpartition('.')

    if owner_name in index.modules and function_name in index.modules[owner_name].functions:
        return ResolvedFunction(owner_name, None, index.modules[owner_name].functions[function_name])

    if owner_name in index.classes:
        return resolve_method(index, owner_name, function_name)

    return None
