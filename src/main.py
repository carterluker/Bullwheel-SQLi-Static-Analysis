from pathlib import Path

import yaml

from evaluator import build_query_models
from project_index import build_project_index
from query_model import get_holes, render
from report import write_site_csv
from sinks import get_wrapper_bypasses, get_wrapper_sinks
from wrapper_audit import audit_wrapper

CONFIG_PATH = Path(__file__).with_name('config.yaml')

def load_config() -> dict:
    with open(CONFIG_PATH, "r", encoding="utf-8") as file:
        config = yaml.safe_load(file)

    # Resolve paths from the config file, so the tool can run from any directory.
    for key in ('test_directory', 'wrapper_path', 'site_csv_path'):
        config[key] = (CONFIG_PATH.parent / config[key]).resolve()

    config['package_roots'] = {
        package: (CONFIG_PATH.parent / location).resolve() for package, location in config['package_roots'].items()
    }

    return config

def print_models(models: dict):
    '''Prints each distinct query of a sink, with the classes that produce it and its untrusted holes.'''

    classes_by_template = {}

    for class_name, template in models.items():
        classes_by_template.setdefault(template, []).append(class_name.rsplit('.', 1)[-1] if class_name else '')

    for template, class_names in classes_by_template.items():
        if any(class_names):
            print(f"  [{', '.join(class_names)}]")

        print(f'  {render(template)}')

        for hole in dict.fromkeys(hole for hole in get_holes(template) if not hole.trusted):
            parameters = ', '.join(sorted(hole.parameters)) or 'no parameter'
            print(f"    untrusted: {hole.expression} (from {parameters}; {', '.join(hole.flags)})")

def main():

    config = load_config()
    project_path = config['test_directory']

    wrapper_sinks = get_wrapper_sinks(project_path, config)
    wrapper_bypasses = get_wrapper_bypasses(project_path, config)
    write_site_csv(wrapper_sinks + wrapper_bypasses, config['site_csv_path'], project_path)

    print(f'{len(wrapper_sinks)} wrapper sink sites, {len(wrapper_bypasses)} bypasses')
    print(f"Sink sites written to {config['site_csv_path']}")

    for record in wrapper_bypasses:
        print(f'{record.path}:{record.line}: {record.method_name}() bypasses wrapper')

    audit_results = audit_wrapper(config['wrapper_path'], config['wrapper_class_name'], config['pymssql_methods'])

    for result in audit_results:
        print(f'Wrapper audit, {result.function_name}() line {result.line}: {result.reason}')

    index = build_project_index(config)

    for record, models in build_query_models(wrapper_sinks, index, config):
        print(f'\n{record.path.relative_to(project_path).as_posix()}:{record.line}')
        print_models(models)


if __name__ == "__main__":
    main()
