from pathlib import Path

import yaml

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


if __name__ == "__main__":
    main()
