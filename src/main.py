from pathlib import Path

import yaml

from project_index import build_project_index
from report import build_sarif, build_site_results, write_findings_csv, write_sarif, write_site_csv
from sinks import get_wrapper_bypasses, get_wrapper_sinks
from wrapper_audit import audit_wrapper

CONFIG_PATH = Path(__file__).with_name('config.yaml')

def load_config(config_path: Path = CONFIG_PATH) -> dict:
    with open(config_path, "r", encoding="utf-8") as file:
        config = yaml.safe_load(file)

    # Resolve paths from the config file, so the tool can run from any directory.
    for key in ('test_directory', 'wrapper_path', 'site_csv_path', 'findings_csv_path', 'sarif_path'):
        config[key] = (Path(config_path).parent / config[key]).resolve()

    config['package_roots'] = {
        package: (Path(config_path).parent / location).resolve() for package, location in config['package_roots'].items()
    }

    return config

def main():

    config = load_config()
    project_path = config['test_directory']

    wrapper_sinks = get_wrapper_sinks(project_path, config)
    wrapper_bypasses = get_wrapper_bypasses(project_path, config)
    records = wrapper_sinks + wrapper_bypasses
    write_site_csv(records, config['site_csv_path'], project_path)

    audit_results = audit_wrapper(config['wrapper_path'], config['wrapper_class_name'], config['pymssql_methods'])
    results = build_site_results(records, build_project_index(config), config)

    write_findings_csv(results, config['findings_csv_path'], project_path)
    write_sarif(
        build_sarif(results, audit_results, config['wrapper_path'], project_path),
        config['sarif_path'],
    )

    print(f'{len(wrapper_sinks)} wrapper sink sites, {len(wrapper_bypasses)} bypasses')

    for audit in audit_results:
        print(f'Wrapper audit, {audit.function_name}() line {audit.line}: {audit.reason}')

    for result in results:
        if result.issues:
            print(f'\n{result.record.path.relative_to(project_path).as_posix()}:{result.record.line}')

            for issue in result.issues:
                print(f'  {issue.severity}: {issue.message}')

    finding_count = sum(result.verdict == 'finding' for result in results)
    print(f'\n{finding_count} of {len(results)} sites have findings')

    for key in ('site_csv_path', 'findings_csv_path', 'sarif_path'):
        print(f'Written: {config[key]}')


if __name__ == "__main__":
    main()
