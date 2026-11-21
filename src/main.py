import yaml

from sinks import get_wrapper_bypasses, get_wrapper_sinks

def load_config() -> dict:
    with open("config.yaml", "r", encoding="utf-8") as file:
        return yaml.safe_load(file)

def main():

    config = load_config()

    get_wrapper_sinks(
            project_path=config['test_directory'],
            sink_method=config['wrapper_sink_method'],
            ignored_receivers=config['ignored_receivers']
        )

    wrapper_bypasses = get_wrapper_bypasses(
            project_path=config['test_directory'],
            pymssql_methods=config['pymssql_methods'],
            wrapper_class_name=config['wrapper_class_name']
        )

    for source_path, line_number, method_name in wrapper_bypasses:
        print(f'{source_path}:{line_number}: {method_name}() bypasses wrapper')



if __name__ == "__main__":
    main()
