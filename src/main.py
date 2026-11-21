import yaml

from sinks import WrapperSink, get_wrapper_sinks

def load_config() -> dict:
    with open("config.yaml", "r", encoding="utf-8") as file:
        return yaml.safe_load(file)

def main():

    config = load_config()

    wrapper_sink = WrapperSink(**config['wrapper_sink'])

    get_wrapper_sinks(
            project_path=config['test_directory'],
            wrapper_class=wrapper_sink.class_name,
            sink_method=wrapper_sink.method
        )
    


if __name__ == "__main__":
    main()
