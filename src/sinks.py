import ast
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class WrapperSink:
    module: str
    class_name: str
    method: str


def get_wrapper_sinks(project_path: str, wrapper_class: str, sink_method: str):
    '''
    Scans the project directory and returns the location of each call of the pymssql wrapper's SQL sink method.
    '''

    # Search only Python source files, including those in subdirectories.
    for source_path in Path(project_path).rglob('*.py'):

        parsed_file = ast.parse(source_path.read_text(encoding='utf-8'), filename=str(source_path))
        ast.walk(parsed_file)
        pass
