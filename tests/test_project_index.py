import ast
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / 'src'))

from project_index import (
    UNKNOWN, build_project_index, find_subclasses, resolve_attribute, resolve_call, resolve_name,
)

FIXTURES = Path(__file__).parent / 'fixtures' / 'index'


class ProjectIndexTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.index = build_project_index({'package_roots': {'sample': FIXTURES}, 'excluded_files': []})

    def test_attributes_are_inherited_and_overridden(self):
        self.assertEqual(resolve_attribute(self.index, 'sample.child.Child', 'TABLE'), 'children')
        self.assertEqual(resolve_attribute(self.index, 'sample.child.GrandChild', 'TABLE'), 'children')
        self.assertEqual(resolve_attribute(self.index, 'sample.child.GrandChild', 'LIMIT'), 20)
        self.assertEqual(resolve_attribute(self.index, 'sample.child.Child', 'LIMIT'), 10)

    def test_none_differs_from_unknown(self):
        self.assertIsNone(resolve_attribute(self.index, 'sample.child.Child', 'JOINS'))
        self.assertIs(resolve_attribute(self.index, 'sample.child.Child', 'MISSING'), UNKNOWN)
        self.assertIs(resolve_attribute(self.index, 'sample.child.Child', 'computed'), UNKNOWN)

    def test_mutated_values_are_unknown(self):
        self.assertIs(resolve_attribute(self.index, 'sample.base.Base', 'cache'), UNKNOWN)
        self.assertIs(self.index.modules['sample.base'].constants['REGISTRY'], UNKNOWN)
        self.assertEqual(self.index.modules['sample.base'].constants['NAMES'], frozenset({'a', 'b'}))

    def test_relative_imports_reexports_and_cycles(self):
        module = self.index.modules['sample.child']

        self.assertEqual(resolve_name(self.index, module, 'Base'), 'sample.base.Base')
        self.assertEqual(resolve_name(self.index, module, 'Reexported'), 'sample.base.Base')
        self.assertEqual(find_subclasses(self.index, 'Base'), ['sample.child.Child', 'sample.child.GrandChild'])
        self.assertIn('Loop', resolve_name(self.index, self.index.modules['sample.cycle'], 'Loop'))

    def test_calls_resolve_to_their_definitions(self):
        module = self.index.modules['sample.child']
        calls = [statement.value for statement in module.functions['caller'].body]

        self.assertEqual(resolve_call(self.index, module, calls[0]).module_name, 'sample.functions')
        self.assertEqual(resolve_call(self.index, module, calls[1]).class_name, 'sample.base.Base')

        method_call = ast.parse('cls.helper()').body[0].value
        resolved = resolve_call(self.index, module, method_call, 'sample.child.GrandChild')

        self.assertEqual((resolved.class_name, resolved.node.name), ('sample.base.Base', 'helper'))


if __name__ == '__main__':
    unittest.main()
