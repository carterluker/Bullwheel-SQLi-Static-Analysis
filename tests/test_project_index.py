import ast
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / 'src'))

from main import load_config
from project_index import (
    UNKNOWN, build_project_index, find_subclasses, resolve_attribute, resolve_call, resolve_method, resolve_name,
)

FIXTURES = Path(__file__).parent / 'fixtures' / 'index'
TEST_PROJECT = Path(__file__).parent.parent / 'test_project_directory'


class ProjectIndexTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.index = build_project_index({'package_roots': {'sample': FIXTURES}, 'excluded_files': []})

    def test_attributes_are_inherited_and_overridden(self):
        self.assertEqual(resolve_attribute(self.index, 'sample.child.Child', 'TABLE_NAME'), 'Children')
        self.assertEqual(resolve_attribute(self.index, 'sample.child.GrandChild', 'TABLE_NAME'), 'Children')
        self.assertEqual(resolve_attribute(self.index, 'sample.child.GrandChild', 'LIMIT'), 20)
        self.assertEqual(resolve_attribute(self.index, 'sample.child.Child', 'LIMIT'), 10)

    def test_none_differs_from_unknown(self):
        self.assertIsNone(resolve_attribute(self.index, 'sample.child.Child', 'JOIN_CONFIG'))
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


@unittest.skipUnless(TEST_PROJECT.is_dir(), 'the test project is not present')
class TestProjectTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.index = build_project_index(load_config())
        cls.subclasses = find_subclasses(cls.index, 'AbstractVirtualDocType')

    def attribute_by_class(self, attribute_name):
        return {
            name.rsplit('.', 1)[1]: resolve_attribute(self.index, name, attribute_name) for name in self.subclasses
        }

    def test_virtual_doctype_classes(self):
        self.assertEqual(
            sorted(name.rsplit('.', 1)[1] for name in self.subclasses),
            ['AscendProduct', 'AscendUser', 'ProductCategory', 'Vendor', 'VendorProduct'],
        )

    def test_class_attributes(self):
        self.assertEqual(self.attribute_by_class('TABLE_NAME'), {
            'AscendProduct': 'Products', 'AscendUser': 'Users', 'ProductCategory': 'Categories',
            'Vendor': 'Vendors', 'VendorProduct': 'VendorProducts',
        })

        joins = self.attribute_by_class('JOIN_CONFIG')
        self.assertEqual({name for name, value in joins.items() if isinstance(value, list)},
                         {'AscendProduct', 'ProductCategory', 'VendorProduct'})
        self.assertEqual({name for name, value in joins.items() if value is None}, {'AscendUser', 'Vendor'})

        expressions = self.attribute_by_class('NAME_EXPRESSION')
        self.assertEqual({name for name, value in expressions.items() if value}, {'VendorProduct'})

        excluded = self.attribute_by_class('EXCLUDE_NULL_NAME')
        self.assertEqual({name for name, value in excluded.items() if value is True}, {'AscendUser'})

        for attribute_name in ('SCHEMA_CONFIG', 'NAME_EXPRESSION', 'EXCLUDE_NULL_NAME'):
            self.assertNotIn(UNKNOWN, self.attribute_by_class(attribute_name).values())

    def test_helper_resolves_to_the_base_class(self):
        resolved = resolve_method(self.index, self.subclasses[0], '_build_pagination_clause')

        self.assertTrue(resolved.class_name.endswith('.AbstractVirtualDocType'))


if __name__ == '__main__':
    unittest.main()
