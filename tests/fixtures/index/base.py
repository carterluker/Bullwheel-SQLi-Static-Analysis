NAMES = frozenset({'a', 'b'})
REGISTRY = []
REGISTRY.append('entry')


class Base(Document):
    TABLE_NAME = None
    JOIN_CONFIG = None
    LIMIT = 10
    cache = {}
    computed = some_call()

    @classmethod
    def build(cls):
        cls.cache['key'] = 1
        return cls.helper()

    @classmethod
    def helper(cls):
        return 'base'
