class Base(Document):
    SCHEMA = None
    NAME_EXPRESSION = None
    OPERATORS = {'=': '=', 'like': 'LIKE'}

    @classmethod
    def column(cls, field):
        if field == 'name' and cls.NAME_EXPRESSION:
            return cls.NAME_EXPRESSION
        config = cls.schema().get(field)
        return config['sql'] if config else None

    @classmethod
    def leaky(cls, field):
        if field.startswith('raw'):
            return 'x'
        config = cls.schema().get(field)
        return config['sql'] if config else None

    @classmethod
    def undeclared(cls, field):
        return cls.other_lookup().get(field)

    @classmethod
    def required(cls, field):
        found = cls.column(field)
        if found is not None:
            return found
        frappe.throw('no such field')

    @classmethod
    def recursive(cls, field):
        return cls.recursive(field)

    @classmethod
    def guarded(cls, database, field):
        if cls.column(field) is not None:
            pass
        found = cls.column(field)
        if found is not None:
            database.sql(f'SELECT {field}')

    @classmethod
    def required_column(cls, database, field):
        found = cls.required(field)
        if found:
            database.sql(f'SELECT {field}')

    @classmethod
    def clamped(cls, database, order):
        if order not in ('ASC', 'DESC'):
            order = 'ASC'
        database.sql(f'ORDER BY 1 {order}')

    @classmethod
    def operator(cls, database, key):
        found = cls.OPERATORS.get(key)
        database.sql(f'a {found} %s')

    @classmethod
    def other_variable(cls, database, field, other):
        found = cls.column(field)
        if found is not None:
            database.sql(f'SELECT {other}')

    @classmethod
    def reassigned(cls, database, field, other):
        found = cls.column(field)
        field = other
        if found is not None:
            database.sql(f'SELECT {field}')

    @classmethod
    def one_branch(cls, database, field, flag):
        if flag:
            found = cls.column(field)
            if found is None:
                return None
        database.sql(f'SELECT {field}')

    @classmethod
    def unguarded_return(cls, database, field):
        found = cls.leaky(field)
        if found is not None:
            database.sql(f'SELECT {field}')

    @classmethod
    def untrusted_lookup(cls, database, field):
        found = cls.undeclared(field)
        if found is not None:
            database.sql(f'SELECT {field}')

    @classmethod
    def recursion(cls, database, field):
        found = cls.recursive(field)
        if found is not None:
            database.sql(f'SELECT {field}')

    @classmethod
    def default_value(cls, database, key):
        database.sql(f'a {cls.OPERATORS.get(key, key)}')

    @classmethod
    def substring(cls, database, order):
        if order in 'ASC DESC':
            database.sql(f'ORDER BY 1 {order}')


class Child(Base):
    pass
