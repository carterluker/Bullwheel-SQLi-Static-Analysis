class Base(Document):
    TABLE = None
    JOINS = None

    @classmethod
    def count(cls, database):
        clauses = [f'SELECT COUNT(*) FROM {cls.TABLE}']
        if cls.JOINS is not None:
            for join in cls.JOINS:
                clauses.append(f'JOIN {join}')
        database.sql(' '.join(clauses))


class Plain(Base):
    TABLE = 'plain'


class Joined(Base):
    TABLE = 'joined'
    JOINS = ['a ON x = a.id', 'b ON y = b.id']
