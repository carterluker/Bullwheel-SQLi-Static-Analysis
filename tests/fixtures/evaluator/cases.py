PREFIX = 'SELECT 1'


def assignment(database):
    query = PREFIX
    query += ' FROM t'
    with database as db:
        db.sql(query)


def branches(database, flag):
    if flag:
        query = 'A'
    else:
        query = 'B'
    database.sql(query)


def optional_clause(database, flag):
    clauses = ['SELECT 1']
    if flag:
        clauses.append('WHERE x = %s')
    database.sql(' '.join(clauses))


def matching(database, kind):
    match kind:
        case 'a':
            query = 'A'
        case 'b':
            query = 'B'
    database.sql(query)


def attempted(database):
    try:
        query = 'A'
    except ValueError:
        query = 'B'
    database.sql(query if query else 'C')


def looping(database, names):
    clauses = ['SELECT']
    for name in names:
        if not name:
            continue
        clauses.append(name)
    database.sql(' '.join(clauses))


def appending_text(database, names):
    query = 'SELECT 1'
    for name in names:
        query += ', 2'
    database.sql(query)


def ended_path(database, flag):
    query = 'A'
    if flag:
        query = 'B'
        return None
    return database.sql(query)


def formatting(database, table):
    database.sql(f'a {table} ' + 'b %s' % table + ' c {} {name}'.format(table, name='d'))


def placeholders(database, ids):
    marks = ', '.join(['(%s)'] * len(ids))
    database.sql(f'VALUES {marks}')


def comprehension(database, columns):
    database.sql(', '.join([f'[{column}]' for column in columns]))


def unresolved(database, cls):
    clauses = ['SELECT']
    cls.extend_clauses(clauses)
    database.sql(' '.join(clauses + [cls.TABLE_NAME]))


def unsupported(database, number):
    database.sql(number ** 2)


def too_many(database, kind):
    if kind == 0:
        query = 'q0'
    elif kind == 1:
        query = 'q1'
    elif kind == 2:
        query = 'q2'
    elif kind == 3:
        query = 'q3'
    elif kind == 4:
        query = 'q4'
    elif kind == 5:
        query = 'q5'
    elif kind == 6:
        query = 'q6'
    elif kind == 7:
        query = 'q7'
    elif kind == 8:
        query = 'q8'
    elif kind == 9:
        query = 'q9'
    database.sql(query)


def nested_in_call(database):
    return list(database.sql('SELECT 2'))
