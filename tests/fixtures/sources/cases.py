@frappe.whitelist()
def constant_caller(database):
    constant_helper(database, 'Products')


def constant_helper(database, table):
    database.sql(f'SELECT * FROM {table}')


@frappe.whitelist(allow_guest=True)
def request_caller(database, name):
    outer_helper(database, name)


def outer_helper(database, name):
    inner_helper(database, name)


def inner_helper(database, name):
    database.sql(f"SELECT 1 WHERE a = '{name}'")


def recursive_helper(database, value):
    database.sql(f'SELECT {value}')
    recursive_helper(database, value)


def uncalled(database, value):
    database.sql(f'SELECT 1 WHERE a = {value}')


@frappe.whitelist()
def keyword_arguments(database, **kwargs):
    database.sql(f"SELECT * FROM {kwargs['table']}")


def form_value(database):
    name = frappe.form_dict.get('name')
    database.sql('SELECT 1 WHERE a = ' + name)


def escaped(database):
    value = frappe.db.escape(frappe.form_dict.get('name'))
    database.sql(f'SELECT 1 WHERE a = {value}')


@frappe.whitelist()
def numeric(database, count):
    database.sql(f'SELECT TOP {int(count)} * FROM t')


@frappe.whitelist()
def quoted_placeholder(database, name):
    database.sql("SELECT 1 WHERE a = '%s'", [name])


@frappe.whitelist()
def wildcard(database, name):
    database.sql('SELECT 1 WHERE a LIKE %s', [name])


@frappe.whitelist()
def bypass(cursor, name):
    cursor.execute('SELECT ' + name)


def execution(database):
    database.sql('EXEC refresh_totals')
