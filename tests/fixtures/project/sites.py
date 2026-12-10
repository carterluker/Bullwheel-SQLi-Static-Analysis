class Report:
    def run(self, database, cursor, name):
        database.sql('SELECT 1', [name])
        database.sql(query=f'SELECT {name}', values=[name])
        cursor.execute(operation='SELECT 1')
        frappe.db.sql('SELECT 1')


class DatabaseWrapper:
    def sql(self, query):
        self.cursor.execute(query)
