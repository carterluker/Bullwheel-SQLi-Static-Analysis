class DatabaseWrapper:
    def sql(self, query, values=()):
        query = query.format(*values)
        self.cursor.execute(query)
