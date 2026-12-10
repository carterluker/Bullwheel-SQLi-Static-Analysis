class DatabaseWrapper:
    def sql(self, query, values=()):
        if not isinstance(values, tuple):
            values = (values,)
        self.cursor.execute(query, values or None)
