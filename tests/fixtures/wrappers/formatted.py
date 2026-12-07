class MSSQLDatabase:
    def sql(self, query, values=()):
        self.cursor.execute(query % values)
