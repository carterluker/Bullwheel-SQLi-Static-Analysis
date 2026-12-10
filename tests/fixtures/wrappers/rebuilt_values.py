class DatabaseWrapper:
    def sql(self, query, values=()):
        values = f'{query}{values}'
        self.cursor.execute(query, values)
