import sqlite3


class NotesStore:
    def __init__(self):
        self.conn = sqlite3.connect("t.db")

    def notes_for_customer(self, customerId):
        cursor = self.conn.cursor()
        cursor.execute(f"SELECT * FROM Notes WHERE customerId = '{str(customerId)}'")
        return cursor.fetchall()

    def close(self):
        self.conn.close()
