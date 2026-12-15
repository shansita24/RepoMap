import sqlite3


class UserDb:
    def __init__(self):
        self.conn = sqlite3.connect("shop.db")
        cursor = self.conn.cursor()
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS Users (
                customerId INTEGER PRIMARY KEY,
                username TEXT NOT NULL,
                password TEXT NOT NULL
            )
        ''')
        self.conn.commit()

    def notes_for_customer(self, customerId):
        cursor = self.conn.cursor()
        cursor.execute(f"SELECT * FROM Notes WHERE customerId = '{str(customerId)}'")
        return cursor.fetchall()

    def close(self):
        self.conn.close()
