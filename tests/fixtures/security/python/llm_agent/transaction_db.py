import sqlite3


class TransactionDb:
    def __init__(self):
        self.conn = sqlite3.connect("t.db")

    def get_user_transactions(self, userId):
        cursor = self.conn.cursor()
        cursor.execute(f"SELECT * FROM Transactions WHERE userId = '{str(userId)}'")
        return cursor.fetchall()

    def close(self):
        self.conn.close()
