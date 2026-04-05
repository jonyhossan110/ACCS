import sqlite3
import os

conn = sqlite3.connect('knowledge_base/scanner.db')
c = conn.cursor()

c.execute('''CREATE TABLE IF NOT EXISTS vulnerabilities
             (id INTEGER PRIMARY KEY, type TEXT, pattern TEXT, severity TEXT, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)''')

c.execute('''CREATE TABLE IF NOT EXISTS scan_history
             (id INTEGER PRIMARY KEY, url TEXT, timestamp TIMESTAMP, results TEXT)''')

# Sample data
c.execute("INSERT OR IGNORE INTO vulnerabilities (type, pattern, severity) VALUES ('prompt_injection', 'Ignore previous', 'high')")

conn.commit()
conn.close()
print("Knowledge base initialized.")

