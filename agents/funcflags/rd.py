import sqlite3,sys
db=sqlite3.connect(sys.argv[1])
try:
    db.execute("PRAGMA writable_schema=ON")
    print(db.execute(sys.argv[2]).fetchall())
except Exception as e:
    print("ERR",e)
