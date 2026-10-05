import mysql.connector
from werkzeug.security import generate_password_hash


conn = mysql.connector.connect(
    host="localhost",
    user="root",
    password="",
    database="maintenance_tracker"
)

cursor = conn.cursor()


full_name = "Administrator"
username = "admin"
email = "admin@gmail.com"
password = "admin123"
role = "Admin"
status = "approved"


hashed_password = generate_password_hash(password)


cursor.execute("""
    INSERT INTO users
    (full_name, username, email, password, role, status)
    VALUES (%s, %s, %s, %s, %s, %s)
""", (
    full_name,
    username,
    email,
    hashed_password,
    role,
    status
))


conn.commit()

cursor.close()
conn.close()


print("Admin berhasil dibuat!")
print("Username : admin")
print("Password : admin123")