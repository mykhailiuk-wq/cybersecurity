# Lab 11 — Python + MySQL authentication service

A deliberately protected registration/authentication web application for the
cybersecurity practical. It stores only salted password hashes and uses bound
parameters for every SQL statement, so the SQL injection payloads from the
assignment cannot bypass authentication or extract data.

> The assignment text contained PHP leftovers (`password_hash()`, PDO,
> `php -S ...`). This project is the **Python** version: Werkzeug's
> `generate_password_hash()` / `check_password_hash()` replace
> `password_hash()` / `password_verify()`, and PyMySQL bound parameters replace
> PDO prepared statements.

## Project structure

```
lab11/
├── app/
│   ├── __init__.py
│   ├── bootstrap.py       # configuration + Flask app factory
│   ├── db.py              # PyMySQL/SQLite access, bound-parameter helpers
│   ├── security.py        # salted PBKDF2 password hashing
│   ├── validation.py      # server-side input validation
│   └── routes.py          # register / login / logout / dashboard
├── public/
│   ├── templates/         # Jinja templates (autoescaped)
│   └── static/style.css
├── database/
│   ├── schema.sql         # MySQL schema
│   └── schema_sqlite.sql  # isolated local fallback schema
├── tests/
│   ├── test_validation.py
│   ├── test_app.py
│   └── sqli_payloads.txt
├── .env.example
├── requirements.txt
├── app.py                 # entry point
└── README.md
```

## Installation on Windows

Verified locally with **Python 3.11.9** and **MySQL Server 8.0.43** (service
`MySQL80` running).

1. From `D:\cybersecurity\lab11`, install the dependencies:

   ```powershell
   python -m pip install -r requirements.txt
   ```

2. Create a dedicated database and user in MySQL (adjust the password):

   ```sql
   CREATE DATABASE lab11 CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
   CREATE USER 'lab11'@'localhost' IDENTIFIED BY 'choose-a-strong-password';
   GRANT ALL PRIVILEGES ON lab11.* TO 'lab11'@'localhost';
   FLUSH PRIVILEGES;
   ```

3. Copy `.env.example` to `.env` and set `DB_USER`, `DB_PASSWORD`, `DB_NAME`
   and a long random `SECRET_KEY`.

4. Create the tables and start the server:

   ```powershell
   cd D:\cybersecurity\lab11
   python app.py init-db
   python app.py
   ```

5. Open <http://127.0.0.1:8000>.

### Local fallback without MySQL credentials

A ready-to-run `.env` is included with `DB_DRIVER=sqlite` and the database file
`database/lab11_dev.sqlite3`. Run the same two commands above and you can log
in immediately with the verification account `web_user_1` / `S3cretPass!`.
The application code is identical; only the driver changes. To switch to the
target MySQL database, set `DB_DRIVER=mysql` in `.env` and supply the
credentials you created in step 2, then run `python app.py init-db` again.

## How the SQL injection defences work

| Layer | Implementation | Effect |
|-------|----------------|--------|
| Parameterized queries | `query_one()` / `execute()` in `app/db.py` pass values separately from SQL (`%s` → `?` for SQLite) | Payloads are treated as literal strings, never as SQL syntax |
| Strict registration validation | `validate_username()` allows only `[A-Za-z0-9_]{3,64}` | Quotes, spaces and comment markers are rejected up front |
| Hashed passwords | PBKDF2-HMAC-SHA256 with a random salt per password | No plaintext or reusable hash is stored |
| Generic login errors | same message for unknown user and wrong password | No username enumeration / data disclosure |
| Escaped output | Jinja autoescaping | Stored values cannot inject markup into pages |

Login intentionally allows punctuation in the username field so that the
payloads actually reach the parameterized query — this demonstrates that the
query itself is safe, not just the input filter.

## SQL injection testing

Try these in the **username** field (the same list is in `tests/sqli_payloads.txt`
and on the home page):

```
' OR '1'='1
admin' --
') OR ('1'='1
```

Expected result: authentication fails with `Invalid username or password`, the
dashboard is not shown, and no database data appears in the response. On the
registration form they are rejected by validation.

Run the automated checks with:

```powershell
python -m unittest discover -s tests -t .
```

## Practical-part notes

* **Step 1 (software):** Python 3.11.9, pip and MySQL Server 8.0.43 are
  installed on this Windows machine; MySQL is running. The Python dependencies
  are listed in `requirements.txt`.
* **Step 2 (deployment):** this repository is the local implementation. Public
  hosting (for example PythonAnywhere or Render with a managed MySQL instance)
  requires an account, so it is not performed here; copy the project, set the
  same environment variables there and run `python app.py init-db`.
* **Step 3 (payloads):** included above and in `tests/sqli_payloads.txt`.
* **Steps 4–5 (successful extraction / hash cracking):** this implementation
  is intentionally protected, so it cannot produce those results. As noted in
  the assignment, use a *separate* intentionally vulnerable application with
  dummy data in an isolated local environment for that demonstration — it is
  deliberately not part of this secure project.
