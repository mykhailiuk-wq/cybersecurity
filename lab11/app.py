"""Entry point for the lab11 authentication service.

Run:
    python app.py                  start the development server on 127.0.0.1:8000
    python app.py init-db         create the tables described in database/schema*.sql
"""
from __future__ import annotations

import sys

from app.bootstrap import create_app

app = create_app()


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "init-db":
        with app.app_context():
            from app.db import init_db

            init_db()
        print(f"Schema created for DB_DRIVER={app.config['DB_DRIVER']!r}.")
    else:
        app.run(
            host="127.0.0.1",
            port=8000,
            debug=app.config["FLASK_DEBUG"],
        )
