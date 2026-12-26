"""The same app as vulnerable_app.py with every problem fixed."""

import os
import sqlite3
import subprocess

from argon2 import PasswordHasher
from flask import Flask, request

app = Flask(__name__)
DB_PASSWORD = os.environ["DB_PASSWORD"]


@app.route("/user")
def get_user():
    user_id = request.args.get("id")
    query = "SELECT * FROM users WHERE id = ?"
    return str(sqlite3.connect("app.db").execute(query, (user_id,)).fetchall())


@app.route("/ping")
def ping():
    host = request.args["host"]
    return subprocess.check_output(["ping", "-c", "1", "--", host])


@app.route("/register", methods=["POST"])
def register():
    return PasswordHasher().hash(request.form["password"])


@app.route("/restore", methods=["POST"])
def restore():
    return str(request.get_json())
