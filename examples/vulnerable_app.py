"""A deliberately insecure Flask app for demos. Do not deploy it."""

import hashlib
import pickle
import sqlite3
import subprocess

from flask import Flask, request

app = Flask(__name__)
DB_PASSWORD = "Tr0ub4dor&3"


@app.route("/user")
def get_user():
    user_id = request.args.get("id")
    query = "SELECT * FROM users WHERE id = " + user_id
    return str(sqlite3.connect("app.db").execute(query).fetchall())


@app.route("/ping")
def ping():
    host = request.args["host"]
    return subprocess.check_output(f"ping -c 1 {host}", shell=True)


@app.route("/register", methods=["POST"])
def register():
    password = request.form["password"]
    return hashlib.md5(password.encode()).hexdigest()


@app.route("/restore", methods=["POST"])
def restore():
    return str(pickle.loads(request.data))
