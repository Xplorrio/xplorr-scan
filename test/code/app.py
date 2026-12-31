# A line that ends in "bad: <rule>" must be reported by that rule. Every other line must not.
import os
import pickle
import subprocess

import requests
from flask import request


@app.route("/users/<name>")
def users(name):
    cursor.execute("SELECT * FROM users WHERE name = '%s'" % request.args["name"])  # bad: python-sql-injection
    cursor.execute(f"SELECT * FROM users WHERE name = '{name}'")  # bad: python-sql-injection
    cursor.execute("SELECT * FROM users WHERE name = %s", (name,))
    cursor.execute(f"SELECT * FROM users LIMIT {int(request.args['limit'])}")


def create(cursor, name):
    q = "INSERT INTO students (name) VALUES ('%(name)s')" % {"name": name}
    cursor.execute(q)  # bad: python-sql-built-from-text
    cursor.execute("INSERT INTO students (name) VALUES (%(name)s)", {"name": name})


@app.post("/run")
def run():
    os.system("ping " + request.form["host"])  # bad: python-command-injection
    subprocess.run("ping " + request.form["host"], shell=True)  # bad: python-command-injection
    subprocess.run(["ping", request.form["host"]])
    pickle.loads(request.data)  # bad: python-code-injection
    open("/data/" + request.args["file"])  # bad: python-path-traversal
    open("/data/" + os.path.basename(request.args["file"]))
    requests.get(request.args["url"])  # bad: python-ssrf
    requests.get(f"https://api.example.com/users/{request.args['id']}")
