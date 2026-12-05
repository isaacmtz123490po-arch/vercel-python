from flask import Flask, jsonify
import sys

app = Flask(__name__)

app.add_url_rule("/", "home", lambda: "Hola desde Python en Vercel")
app.add_url_rule("/api/info", "info", lambda: jsonify(python=sys.version, status="ok"))
