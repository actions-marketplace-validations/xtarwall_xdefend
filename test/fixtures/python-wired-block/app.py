from flask import Flask
from xdefend import create_guard

app = Flask(__name__)
guard = create_guard(mode="block")
app.wsgi_app = guard.wsgi(app.wsgi_app)
