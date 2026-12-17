from fastapi import FastAPI
from xdefend import create_guard

app = FastAPI()
guard = create_guard()
app = guard.asgi(app)
