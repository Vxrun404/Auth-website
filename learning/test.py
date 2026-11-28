import os
from pymongo import MongoClient
from pathlib import Path
from pymongo.errors import PyMongoError
from fastapi import FastAPI
from dotenv import load_dotenv
import certifi

load_dotenv()

MONGO_URI = os.getenv("MONGO_URI")
if not MONGO_URI:
    raise RuntimeError("MONGO_URI is not set in the environment")

client = MongoClient(MONGO_URI, tlsCAFile=certifi.where() ,serverSelectionTimeoutMS=5000)
print("Connected to mongodb client:", client)

try:
    client.admin.command("ping")
    print("Server is live")

except PyMongoError as e:
    print("Could not reach mongodb server:", e)

