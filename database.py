import os
from pathlib import Path

from dotenv import load_dotenv
from supabase import Client, create_client

# Load the .env file located in the same directory as this module
env_path = Path(__file__).resolve().parent / ".env"
load_dotenv(dotenv_path=env_path)

SUPABASE_URL = os.getenv("SUPABASE_URL")
SUPABASE_KEY = os.getenv("SUPABASE_KEY")

if not SUPABASE_URL or not SUPABASE_KEY:
    raise RuntimeError("Supabase credentials not found – check that .env contains SUPABASE_URL and SUPABASE_KEY")

supabase: Client = create_client(SUPABASE_URL, SUPABASE_KEY)