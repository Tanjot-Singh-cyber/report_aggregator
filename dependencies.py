# Dependency: validate the Bearer token via Supabase Auth and map to public.users

from types import SimpleNamespace
from typing import Optional
from fastapi import Header, HTTPException
from .database import supabase


async def get_current_user(authorization: Optional[str] = Header(None)):
    """Validate the Bearer JWT with Supabase Auth and return the matching public.users row."""
    if not authorization:
        raise HTTPException(status_code=401, detail="Missing Authorization header")

    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise HTTPException(status_code=401, detail="Invalid Authorization header")

    try:
        resp = supabase.auth.get_user(token)
    except Exception as e:
        raise HTTPException(status_code=401, detail=f"Invalid token: {e}")

    if resp is None or resp.user is None:
        raise HTTPException(status_code=401, detail="User not found")

    email = resp.user.email
    if not email:
        raise HTTPException(status_code=401, detail="Authenticated user has no email")

    # Map Supabase Auth user to integer ID in public.users
    try:
        res = supabase.from_("users").select("id, name, email").eq("email", email).limit(1).execute()
        if res.data:
            row = res.data[0]
        else:
            name = email.split("@")[0]
            ins = (
                supabase.from_("users")
                .insert({"name": name, "email": email, "password_hash": "supabase_auth"})
                .execute()
            )
            row = ins.data[0]
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to resolve user profile: {e}")

    return SimpleNamespace(id=row["id"], email=row["email"], name=row["name"])
