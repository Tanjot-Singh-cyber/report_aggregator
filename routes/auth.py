from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, EmailStr
from ..database import supabase

router = APIRouter(prefix="/auth", tags=["auth"])


class LoginPayload(BaseModel):
    email: EmailStr
    password: str


class SignupPayload(BaseModel):
    email: EmailStr
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginPayload):
    try:
        resp = supabase.auth.sign_in_with_password(
            {"email": payload.email, "password": payload.password}
        )
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))
    return {"access_token": resp.session.access_token}


@router.post("/signup", response_model=TokenResponse)
def signup(payload: SignupPayload):
    try:
        resp = supabase.auth.sign_up(
            {"email": payload.email, "password": payload.password}
        )
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

    if resp.session:
        # Immediate login (email confirmation disabled in Supabase)
        return {"access_token": resp.session.access_token}

    # No session means email confirmation is required
    raise HTTPException(
        status_code=202,
        detail="Signup successful, please confirm your email before logging in.",
    )
