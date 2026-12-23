from fastapi import APIRouter, HTTPException, Depends
from pydantic import BaseModel
from typing import List, Optional
from ..dependencies import get_current_user
from ..database import supabase

router = APIRouter(prefix="/assets", tags=["assets"])


class AssetCreate(BaseModel):
    host: str


class AssetOut(BaseModel):
    id: int
    user_id: int
    host: str
    created_at: Optional[str] = None

    class Config:
        extra = "allow"


@router.get("/", response_model=List[AssetOut])
def list_assets(user=Depends(get_current_user)):
    try:
        res = (
            supabase.from_("assets")
            .select("*")
            .eq("user_id", user.id)
            .order("id", desc=True)
            .execute()
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
    return res.data


@router.post("/", response_model=AssetOut)
def create_asset(payload: AssetCreate, user=Depends(get_current_user)):
    record = {"host": payload.host, "user_id": user.id}
    try:
        res = supabase.from_("assets").insert(record).execute()
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))
    return res.data[0]
