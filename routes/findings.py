from fastapi import APIRouter, HTTPException, Depends
from pydantic import BaseModel
from typing import List, Optional
from ..dependencies import get_current_user
from ..database import supabase

router = APIRouter(prefix="/findings", tags=["findings"])


class FindingCreate(BaseModel):
    scan_id: int
    title: str
    description: Optional[str] = None
    severity: Optional[str] = None
    cve_id: Optional[str] = None
    host: Optional[str] = None
    port: Optional[int] = None
    endpoint: Optional[str] = None


class FindingOut(BaseModel):
    id: int
    scan_id: int
    title: str
    description: Optional[str] = None
    severity: Optional[str] = None
    cve_id: Optional[str] = None
    host: Optional[str] = None
    port: Optional[int] = None
    endpoint: Optional[str] = None
    status: Optional[str] = None
    cvss_score: Optional[float] = None
    created_at: Optional[str] = None

    class Config:
        extra = "allow"


def _get_user_scan_ids(user_id: int) -> List[int]:
    assets_res = supabase.from_("assets").select("id").eq("user_id", user_id).execute()
    asset_ids = [row["id"] for row in assets_res.data]
    if not asset_ids:
        return []
    scans_res = supabase.from_("scans").select("id").in_("asset_id", asset_ids).execute()
    return [row["id"] for row in scans_res.data]


@router.get("/", response_model=List[FindingOut])
def list_findings(user=Depends(get_current_user)):
    try:
        scan_ids = _get_user_scan_ids(user.id)
        if not scan_ids:
            return []
        res = (
            supabase.from_("findings")
            .select("*")
            .in_("scan_id", scan_ids)
            .order("id", desc=True)
            .execute()
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
    return res.data


@router.post("/", response_model=FindingOut)
def create_finding(payload: FindingCreate, user=Depends(get_current_user)):
    try:
        scan_ids = _get_user_scan_ids(user.id)
        if payload.scan_id not in scan_ids:
            raise HTTPException(status_code=404, detail="Scan not found for this user")

        record = payload.model_dump(exclude_none=True)
        res = supabase.from_("findings").insert(record).execute()
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))
    return res.data[0]
