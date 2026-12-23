import os
import tempfile
import xml.etree.ElementTree as ET
from collections import defaultdict
from fastapi import APIRouter, HTTPException, Depends, UploadFile, File, Form
from pydantic import BaseModel
from typing import List, Optional

from ..dependencies import get_current_user
from ..database import supabase
from ..parsers.nmap import parse_nmap
from ..parsers.zap import parse_zap
from ..services.normalize import normalize_nmap_findings, normalize_zap_findings
from ..services.deduplicate import calculate_match_score, is_duplicate
from ..services.delta import (
    get_previous_scan,
    get_findings_by_scan,
    determine_current_state,
    find_resolved_findings,
)
from ..services.scoring import calculate_raw_score

router = APIRouter(prefix="/scans", tags=["scans"])


class ScanCreate(BaseModel):
    asset_id: int
    tool: str


class ScanOut(BaseModel):
    id: int
    asset_id: int
    tool: str
    created_at: Optional[str] = None

    class Config:
        extra = "allow"


def _get_user_asset_ids(user_id: int) -> List[int]:
    res = supabase.from_("assets").select("id").eq("user_id", user_id).execute()
    return [row["id"] for row in res.data]


def _detect_tool(file_path: str, requested_tool: Optional[str]) -> str:
    if requested_tool and requested_tool.lower() in ("nmap", "zap"):
        return requested_tool.lower()
    tree = ET.parse(file_path)
    root_tag = tree.getroot().tag
    if root_tag == "nmaprun":
        return "nmap"
    if root_tag == "OWASPZAPReport":
        return "zap"
    raise ValueError(f"Unsupported XML root tag: <{root_tag}>. Expected <nmaprun> or <OWASPZAPReport>.")


@router.get("/", response_model=List[ScanOut])
def list_scans(user=Depends(get_current_user)):
    try:
        asset_ids = _get_user_asset_ids(user.id)
        if not asset_ids:
            return []
        res = (
            supabase.from_("scans")
            .select("*")
            .in_("asset_id", asset_ids)
            .order("id", desc=True)
            .execute()
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
    return res.data


@router.post("/", response_model=ScanOut)
def create_scan(payload: ScanCreate, user=Depends(get_current_user)):
    try:
        asset_check = (
            supabase.from_("assets")
            .select("id")
            .eq("id", payload.asset_id)
            .eq("user_id", user.id)
            .execute()
        )
        if not asset_check.data:
            raise HTTPException(status_code=404, detail="Asset not found for this user")

        res = (
            supabase.from_("scans")
            .insert({"asset_id": payload.asset_id, "tool": payload.tool})
            .execute()
        )
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))
    return res.data[0]


@router.post("/upload")
async def upload_scan_xml(
    file: UploadFile = File(...),
    tool: Optional[str] = Form("auto"),
    user=Depends(get_current_user),
):
    """Upload an Nmap or OWASP ZAP XML report, normalize, deduplicate within scan, score, and track delta."""
    content = await file.read()
    if not content:
        raise HTTPException(status_code=400, detail="Uploaded file is empty")

    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=".xml") as tmp:
            tmp.write(content)
            tmp_path = tmp.name

        detected_tool = _detect_tool(tmp_path, tool)
        if detected_tool == "nmap":
            normalized = normalize_nmap_findings(parse_nmap(tmp_path))
        else:
            normalized = normalize_zap_findings(parse_zap(tmp_path))
    except ET.ParseError as e:
        raise HTTPException(status_code=400, detail=f"Invalid XML file: {e}")
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    finally:
        if tmp_path and os.path.exists(tmp_path):
            os.remove(tmp_path)

    if not normalized:
        return {
            "tool": detected_tool,
            "scans_created": [],
            "findings_inserted": 0,
            "duplicates_skipped": 0,
            "delta_summary": {"new": 0, "continued": 0, "resolved": 0},
            "findings": [],
        }

    # Group findings by host so each host gets/reuses its own asset and scan
    by_host = defaultdict(list)
    for item in normalized:
        host = item.get("host") or "unknown"
        by_host[host].append(item)

    scans_created = []
    inserted_findings = []
    duplicates_skipped = 0
    delta_counts = {"new": 0, "continued": 0, "resolved": 0}

    try:
        for host, items in by_host.items():
            asset_res = (
                supabase.from_("assets")
                .select("id")
                .eq("user_id", user.id)
                .eq("host", host)
                .limit(1)
                .execute()
            )
            if asset_res.data:
                asset_id = asset_res.data[0]["id"]
            else:
                new_asset = (
                    supabase.from_("assets")
                    .insert({"user_id": user.id, "host": host})
                    .execute()
                )
                asset_id = new_asset.data[0]["id"]

            scan_res = (
                supabase.from_("scans")
                .insert({"asset_id": asset_id, "tool": detected_tool})
                .execute()
            )
            scan_row = scan_res.data[0]
            scans_created.append(scan_row)

            previous_scan = get_previous_scan(asset_id, scan_row["id"])
            previous_findings = (
                get_findings_by_scan(previous_scan["id"]) if previous_scan else []
            )

            scan_inserted = []
            for f in items:
                # Deduplicate within the same uploaded report
                if any(
                    is_duplicate(calculate_match_score(f, existing))
                    for existing in scan_inserted
                ):
                    duplicates_skipped += 1
                    continue

                severity = f.get("severity")
                record = {
                    "scan_id": scan_row["id"],
                    "title": f["title"],
                    "description": f.get("description"),
                    "severity": severity,
                    "cve_id": f.get("cve_id"),
                    "host": host,
                    "port": f.get("port"),
                    "endpoint": f.get("endpoint"),
                    "status": "new",
                    "cvss_score": calculate_raw_score(severity) if severity else None,
                }
                ins = supabase.from_("findings").insert(record).execute()
                row = ins.data[0]

                if previous_findings:
                    state = determine_current_state(row, previous_findings)
                    delta_counts[state] += 1
                else:
                    delta_counts["new"] += 1

                scan_inserted.append(row)
                inserted_findings.append(row)

            if previous_findings:
                resolved = find_resolved_findings(previous_findings, scan_inserted)
                delta_counts["resolved"] += len(resolved)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to store parsed report: {e}")

    return {
        "tool": detected_tool,
        "scans_created": scans_created,
        "findings_inserted": len(inserted_findings),
        "duplicates_skipped": duplicates_skipped,
        "delta_summary": delta_counts,
        "findings": inserted_findings,
    }
