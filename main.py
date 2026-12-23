from pathlib import Path
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from report_aggregator.routes.auth import router as auth_router
from report_aggregator.routes.scans import router as scans_router
from report_aggregator.routes.assets import router as assets_router
from report_aggregator.routes.findings import router as findings_router
from fastapi.responses import RedirectResponse

app = FastAPI()

# CORS – allow any origin for dev, but do NOT allow credentials with a wildcard origin
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Serve the UI at /ui (static files)
app.mount(
    "/ui",
    StaticFiles(directory=str(Path(__file__).resolve().parent / "frontend"), html=True),
    name="ui",
)

app.include_router(auth_router)
app.include_router(scans_router)
app.include_router(assets_router)
app.include_router(findings_router)

@app.get("/", include_in_schema=False)
def root():
    return RedirectResponse(url="/ui/")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("report_aggregator.main:app", host="127.0.0.1", port=8000, reload=True)
