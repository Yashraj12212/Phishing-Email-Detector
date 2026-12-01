from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import FastAPI,File, UploadFile,HTTPException
from fastapi.staticfiles import StaticFiles
from analyzer import PhishingAnalyser

ALLOWED_TYPES = {"image./png","image./jpeg","image./webp"}
MAX_SIZE_BYTES = 5*1024 * 1024 #5MB 

analyzer: PhishingAnalyser|None= None

@asynccontextmanager
async def lifespan(app:FastAPI()):
    global analyzer
    analyzer = PhishingAnalyser()
    yield

app = FastAPI(title = "PhishyPhishy",lifespan=lifespan)

@app.post("/api/analyze")
async def analyze_email(file: UploadFile = File(...)):

    if not file.content_type or not file.content_type.startswith("image/"):
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported file type: {file.content_type}. Upload a PNG, JPG, or WEBP screenshot.",
        )
    
    image_bytes = await file.read()
    if len(image_bytes)> MAX_SIZE_BYTES:
        raise HTTPException(
            status_code = 400,
            detail="FIle too large. Maximum allowed size is 5MB",
        )

    return analyzer.analyze(image_bytes)

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"
app.mount("/",StaticFiles(directory=FRONTEND_DIR,html=True), name="frontend")

