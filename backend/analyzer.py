import io
import re
from PIL import Image
import numpy as np
from rapidocr import RapidOCR
from rapidfuzz import fuzz
from transformers import pipeline

# common domains
PROTECTED_DOMAINS =[
    "google.com","microsoft.com", "apple.com", "amazon.com", "amazon.in","paypal.com", "netflix.com", "linkedin.com",
    "instagram.com", "facebook.com", "hdfcbank.com", "sbi.co.in", "icicibank.com", "axisbank.com", "paytm.com",
    "incometax.gov.in", "uidai.gov.in","zomato.com"
]

SUSPICIOUS_TLDS = (".xyz",".top",".click",".tk",".ml", ".gq", ".work", ".zip", ".buzz")

URGENCY_PATTERNS = [
    r"account\s+(has\s+been\s+)?(suspended|locked|compromised|limited)",
    r"verify\s+your\s+(account|identity|password|kyc)",
    r"immediate\s+action\s+required",
    r"urgent|act\s+now|within\s+24\s+hours",
    r"click\s+(here|below)\s+to\s+(login|verify|update)",
    r"unauthorized\s+(login|transaction|access)"
]

class PhishingAnalyser:
    def __init__(self):
        print("Loading RapidOCR")
        self.ocr = RapidOCR()
        print("Loading DistilBERT phishing classifier...")
        self.classifier = pipeline(
            "text-classification",
            model = "cybersectony/phishing-email-detection-distilbert_v2.4.1",
            truncation = True,
            max_length = 512,
        )

    def _extract_text(self, image_bytes:bytes)->str:
        image = Image.open(io.BytesIO(image_bytes)).convert("RGB")
        img_np = np.array(image)
        result = self.ocr(img_np)


        # handling rapidocr output or tuple fallback
        if hasattr(result,"txts") and result.txts:
            return " ".join(result.txts)
        if isinstance(result,tuple) and result[0]:
            return " ".join([line[1] for line in result[0]])
        return ""

    def _extract_entities(self,text:str)->dict:
        emails = list(set(re.findall(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",text)))
        urls = list(set(re.findall(r"(?:https?://|www\.)[^\s<>\"']+",text,re.IGNORECASE)))
        return {"emails":emails,"urls":urls}

    def _extract_domains(self,entities:dict)->list[str]:
        domains = set()
        for email in entities["emails"]:
            domains.add(email.split("@")[-1].lower())
        for url in entities["urls"]:
            cleaned = re.sub(r"^https?://","",url,flags= re.IGNORECASE)
            cleaned = re.sub(r"^www\.","",cleaned,flags= re.IGNORECASE)
            domain = cleaned.split("/")[0].split(":")[0].lower()
            if domain:
                domains.add(domain)
        return list(domains)

    def _run_heuristics(self,text:str, domains: list[str])-> tuple[int,list[str]]:
        score = 0
        red_flag = []
        for domain in domains:
            # 1. Raw IP
            if re.match(r"^\d{1,3}(\.\d{1,3}){3}$",domain):
                score += 40
                red_flag.append(f"Raw IP address used in link: {domain}")
                continue

            # 2. Suspicious TLD
            if domain.endswith(SUSPICIOUS_TLDS):
                score += 25
                red_flag.append(f"Suspicious top-level domain detected: {domain}")

            # 3. Typosquatting check against protected domains
            for legit in PROTECTED_DOMAINS:
                similarity = fuzz.ratio(domain,legit)
                if 78 <= similarity < 100:
                    score += 45
                    red_flag.append(f"Possible typosquatting: '{domain}' closely resembles '{legit}'")
                    break

        text_lower = text.lower()
        matched_cues = 0
        for pattern in URGENCY_PATTERNS:
            if re.search(pattern,text_lower):
                matched_cues += 1

        if matched_cues>0:
            score += min (matched_cues*15 , 35)
            red_flag.append(f"Detected {matched_cues} high-urgency or credential-harvesting cue(s)")

        return min(score,100),red_flag

    def analyze(self, image_bytes:bytes)->dict:
        extracted_text = self._extract_text(image_bytes).strip()

        if not extracted_text:
            return {
                "verdict": "Unreadable",
                "risk_score": 0,
                "ml_confidence": 0.0,
                "red_flags":["No readable text was found in the screenshot."],
                "extracted_entities":{"emails":[],"urls":[]},
                "extracted_text":"",
            }

        # Stage 2A: ML Classification
        prediction = self.classifier(extracted_text)[0]
        label = prediction["label"]
        raw_score = prediction["score"]
        ml_phishing_prob = raw_score if label == "LABEL_1" else (1.0- raw_score)
        ml_score = ml_phishing_prob*100

        # Stage 2B: Offline heuristics
        entities = self._extract_entities(extracted_text)
        domains = self._extract_domains(entities)
        heuristics_score,red_flags= self._run_heuristics(extracted_text,domains)
        

        #stage 3: weighted fusion (60% ML model + 40% heuristic)
        final_score = int(round((0.6*ml_score)+(0.4* heuristics_score)))

        if heuristics_score>= 40 and final_score < 65:
            final_score = 65

        if heuristics_score==0 and len(entities["urls"])==0:
            final_score = int(round(final_score*0.5))

        if heuristics_score==0 and any(d in PROTECTED_DOMAINS for d in domains):
            final_score = max(0,final_score-20)

        if final_score >= 70:
            verdict = "High Risk"
        elif final_score>= 35:
            verdict = "Suspicious"
        else:
            verdict = "Safe"
        if ml_phishing_prob>= 0.75 and final_score >=35:
            red_flags.insert(0,f"AI model flagged phishing intent ({ml_score:.0f}% confidence)")

        return {
            "verdict": verdict,
            "risk_score": final_score,
            "ml_confidence": round(ml_phishing_prob,4),
            "red_flags": red_flags if red_flags else ["No phishing indicators detected."],
            "extracted_entities": entities,
            "extracted_text":extracted_text,
        }