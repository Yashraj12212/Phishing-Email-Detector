from rapidocr import RapidOCR
from transformers import pipeline

print("1. Loading RapidOCR")
ocr_engine = RapidOCR()
print(" RapidOCR ready")

print("2. loading local phishing classifier")
classifier = pipeline(
    "text-classification",
    model ="cybersectony/phishing-email-detection-distilbert_v2.4.1",
)

sample = "URGENT: Your bank account has been suspended. Click here to verify your password immediately."
result = classifier(sample)
print(" Test prediction:",result)


# label_0 = safe 
#  label_1 = phishing