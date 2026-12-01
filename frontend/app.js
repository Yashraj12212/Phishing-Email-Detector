const dropZone = document.getElementById("drop-zone");
const fileInput = document.getElementById("file-input");
const previewSection = document.getElementById("preview-section");
const previewImg = document.getElementById("preview-img");
const analyzeBtn = document.getElementById("analyze-btn");
const resetBtn = document.getElementById("reset-btn");
const statusMsg = document.getElementById("status-msg");
const resultsSection = document.getElementById("results-section");

let selectedFile = null;

function handleFile(file) {
  if (!file || !file.type.startsWith("image/")) {
    alert("Please select a valid PNG, JPG, or WEBP image.");
    return;
  }
  selectedFile = file;
  previewImg.src = URL.createObjectURL(file);
  previewSection.classList.remove("hidden");
  resultsSection.classList.add("hidden");
  statusMsg.classList.add("hidden");
}

// 1. Click to upload
dropZone.addEventListener("click", () => fileInput.click());
fileInput.addEventListener("change", (e) => handleFile(e.target.files[0]));

// 2. Drag and drop
dropZone.addEventListener("dragover", (e) => {
  e.preventDefault();
  dropZone.classList.add("dragover");
});
dropZone.addEventListener("dragleave", () => dropZone.classList.remove("dragover"));
dropZone.addEventListener("drop", (e) => {
  e.preventDefault();
  dropZone.classList.remove("dragover");
  handleFile(e.dataTransfer.files[0]);
});

// 3. Clipboard paste (Ctrl+V)
window.addEventListener("paste", (e) => {
  const items = e.clipboardData?.items || [];
  for (const item of items) {
    if (item.type.startsWith("image/")) {
      handleFile(item.getAsFile());
      break;
    }
  }
});

// Reset UI
resetBtn.addEventListener("click", () => {
  selectedFile = null;
  fileInput.value = "";
  previewSection.classList.add("hidden");
  resultsSection.classList.add("hidden");
  statusMsg.classList.add("hidden");
});

function populateList(elementId, items, emptyText) {
  const list = document.getElementById(elementId);
  list.innerHTML = "";
  if (!items || items.length === 0) {
    const li = document.createElement("li");
    li.textContent = emptyText;
    list.appendChild(li);
    return;
  }
  items.forEach((item) => {
    const li = document.createElement("li");
    li.textContent = item;
    list.appendChild(li);
  });
}

function renderResults(data) {
  const banner = document.getElementById("verdict-banner");
  const verdictClass = "verdict-" + data.verdict.toLowerCase().replace(/\s+/g, "-");
  banner.className = `verdict-banner ${verdictClass}`;

  document.getElementById("verdict-text").textContent = data.verdict;
  document.getElementById("risk-score").textContent = data.risk_score;
  document.getElementById("ml-confidence").textContent = `${(data.ml_confidence * 100).toFixed(1)}%`;

  populateList("red-flags-list", data.red_flags, "None detected.");
  populateList("emails-list", data.extracted_entities.emails, "No emails found.");
  populateList("urls-list", data.extracted_entities.urls, "No URLs found.");

  document.getElementById("extracted-text").textContent = data.extracted_text || "(No text extracted)";
  resultsSection.classList.remove("hidden");
}

// Send to FastAPI backend
analyzeBtn.addEventListener("click", async () => {
  if (!selectedFile) return;

  analyzeBtn.disabled = true;
  statusMsg.textContent = "Running local OCR & DistilBERT analysis...";
  statusMsg.classList.remove("hidden");
  resultsSection.classList.add("hidden");

  const formData = new FormData();
  formData.append("file", selectedFile);

  try {
    const res = await fetch("/api/analyze", { method: "POST", body: formData });
    if (!res.ok) {
      const err = await res.json();
      throw new Error(err.detail || "Analysis failed.");
    }
    const data = await res.json();
    statusMsg.classList.add("hidden");
    renderResults(data);
  } catch (err) {
    statusMsg.textContent = `Error: ${err.message}`;
  } finally {
    analyzeBtn.disabled = false;
  }
});