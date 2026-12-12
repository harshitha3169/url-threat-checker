// ============================================================================
// DOM Elements & In-Memory State
// ============================================================================
const form = document.getElementById("check-form");
const urlInput = document.getElementById("url-input");
const checkBtn = document.getElementById("check-btn");
const btnLabel = checkBtn.querySelector(".btn-label");
const errorBox = document.getElementById("error-box");

const resultCard = document.getElementById("result-card");
const verdictBadge = document.getElementById("verdict-badge");
const verdictIcon = document.getElementById("verdict-icon");
const verdictText = document.getElementById("verdict-text");
const resultExplanation = document.getElementById("result-explanation");
const copyBtn = document.getElementById("copy-btn");

const gaugeArc = document.getElementById("gauge-arc");
const gaugePercent = document.getElementById("gauge-percent");

const detailsToggle = document.getElementById("details-toggle");
const detailsPanel = document.getElementById("details-panel");
const featuresTbody = document.getElementById("features-tbody");

const recentSection = document.getElementById("recent-section");
const recentList = document.getElementById("recent-list");

// Stores the last 5 checked URLs in memory only (cleared on page reload)
const recentChecks = [];
let latestResult = null;

// Inline SVG icons for verdict badge
const WARNING_ICON = `
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
    <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>
    <line x1="12" y1="9" x2="12" y2="13"/>
    <line x1="12" y1="17" x2="12.01" y2="17"/>
  </svg>`;

const CHECK_ICON = `
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round">
    <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/>
    <polyline points="22 4 12 14.01 9 11.01"/>
  </svg>`;

// ============================================================================
// Helper Functions
// ============================================================================
function showError(message) {
  errorBox.textContent = message;
  errorBox.classList.remove("hidden");
}

function clearError() {
  errorBox.textContent = "";
  errorBox.classList.add("hidden");
}

function setLoading(isLoading) {
  checkBtn.disabled = isLoading;
  checkBtn.classList.toggle("loading", isLoading);
  btnLabel.textContent = isLoading ? "Checking..." : "Check URL";
}

function updateGauge(probability) {
  const clamped = Math.max(0, Math.min(100, probability));
  // Semicircle arc length is 220 (pi * 70)
  const arcLength = 220;
  const offset = arcLength - (arcLength * clamped) / 100;
  gaugeArc.style.strokeDashoffset = String(offset);
  gaugePercent.textContent = `${clamped.toFixed(1)}%`;
}

function renderFeatureTable(features) {
  featuresTbody.innerHTML = "";
  for (const item of features) {
    const row = document.createElement("tr");

    const labelCell = document.createElement("td");
    labelCell.textContent = item.label;

    const valueCell = document.createElement("td");
    const pill = document.createElement("span");
    pill.className = `feature-pill risk-${item.risk || "normal"}`;
    pill.textContent = item.display;
    valueCell.appendChild(pill);

    row.appendChild(labelCell);
    row.appendChild(valueCell);
    featuresTbody.appendChild(row);
  }
}

function renderRecentChecks() {
  if (recentChecks.length === 0) {
    recentSection.classList.add("hidden");
    return;
  }

  recentSection.classList.remove("hidden");
  recentList.innerHTML = "";

  for (const entry of recentChecks) {
    const li = document.createElement("li");
    li.className = "recent-item";

    const left = document.createElement("div");
    left.className = "recent-left";

    const dot = document.createElement("span");
    dot.className = `status-dot ${entry.verdict === "MALICIOUS" ? "malicious" : "benign"}`;

    const urlSpan = document.createElement("span");
    urlSpan.className = "recent-url";
    urlSpan.textContent = entry.url;
    urlSpan.title = entry.url;

    left.appendChild(dot);
    left.appendChild(urlSpan);

    const probSpan = document.createElement("span");
    probSpan.className = "recent-prob";
    probSpan.textContent = `${entry.verdict} (${entry.probability.toFixed(1)}%)`;

    li.appendChild(left);
    li.appendChild(probSpan);
    recentList.appendChild(li);
  }
}

function renderResult(data) {
  latestResult = data;
  const isMalicious = data.verdict === "MALICIOUS";

  verdictBadge.className = `verdict-badge ${isMalicious ? "malicious" : "benign"}`;
  verdictIcon.innerHTML = isMalicious ? WARNING_ICON : CHECK_ICON;
  verdictText.textContent = data.verdict;
  resultExplanation.textContent = data.explanation;

  // Reveal card and re-trigger smooth animation
  resultCard.classList.remove("hidden");
  resultCard.style.animation = "none";
  void resultCard.offsetWidth;
  resultCard.style.animation = "";

  updateGauge(data.probability);
  renderFeatureTable(data.features || []);

  // Add to top of recent checks (keep max 5)
  recentChecks.unshift({
    url: data.url,
    verdict: data.verdict,
    probability: data.probability,
  });
  if (recentChecks.length > 5) {
    recentChecks.pop();
  }
  renderRecentChecks();
}

// ============================================================================
// Event Listeners
// ============================================================================
form.addEventListener("submit", async (event) => {
  event.preventDefault();
  clearError();

  const rawUrl = urlInput.value.trim();
  if (!rawUrl) {
    showError("Please paste a URL before clicking Check URL.");
    urlInput.focus();
    return;
  }

  if (rawUrl.length > 2000) {
    showError("URL is too long (maximum 2000 characters).");
    return;
  }

  setLoading(true);
  try {
    const response = await fetch("/api/check", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: rawUrl }),
    });

    const payload = await response.json();
    if (!response.ok) {
      showError(payload.error || "Unable to analyze this URL right now.");
      return;
    }

    renderResult(payload);
  } catch (err) {
    showError("Could not reach the local Flask server. Make sure app.py is running.");
  } finally {
    setLoading(false);
  }
});

// Fill the input when an example button is clicked
document.querySelectorAll(".example-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    clearError();
    urlInput.value = btn.dataset.url || "";
    urlInput.focus();
  });
});

// Toggle the collapsible "Why this result?" feature table
detailsToggle.addEventListener("click", () => {
  const isExpanded = detailsToggle.getAttribute("aria-expanded") === "true";
  detailsToggle.setAttribute("aria-expanded", String(!isExpanded));
  detailsPanel.classList.toggle("hidden", isExpanded);
});

// Copy formatted result to clipboard
copyBtn.addEventListener("click", async () => {
  if (!latestResult) return;

  const summary = [
    `URL: ${latestResult.url}`,
    `Verdict: ${latestResult.verdict} (${latestResult.probability.toFixed(1)}% malicious risk)`,
    `Reason: ${latestResult.explanation}`,
  ].join("\n");

  try {
    await navigator.clipboard.writeText(summary);
    copyBtn.textContent = "Copied!";
    setTimeout(() => {
      copyBtn.textContent = "Copy result";
    }, 1500);
  } catch {
    showError("Could not copy automatically. Your browser blocked clipboard access.");
  }
});
