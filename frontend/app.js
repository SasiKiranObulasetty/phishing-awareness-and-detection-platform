"use strict";

const ARC_CIRCUMFERENCE = 282.74;
let quizQuestions = [];
const quizSelections = new Map();

const el = (id) => document.getElementById(id);

function createNode(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function showError(message) {
  const banner = el("error-banner");
  banner.textContent = message;
  banner.classList.remove("hidden");
}

function clearError() {
  const banner = el("error-banner");
  banner.textContent = "";
  banner.classList.add("hidden");
}

function verdictColor(verdict) {
  if (verdict === "Phishing") return "#ef4444";
  if (verdict === "Suspicious") return "#f59e0b";
  return "#22c55e";
}

function updateRiskMeter(score, verdict) {
  const clamped = Math.max(0, Math.min(100, Number(score) || 0));
  const offset = ARC_CIRCUMFERENCE * (1 - clamped / 100);
  const arc = el("gauge-arc");
  arc.style.strokeDashoffset = offset.toFixed(2);
  arc.style.stroke = verdictColor(verdict);
  el("gauge-score").textContent = String(clamped);

  const pill = el("verdict-pill");
  pill.textContent = verdict;
  pill.className = `badge badge-${verdict}`;
}

function renderIndicators(indicators) {
  const container = el("indicators-list");
  container.replaceChildren();

  indicators.forEach((ind) => {
    const card = createNode("div", `indicator-card sev-${ind.severity}`);
    const top = createNode("div", "indicator-top");
    top.appendChild(createNode("span", null, `[${ind.severity.toUpperCase()}] ${ind.title}`));
    top.appendChild(createNode("span", "indicator-pts", `+${ind.points} pts`));
    card.appendChild(top);
    card.appendChild(createNode("p", "indicator-detail", ind.detail));
    container.appendChild(card);
  });
}

function renderMetadata(entries) {
  const grid = el("metadata-grid");
  grid.replaceChildren();
  entries.forEach(([key, val]) => {
    const box = createNode("div", "meta-box");
    box.appendChild(createNode("div", "meta-key", key));
    box.appendChild(createNode("div", "meta-val", val || "—"));
    grid.appendChild(box);
  });
}

function renderRecommendations(recs) {
  const list = el("recommendations-list");
  list.replaceChildren();
  (recs || []).forEach((rec) => {
    list.appendChild(createNode("li", null, rec));
  });
}

function renderUrlResult(data) {
  clearError();
  updateRiskMeter(data.threat_score, data.verdict);
  el("analysis-empty").classList.add("hidden");
  el("analysis-details").classList.remove("hidden");
  el("embedded-urls-section").classList.add("hidden");

  const f = data.features || {};
  renderMetadata([
    ["Target Domain", data.domain],
    ["Scheme", (f.scheme || "").toUpperCase()],
    ["Subdomains", String(f.subdomain_count ?? 0)],
    ["Punycode / IP", `${f.has_punycode ? "Punycode" : "No"} / ${f.is_ip_literal ? "IP" : "Domain"}`],
  ]);

  renderIndicators(data.indicators || []);
  renderRecommendations(data.recommendations || []);
}

function renderEmailResult(data) {
  clearError();
  updateRiskMeter(data.threat_score, data.verdict);
  el("analysis-empty").classList.add("hidden");
  el("analysis-details").classList.remove("hidden");

  const h = data.extracted_headers || {};
  const auth = h.authentication || {};
  renderMetadata([
    ["From Address", h.from?.address || "Missing"],
    ["Reply-To", h.reply_to?.address || "None"],
    ["Return-Path", h.return_path?.address || "None"],
    ["SPF / DKIM / DMARC", `${auth.spf || "missing"} / ${auth.dkim || "missing"} / ${auth.dmarc || "missing"}`],
  ]);

  renderIndicators(data.indicators || []);

  const embeddedSection = el("embedded-urls-section");
  const embeddedList = el("embedded-urls-list");
  embeddedList.replaceChildren();

  if (data.embedded_urls && data.embedded_urls.length > 0) {
    embeddedSection.classList.remove("hidden");
    data.embedded_urls.forEach((u) => {
      const row = createNode("div", "embedded-item");
      row.appendChild(createNode("span", null, u.normalized_url));
      row.appendChild(createNode("span", `badge badge-${u.verdict}`, `${u.threat_score} · ${u.verdict}`));
      embeddedList.appendChild(row);
    });
  } else {
    embeddedSection.classList.add("hidden");
  }

  renderRecommendations(data.recommendations || []);
}

async function apiFetch(url, options = {}) {
  const response = await fetch(url, {
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  });
  if (response.status === 204) return null;
  const body = await response.json().catch(() => ({}));
  if (!response.ok) {
    const detail = body.detail || `Request failed with status ${response.status}`;
    throw new Error(typeof detail === "string" ? detail : JSON.stringify(detail));
  }
  return body;
}

async function checkHealth() {
  try {
    const data = await apiFetch("/api/health");
    el("health-dot").classList.add("ok");
    el("health-text").textContent = `Engine Online · v${data.version}`;
  } catch {
    el("health-text").textContent = "Engine Unreachable";
  }
}

async function loadSamples() {
  try {
    const data = await apiFetch("/api/samples");
    const emailContainer = el("email-samples");
    const urlContainer = el("url-samples");
    emailContainer.replaceChildren();
    urlContainer.replaceChildren();

    (data.emails || []).forEach((sample) => {
      const btn = createNode("button", "chip-btn", sample.label);
      btn.type = "button";
      btn.addEventListener("click", () => {
        el("raw-headers").value = sample.raw_headers || "";
        el("email-body").value = sample.body || "";
        el("from-header").value = "";
        el("reply-to").value = "";
        el("return-path").value = "";
        el("auth-results").value = "";
        el("email-subject").value = "";
      });
      emailContainer.appendChild(btn);
    });

    (data.urls || []).forEach((sample) => {
      const btn = createNode("button", "chip-btn", sample.label);
      btn.type = "button";
      btn.addEventListener("click", () => {
        el("url-input").value = sample.url || "";
      });
      urlContainer.appendChild(btn);
    });
  } catch {
    // Non-fatal if sample presets fail to load
  }
}

async function loadHistory() {
  const typeFilter = el("history-type-filter").value;
  const verdictFilter = el("history-verdict-filter").value;
  const params = new URLSearchParams();
  if (typeFilter) params.set("analysis_type", typeFilter);
  if (verdictFilter) params.set("verdict", verdictFilter);

  const list = el("history-list");
  try {
    const items = await apiFetch(`/api/history?${params.toString()}`);
    list.replaceChildren();
    if (!items.length) {
      list.appendChild(createNode("p", "muted", "No analysis records match the current filters."));
      return;
    }

    items.forEach((item) => {
      const row = createNode("div", "history-row");
      const meta = createNode("div", "history-meta");
      meta.appendChild(createNode("div", "history-title", `[${item.analysis_type.toUpperCase()}] ${item.target_summary}`));
      const dt = new Date(item.created_at).toLocaleString();
      meta.appendChild(createNode("div", "history-sub", `ID #${item.id} · ${dt}`));

      const actions = createNode("div", "history-actions");
      actions.appendChild(createNode("span", `badge badge-${item.verdict}`, `${item.threat_score} · ${item.verdict}`));

      const inspectBtn = createNode("button", "btn btn-ghost", "Inspect");
      inspectBtn.type = "button";
      inspectBtn.style.padding = "0.32rem 0.65rem";
      inspectBtn.style.fontSize = "0.76rem";
      inspectBtn.addEventListener("click", () => {
        if (item.analysis_type === "url") {
          renderUrlResult(item.details);
        } else {
          renderEmailResult(item.details);
        }
      });

      const delBtn = createNode("button", "btn btn-danger", "Delete");
      delBtn.type = "button";
      delBtn.addEventListener("click", async () => {
        await apiFetch(`/api/history/${item.id}`, { method: "DELETE" });
        await loadHistory();
      });

      actions.appendChild(inspectBtn);
      actions.appendChild(delBtn);
      row.appendChild(meta);
      row.appendChild(actions);
      list.appendChild(row);
    });
  } catch (err) {
    list.replaceChildren(createNode("p", "alert-error", err.message));
  }
}

function updateQuizProgress() {
  el("quiz-progress-badge").textContent = `${quizSelections.size} / ${quizQuestions.length} Answered`;
}

async function loadQuiz() {
  const container = el("quiz-container");
  el("quiz-result-box").classList.add("hidden");
  quizSelections.clear();
  try {
    quizQuestions = await apiFetch("/api/quiz/questions");
    container.replaceChildren();
    updateQuizProgress();

    quizQuestions.forEach((q, idx) => {
      const card = createNode("div", "quiz-card");
      card.dataset.questionId = q.id;

      const meta = createNode("div", "quiz-q-meta");
      meta.appendChild(createNode("span", null, `Question ${idx + 1} · ${q.category}`));
      meta.appendChild(createNode("span", null, q.difficulty));
      card.appendChild(meta);

      card.appendChild(createNode("div", null, q.prompt));
      if (q.artifact) {
        card.appendChild(createNode("pre", "quiz-artifact", q.artifact));
      }

      const optsDiv = createNode("div", "quiz-options");
      q.options.forEach((optText, optIdx) => {
        const label = createNode("label", "quiz-opt");
        const radio = document.createElement("input");
        radio.type = "radio";
        radio.name = `quiz-${q.id}`;
        radio.value = String(optIdx);
        radio.addEventListener("change", () => {
          quizSelections.set(q.id, optIdx);
          updateQuizProgress();
        });
        label.appendChild(radio);
        label.appendChild(createNode("span", null, optText));
        optsDiv.appendChild(label);
      });

      card.appendChild(optsDiv);
      card.appendChild(createNode("div", "quiz-feedback hidden"));
      container.appendChild(card);
    });
  } catch (err) {
    container.replaceChildren(createNode("p", "alert-error", err.message));
  }
}

async function loadQuizAttempts() {
  const container = el("quiz-attempts-list");
  try {
    const attempts = await apiFetch("/api/quiz/attempts?limit=10");
    container.replaceChildren();
    if (!attempts.length) {
      container.appendChild(createNode("p", "muted", "No attempts recorded yet."));
      return;
    }
    attempts.forEach((a) => {
      const row = createNode("div", "attempt-row");
      row.appendChild(createNode("span", null, `${a.participant_name} — ${a.correct_count}/${a.total_questions} (${a.score_percent}%)`));
      row.appendChild(createNode("span", "badge badge-info", a.badge));
      container.appendChild(row);
    });
  } catch {
    // Non-fatal
  }
}

async function submitQuiz() {
  if (quizSelections.size === 0) {
    showError("Select an answer for at least one quiz question before submitting.");
    return;
  }
  clearError();
  const participant = el("participant-name").value.trim() || "SOC Trainee";
  const answers = Array.from(quizSelections.entries()).map(([question_id, selected_option_index]) => ({
    question_id,
    selected_option_index,
  }));

  try {
    const res = await apiFetch("/api/quiz/submit", {
      method: "POST",
      body: JSON.stringify({ participant_name: participant, answers }),
    });

    const resultBox = el("quiz-result-box");
    resultBox.replaceChildren();
    resultBox.appendChild(
      createNode(
        "h3",
        null,
        `Score: ${res.correct_count}/${res.total_questions} (${res.score_percent}%) — Badge: ${res.badge}`
      )
    );
    resultBox.appendChild(
      createNode("p", "muted", `Recorded attempt #${res.submission_id} for ${res.participant_name}. Review per-question SOC explanations above.`)
    );
    resultBox.classList.remove("hidden");

    const feedbackById = new Map(res.results.map((r) => [r.question_id, r]));
    document.querySelectorAll(".quiz-card").forEach((card) => {
      const qid = card.dataset.questionId;
      const fb = feedbackById.get(qid);
      const fbBox = card.querySelector(".quiz-feedback");
      if (!fb || !fbBox) return;
      fbBox.className = `quiz-feedback ${fb.is_correct ? "correct" : "incorrect"}`;
      fbBox.textContent = `${fb.is_correct ? "Correct" : "Incorrect"} — ${fb.explanation}`;
      fbBox.classList.remove("hidden");
    });

    await loadQuizAttempts();
  } catch (err) {
    showError(err.message);
  }
}

function initTabs() {
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      el(btn.dataset.tab).classList.add("active");

      if (btn.dataset.tab === "history-tab") {
        await loadHistory();
      }
    });
  });
}

function initForms() {
  el("email-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const payload = {
      raw_headers: el("raw-headers").value || null,
      from_header: el("from-header").value || null,
      reply_to: el("reply-to").value || null,
      return_path: el("return-path").value || null,
      authentication_results: el("auth-results").value || null,
      subject: el("email-subject").value || null,
      body: el("email-body").value || null,
    };
    try {
      const data = await apiFetch("/api/analyze-email", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      renderEmailResult(data);
    } catch (err) {
      showError(err.message);
    }
  });

  el("clear-email-btn").addEventListener("click", () => {
    ["raw-headers", "from-header", "reply-to", "return-path", "auth-results", "email-subject", "email-body"].forEach(
      (id) => {
        el(id).value = "";
      }
    );
    clearError();
  });

  el("url-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const url = el("url-input").value.trim();
    try {
      const data = await apiFetch("/api/analyze-url", {
        method: "POST",
        body: JSON.stringify({ url }),
      });
      renderUrlResult(data);
    } catch (err) {
      showError(err.message);
    }
  });

  el("history-type-filter").addEventListener("change", loadHistory);
  el("history-verdict-filter").addEventListener("change", loadHistory);
  el("refresh-history-btn").addEventListener("click", loadHistory);
  el("submit-quiz-btn").addEventListener("click", submitQuiz);
  el("reload-quiz-btn").addEventListener("click", loadQuiz);
}

window.addEventListener("DOMContentLoaded", async () => {
  initTabs();
  initForms();
  await Promise.all([checkHealth(), loadSamples(), loadQuiz(), loadQuizAttempts()]);
});
