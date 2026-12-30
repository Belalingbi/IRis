"use strict";

const state = {
  sample: "pe",
  filename: null,
  contentB64: null,
  lastAnalysis: null,
};

const el = (id) => document.getElementById(id);

function showError(msg) {
  const banner = el("error-banner");
  if (!msg) {
    banner.textContent = "";
    banner.classList.add("hidden");
    return;
  }
  banner.textContent = msg;
  banner.classList.remove("hidden");
}

function getBrief() {
  const targets = Array.from(document.querySelectorAll(".target-cb:checked")).map((cb) => cb.value);
  return {
    app_name: el("app-name").value.trim() || "IRisReborn",
    primary_color: el("primary-color").value || "#00E5FF",
    directive: el("directive").value.trim(),
    targets,
    auto_decision: true,
  };
}

function buildPayload() {
  const payload = { brief: getBrief() };
  if (state.contentB64) {
    payload.filename = state.filename;
    payload.content_b64 = state.contentB64;
  } else {
    payload.sample = state.sample;
  }
  return payload;
}

async function runAnalysis() {
  showError("");
  try {
    const res = await fetch("/api/analyze", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-IRis-Request": "1",
      },
      body: JSON.stringify(buildPayload()),
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || "Erreur d'analyse");
    }
    state.lastAnalysis = data;
    renderAnalysis(data);
    el("btn-export").disabled = false;
  } catch (err) {
    showError(err.message);
  }
}

function renderAnalysis(data) {
  const { ingestion, security, ir, sbom } = data;
  el("m-format").textContent = ingestion.metadata?.format || "—";
  el("m-arch").textContent = ingestion.metadata?.arch || "—";
  el("m-entropy").textContent = String(ingestion.entropy ?? "—");
  el("m-posture").textContent = `${security.posture} (${security.risk_score}/100)`;

  const list = el("findings-list");
  list.textContent = "";
  if (!security.findings || security.findings.length === 0) {
    const li = document.createElement("li");
    li.textContent = "Aucune alerte critique détectée. Artefact conforme au pipeline clean-room.";
    list.appendChild(li);
  } else {
    for (const f of security.findings) {
      const li = document.createElement("li");
      const strong = document.createElement("strong");
      strong.textContent = `[${f.severity.toUpperCase()}] ${f.id} — ${f.title}: `;
      const span = document.createElement("span");
      span.textContent = `${f.recommendation} (indicateurs: ${(f.matched || []).join(", ")})`;
      li.appendChild(strong);
      li.appendChild(span);
      list.appendChild(li);
    }
  }

  el("ir-json").textContent = JSON.stringify(ir, null, 2);
  el("sbom-json").textContent = JSON.stringify(sbom, null, 2);
}

async function exportBundle() {
  showError("");
  try {
    const res = await fetch("/api/export", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-IRis-Request": "1",
      },
      body: JSON.stringify(buildPayload()),
    });
    if (!res.ok) {
      const err = await res.json();
      throw new Error(err.error || "Erreur d'export");
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${getBrief().app_name}-cleanroom.zip`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  } catch (err) {
    showError(err.message);
  }
}

async function loadHealthAndHardening() {
  try {
    const [hRes, dRes] = await Promise.all([fetch("/api/health"), fetch("/api/hardening")]);
    const health = await hRes.json();
    const hard = await dRes.json();
    el("health-pill").textContent = `Sécurisé • Audit Chain: ${health.audit_chain_valid ? "OK" : "ALERTE"}`;

    const list = el("hardening-list");
    list.textContent = "";
    for (const c of hard.controls || []) {
      const li = document.createElement("li");
      const strong = document.createElement("strong");
      strong.textContent = `${c.name} [${c.status.toUpperCase()}]: `;
      const span = document.createElement("span");
      span.textContent = c.detail;
      li.appendChild(strong);
      li.appendChild(span);
      list.appendChild(li);
    }
  } catch {
    el("health-pill").textContent = "Hors ligne";
  }
}

document.querySelectorAll("[data-sample]").forEach((btn) => {
  btn.addEventListener("click", () => {
    state.sample = btn.getAttribute("data-sample");
    state.contentB64 = null;
    state.filename = null;
    el("file-label").textContent = `Échantillon sélectionné : ${state.sample.toUpperCase()}`;
    runAnalysis();
  });
});

el("file-input").addEventListener("change", (ev) => {
  const file = ev.target.files?.[0];
  if (!file) return;
  if (file.size > 50 * 1024 * 1024) {
    showError("Fichier trop volumineux (max 50 Mo).");
    return;
  }
  const reader = new FileReader();
  reader.onload = () => {
    const bytes = new Uint8Array(reader.result);
    let bin = "";
    for (let i = 0; i < bytes.length; i++) {
      bin += String.fromCharCode(bytes[i]);
    }
    state.filename = file.name;
    state.contentB64 = btoa(bin);
    el("file-label").textContent = `Fichier chargé : ${file.name} (${file.size} octets)`;
    showError("");
  };
  reader.readAsArrayBuffer(file);
});

document.querySelectorAll(".tab").forEach((tab) => {
  tab.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((t) => t.classList.remove("active"));
    document.querySelectorAll(".tab-content").forEach((c) => c.classList.add("hidden"));
    tab.classList.add("active");
    el(`tab-${tab.getAttribute("data-tab")}`).classList.remove("hidden");
  });
});

el("btn-analyze").addEventListener("click", runAnalysis);
el("btn-export").addEventListener("click", exportBundle);

loadHealthAndHardening();
runAnalysis();
