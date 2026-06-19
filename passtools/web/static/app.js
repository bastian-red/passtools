"use strict";

const SCORE_COLORS = ["#ef4444", "#f97316", "#eab308", "#84cc16", "#22c55e"];
const SCORE_LABELS = ["Very weak", "Weak", "Fair", "Strong", "Very strong"];

const $ = (id) => document.getElementById(id);

// --------------------------------------------------------------------------
// Strength checking (debounced, live)
// --------------------------------------------------------------------------
const pw = $("pw");
const meter = document.querySelector(".meter");
const meterLabel = $("meter-label");
const stats = $("stats");
const breach = $("breach");
const findings = $("findings");

let debounce;
let inFlight; // AbortController for the latest request

pw.addEventListener("input", () => {
  clearTimeout(debounce);
  debounce = setTimeout(runAnalyze, 220);
});
$("hibp").addEventListener("change", runAnalyze);

$("toggle-pw").addEventListener("click", () => {
  const showing = pw.type === "text";
  pw.type = showing ? "password" : "text";
  $("toggle-pw").textContent = showing ? "show" : "hide";
});

async function runAnalyze() {
  const password = pw.value;
  if (!password) {
    resetAnalysis();
    return;
  }

  if (inFlight) inFlight.abort();
  inFlight = new AbortController();

  try {
    const res = await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password, check_hibp: $("hibp").checked }),
      signal: inFlight.signal,
    });
    if (!res.ok) return;
    renderAnalysis(await res.json());
  } catch (e) {
    if (e.name !== "AbortError") console.error(e);
  }
}

function resetAnalysis() {
  meter.removeAttribute("data-score");
  meter.style.removeProperty("--seg");
  meterLabel.textContent = "Awaiting input";
  stats.hidden = true;
  breach.hidden = true;
  findings.hidden = true;
}

function renderAnalysis(d) {
  const score = d.zxcvbn_score;
  meter.dataset.score = String(score);
  meter.style.setProperty("--seg", SCORE_COLORS[score]);
  meterLabel.textContent = `${d.verdict} (${score}/4)`;
  meterLabel.style.color = SCORE_COLORS[score];

  $("stat-entropy").textContent = `${d.entropy_bits} bits`;
  $("stat-length").textContent = d.length;
  $("stat-charset").textContent = d.charset_size;
  $("stat-crack").textContent = d.crack_time_display;
  stats.hidden = false;

  // breach status
  if ("hibp_error" in d) {
    setBreach("warn", `Breach check unavailable: ${d.hibp_error}`);
  } else if (d.pwned_count === null || d.pwned_count === undefined) {
    breach.hidden = true;
  } else if (d.pwned_count > 0) {
    setBreach("bad", `Found in ${d.pwned_count.toLocaleString()} known breaches. Do not use it.`);
  } else {
    setBreach("ok", "Not found in known breaches.");
  }

  // findings: warning + patterns + suggestions
  const items = [];
  if (d.warning) items.push(d.warning);
  d.patterns.forEach((p) => items.push(p));
  d.suggestions.forEach((s) => items.push(s));
  if (items.length) {
    findings.innerHTML = items.map((t) => `<li>${escapeHtml(t)}</li>`).join("");
    findings.hidden = false;
  } else {
    findings.hidden = true;
  }
}

function setBreach(kind, text) {
  breach.className = `breach ${kind}`;
  breach.textContent = text;
  breach.hidden = false;
}

// --------------------------------------------------------------------------
// Generator
// --------------------------------------------------------------------------
let mode = "password";

document.querySelectorAll(".seg").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".seg").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    mode = btn.dataset.mode;
    $("opts-password").hidden = mode !== "password";
    $("opts-passphrase").hidden = mode !== "passphrase";
  });
});

$("length").addEventListener("input", (e) => ($("len-val").textContent = e.target.value));
$("words").addEventListener("input", (e) => ($("words-val").textContent = e.target.value));

$("gen-btn").addEventListener("click", async () => {
  const body =
    mode === "passphrase"
      ? {
          passphrase: true,
          count: 3,
          words: Number($("words").value),
          capitalize: $("opt-cap").checked,
          add_number: $("opt-num").checked,
        }
      : {
          count: 3,
          length: Number($("length").value),
          upper: $("opt-upper").checked,
          lower: $("opt-lower").checked,
          digits: $("opt-digits").checked,
          symbols: $("opt-symbols").checked,
          avoid_ambiguous: $("opt-ambig").checked,
        };

  const res = await fetch("/api/generate", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const data = await res.json();
  const list = $("gen-results");

  if (!res.ok) {
    list.innerHTML = `<li>${escapeHtml(data.error || "generation failed")}</li>`;
    list.hidden = false;
    return;
  }

  list.innerHTML = data.results
    .map(
      (r) =>
        `<li><span>${escapeHtml(r)}</span><button class="copy-btn" type="button">copy</button></li>`
    )
    .join("");
  list.hidden = false;

  list.querySelectorAll(".copy-btn").forEach((btn, i) => {
    btn.addEventListener("click", () => copyText(data.results[i], btn));
  });
});

async function copyText(text, btn) {
  try {
    await navigator.clipboard.writeText(text);
    btn.textContent = "copied";
    btn.classList.add("done");
    setTimeout(() => {
      btn.textContent = "copy";
      btn.classList.remove("done");
    }, 1200);
  } catch {
    btn.textContent = "failed";
  }
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  }[c]));
}
