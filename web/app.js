const summary = document.querySelector("#summary");
const rows = document.querySelector("#resultRows");
const traceGrid = document.querySelector("#traceGrid");
const runStamp = document.querySelector("#runStamp");
const runBtn = document.querySelector("#runBtn");
const jsonLink = document.querySelector("#jsonLink");
const scenarioText = document.querySelector("#scenarioText");
let latestReport = null;

const colors = {
  baseline: "#c2410c",
  nonce_timestamp: "#0f766e",
  token: "#2563eb"
};

function numberValue(id) {
  return document.querySelector(id).value;
}

function runUrl() {
  const requests = numberValue("#requests");
  const replays = numberValue("#replays");
  const windowSeconds = numberValue("#window");
  const delay = numberValue("#delay");
  const crossSession = numberValue("#crossSession");
  const tamper = numberValue("#tamper");
  const jitter = numberValue("#jitter");
  return `/api/run?requests=${requests}&replays=${replays}&window=${windowSeconds}&delay=${delay}&crossSession=${crossSession}&tamper=${tamper}&jitter=${jitter}`;
}

async function loadSimulation() {
  runBtn.disabled = true;
  runBtn.textContent = "Running...";
  const url = runUrl();
  jsonLink.href = url;

  try {
    const response = await fetch(url);
    const report = await response.json();
    render(report);
  } finally {
    runBtn.disabled = false;
    runBtn.textContent = "Run Simulation";
  }
}

function render(report) {
  latestReport = report;
  runStamp.textContent = `Last run: ${report.timestamp}`;
  renderSummary(report.results);
  renderScenario(report.settings);
  renderTable(report.results);
  renderTrace(report.results);
  drawReplayChart(report.results);
  drawLatencyChart(report.results);
}

function renderScenario(settings) {
  const parts = [
    `${settings.request_count} requests per approach`,
    `${settings.replay_attempts_per_request} replay attempt(s) each`,
    `up to ${settings.max_replay_delay_seconds}s replay delay`,
    `${settings.cross_session_percent}% cross-session mutation`,
    `${settings.tamper_percent}% token tampering`,
    `${settings.latency_jitter_percent}% latency jitter`
  ];
  scenarioText.textContent = parts.join(" | ");
}

function renderSummary(results) {
  summary.innerHTML = results.map((item) => `
    <article class="metricCard">
      <h3>${item.label}</h3>
      <strong>${item.replay_success_rate}%</strong>
      <p>${item.description}</p>
    </article>
  `).join("");
}

function renderTable(results) {
  rows.innerHTML = results.map((item) => `
    <tr>
      <td><strong>${item.label}</strong></td>
      <td>${item.replay_success_rate}%</td>
      <td>${item.replay_detection_rate}%</td>
      <td>${item.avg_latency_ms} ms</td>
      <td>${item.processing_overhead_ms} ms</td>
      <td>${item.memory_usage_kb} KB</td>
      <td>
        ${item.accepted_replays} accepted / ${item.rejected_replays} rejected<br>
        <span class="muted">${attackSummary(item.attack_profile)}</span>
      </td>
    </tr>
  `).join("");
}

function renderTrace(results) {
  const events = results.flatMap((item) => item.events.slice(0, 6));
  traceGrid.innerHTML = events.map((event, index) => `
    <article class="event ${event.phase.includes("replay") ? "replay" : ""}" style="animation-delay: ${index * 70}ms">
      <h3>${event.phase}</h3>
      <span class="status ${event.accepted ? "accepted" : "rejected"}">
        ${event.accepted ? "Accepted" : "Rejected"}
      </span>
      <p>Reason: ${event.reason}</p>
      <p>Attack: ${event.attack || "fresh client request"}</p>
      <p>Session: ${event.session}</p>
      <p>Nonce: ${event.nonce}</p>
    </article>
  `).join("");
}

function attackSummary(profile) {
  return `${profile.normal_replays} exact, ${profile.delayed_replays} delayed, ${profile.cross_session_replays} cross-session, ${profile.tampered_replays} tampered`;
}

function setupCanvas(canvas) {
  const ctx = canvas.getContext("2d");
  const scale = window.devicePixelRatio || 1;
  const rect = canvas.getBoundingClientRect();
  canvas.width = Math.floor(rect.width * scale);
  canvas.height = Math.floor((rect.width * 0.5) * scale);
  ctx.scale(scale, scale);
  return { ctx, width: rect.width, height: rect.width * 0.5 };
}

function drawAxes(ctx, width, height, maxValue, unit) {
  ctx.clearRect(0, 0, width, height);
  ctx.strokeStyle = "#d8e0e7";
  ctx.lineWidth = 1;
  ctx.beginPath();
  ctx.moveTo(44, 18);
  ctx.lineTo(44, height - 44);
  ctx.lineTo(width - 18, height - 44);
  ctx.stroke();

  ctx.fillStyle = "#62717f";
  ctx.font = "12px Inter, sans-serif";
  ctx.fillText(`${maxValue}${unit}`, 8, 24);
  ctx.fillText(`0${unit}`, 22, height - 48);
}

function drawReplayChart(results) {
  const canvas = document.querySelector("#replayChart");
  const { ctx, width, height } = setupCanvas(canvas);
  drawAxes(ctx, width, height, 100, "%");

  const chartWidth = width - 78;
  const groupWidth = chartWidth / results.length;
  results.forEach((item, index) => {
    const barHeight = ((height - 72) * item.replay_success_rate) / 100;
    const x = 58 + index * groupWidth + groupWidth * 0.24;
    const y = height - 44 - barHeight;
    ctx.fillStyle = colors[item.mode];
    ctx.fillRect(x, y, groupWidth * 0.52, Math.max(barHeight, 2));
    drawChartLabel(ctx, item, x, height, `${item.replay_success_rate}%`);
  });
}

function drawLatencyChart(results) {
  const canvas = document.querySelector("#latencyChart");
  const { ctx, width, height } = setupCanvas(canvas);
  const max = Math.ceil(Math.max(...results.map((item) => item.avg_latency_ms)) + 1);
  drawAxes(ctx, width, height, max, "ms");

  const chartWidth = width - 78;
  const groupWidth = chartWidth / results.length;
  results.forEach((item, index) => {
    const barHeight = ((height - 72) * item.avg_latency_ms) / max;
    const x = 58 + index * groupWidth + groupWidth * 0.24;
    const y = height - 44 - barHeight;
    ctx.fillStyle = colors[item.mode];
    ctx.fillRect(x, y, groupWidth * 0.52, Math.max(barHeight, 2));
    drawChartLabel(ctx, item, x, height, `${item.avg_latency_ms}ms`);
  });
}

function drawChartLabel(ctx, item, x, height, value) {
  ctx.fillStyle = "#17202a";
  ctx.font = "700 12px Inter, sans-serif";
  ctx.fillText(value, x, height - 52);
  ctx.fillStyle = "#62717f";
  ctx.font = "11px Inter, sans-serif";
  const shortLabel = item.mode === "nonce_timestamp" ? "Nonce + Time" : item.mode === "token" ? "Token Bound" : "Standard";
  ctx.fillText(shortLabel, x - 8, height - 22);
}

runBtn.addEventListener("click", loadSimulation);
window.addEventListener("resize", () => {
  if (latestReport) {
    drawReplayChart(latestReport.results);
    drawLatencyChart(latestReport.results);
  }
});
loadSimulation();
