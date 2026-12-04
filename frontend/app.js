const state = { page: "overview", events: [], alerts: [], devices: [], simulation: {}, simMetrics: {}, filter: "all", search: "", health: {}, overview: {}, knownAlerts: null, soundEnabled: false, audioContext: null, simulationAction: "" };
const $ = (id) => document.getElementById(id);
const escapeHtml = (value = "") => String(value).replace(/[&<>"']/g, (c) => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;", "'":"&#39;"}[c]));
const fmtTime = (value) => value ? new Intl.DateTimeFormat("ar-EG", { hour: "2-digit", minute: "2-digit", second: "2-digit" }).format(new Date(value)) : "—";
const fmtDate = (value) => value ? new Intl.DateTimeFormat("ar-EG", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" }).format(new Date(value)) : "—";
const scenarioNames = { normal: "رحلة طبيعية", benign_signal_drop: "هبوط إشارة عادي · اختبار إنذار كاذب", gps_integrity_failure: "خلل سلامة الموقع · محاكاة", signal_interference: "تداخل إشارة · محاكاة", link_loss: "انقطاع الرابط · محاكاة", unapproved_command: "أمر غير مصرح · محاكاة", geofence_breach: "تجاوز نطاق · محاكاة", gps_spoofing: "خلل سلامة GPS", signal_jamming: "ضعف رابط الاتصال", unauthorized_access: "محاولة دخول متكررة", command_link_loss: "فقد رابط التحكم", unauthorized_command: "أمر تحكم غير مصرح", geofence_anomaly: "تجاوز النطاق الجغرافي", gps_position_jump: "قفزة GPS غير منطقية" };
const datasetClassNames = { benign: "سليم حسب تصنيف الدراسة", DoS: "DoS حسب تصنيف الدراسة", "DoS attack": "DoS attack حسب تصنيف الدراسة", Replay: "Replay حسب تصنيف الدراسة", evil_twin: "Evil Twin حسب تصنيف الدراسة", FDI: "False Data Injection حسب تصنيف الدراسة" };
const severityLabel = (score) => Number(score) >= 85 ? "مرتفع" : "متوسط";

async function api(path, options = {}) {
  const { timeoutMs = 45000, ...requestOptions } = options;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  let response;
  try {
    response = await fetch(`/api${path}`, { headers: { "Content-Type": "application/json" }, ...requestOptions, signal: controller.signal });
  } catch (error) {
    if (error.name === "AbortError") throw new Error("استغرق الفحص وقتًا طويلًا. تأكد أن خدمات Docker تعمل ثم حاول مرة أخرى.");
    throw new Error("لم أستطع الاتصال بخدمة الفحص. تحقق من Docker وحاول مرة أخرى.");
  } finally { clearTimeout(timer); }
  const body = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(body.detail || "تعذر الاتصال بالخدمة.");
  return body;
}

function showToast(message, kind = "") {
  const toast = $("toast"); toast.textContent = message; toast.className = `toast show ${kind}`;
  clearTimeout(showToast.timer); showToast.timer = setTimeout(() => toast.className = "toast", 4200);
}

function setPage(page) {
  state.page = page;
  document.querySelectorAll(".page-section").forEach((el) => el.classList.toggle("visible", el.id === `page-${page}`));
  document.querySelectorAll(".nav-item").forEach((el) => el.classList.toggle("active", el.dataset.page === page));
  $("breadcrumb-current").textContent = ({ overview: "نظرة عامة", simulation: "المحاكاة والربط الحي", alerts: "مركز التنبيهات", events: "سجل الرحلات", ingest: "استيراد سجلّات" })[page];
  if (page === "events") renderEvents();
  if (page === "alerts") renderAlerts();
}

function renderOverview() {
  const high = state.overview.high_risk ?? state.alerts.filter((a) => Number(a.risk_score) >= 80).length;
  $("metric-events").textContent = Number($("metric-events").dataset.value || 0).toLocaleString("ar-EG");
  $("metric-open").textContent = state.alerts.filter((a) => a.status === "open").length.toLocaleString("ar-EG");
  $("metric-risk").textContent = high.toLocaleString("ar-EG");
  const aiReady = state.health.ollama;
  $("metric-ai").textContent = aiReady ? "جاهز" : "متوقف";
  $("metric-ai-caption").textContent = aiReady ? `نموذج ${state.health.model || "محلي"}` : "فعّله لتحليل التنبيهات";
  $("nav-alert-count").textContent = String(state.alerts.filter((a) => a.status === "open").length);
  $("last-updated").textContent = `آخر تحديث ${fmtTime(new Date().toISOString())}`;
  renderFleet(); renderOverviewAlerts(); drawChart();
  $("source-mode").textContent = state.simulation.running ? "بث محاكاة نشط" : state.devices.some((d) => d.source === "live") ? "مصدر حي متصل" : "المحاكاة متوقفة";
  renderSimulation();
}

function renderFleet() {
  const drones = [...new Set(state.events.map((event) => event.drone_id).filter((id) => id && id !== "UNKNOWN"))].slice(0, 5);
  if (!drones.length) {
    $("fleet-list").innerHTML = `<div class="empty-state">لا توجد مصادر بيانات بعد. ابدأ المحاكاة أو أرسل قياسات من موصل.</div>`;
    return;
  }
  $("fleet-list").innerHTML = drones.map((id) => {
    const latest = state.events.find((event) => event.drone_id === id);
    const bad = latest && state.alerts.some((alert) => (alert.evidence || []).some((item) => item.event_id === latest.event_id));
    const signal = latest?.signal?.strength ?? "—";
    const sourceText = latest?.data_source === "simulated_live" ? "محاكاة حية" : latest?.data_source === "live" ? "موصل حي" : "ملف مستورد";
    return `<div class="fleet-row"><span class="drone-glyph ${bad ? "warn" : ""}">⌁</span><div class="fleet-info"><b>${escapeHtml(id)}</b><small>${escapeHtml(sourceText)} · ${escapeHtml(latest?.event_type || "telemetry")}</small></div><div class="signal-level"><span>${signal}${signal === "—" ? "" : "%"}</span><i class="signal-track"><b style="width:${Number(signal) || 0}%"></b></i></div><span class="fleet-state ${bad ? "state-warn" : "state-ok"}">${bad ? "مراجعة" : "وصلت قياسات"}</span></div>`;
  }).join("");
}

function alertCard(alert, compact = false) {
  const id = escapeHtml(alert.id || "");
  const already = Boolean(alert.ai_generated);
  const disposition = alert.analyst_disposition || "needs_review";
  const dispositionLabel = disposition === "true_positive" ? "أكد المحلل: هجوم" : disposition === "false_positive" ? "أكد المحلل: إنذار كاذب" : "بانتظار مراجعة المحلل";
  const details = alert.recommendations && alert.recommendations !== "Pending analysis" ? `<div class="ai-inline"><span>✳ تحليل Ollama</span><p>${escapeHtml(alert.summary)}</p><p>${escapeHtml(alert.recommendations).replace(/\n/g, " · ")}</p></div>` : "";
  return `<article class="alert-card ${compact ? "compact" : ""}"><div class="alert-severity ${Number(alert.risk_score) >= 85 ? "severity-high" : "severity-med"}"><span>!</span></div><div class="alert-main"><div class="alert-title-line"><h4>${escapeHtml(alert.rule_name || "تنبيه أمني")}</h4><span class="risk-pill ${Number(alert.risk_score) >= 85 ? "risk-high" : "risk-med"}">${severityLabel(alert.risk_score)} · ${escapeHtml(alert.risk_score ?? "—")}</span><span class="disposition-pill ${disposition}">${dispositionLabel}</span></div><p class="alert-summary">${escapeHtml(alert.summary || "تم رصد حدث يستحق المراجعة.")}</p><div class="alert-meta"><span>⌁ ${escapeHtml(alert.drone_id || "—")}</span><span>◷ ${fmtDate(alert["@timestamp"])}</span><span class="rule-id">${escapeHtml(alert.rule_id || "RULE")}</span></div>${details}${compact ? "" : `<div class="alert-actions"><button class="ai-action ${already ? "done" : ""}" data-analyze="${id}" ${already ? "disabled" : ""}>✳ ${already ? "تم التحليل" : "حلل بواسطة Ollama"}</button><button class="disposition-button confirmed" data-disposition="${id}" data-value="true_positive">تأكيد هجوم</button><button class="disposition-button false-alarm" data-disposition="${id}" data-value="false_positive">إنذار كاذب</button><span class="evidence-count">${Array.isArray(alert.evidence) ? alert.evidence.length : 0} أدلة مرتبطة</span></div>`}</div></article>`;
}

function renderOverviewAlerts() {
  const list = state.alerts.slice(0, 3);
  $("overview-alerts").innerHTML = list.length ? list.map((a) => alertCard(a, true)).join("") : `<div class="empty-state"><span>✓</span><b>لا توجد تنبيهات حاليًا</b><small>ابدأ المحاكاة أو أرسل سجلات من مصدر متوافق.</small></div>`;
}

function renderAlerts() {
  const needle = state.search.trim().toLowerCase();
  const filtered = state.alerts.filter((a) => {
    const text = `${a.drone_id} ${a.rule_name} ${a.summary} ${a.rule_id}`.toLowerCase();
    return (!needle || text.includes(needle)) && (state.filter === "all" || (state.filter === "open" && a.status === "open") || (state.filter === "ai" && a.ai_generated));
  });
  $("alerts-full").innerHTML = filtered.length ? filtered.map((a) => alertCard(a)).join("") : `<div class="empty-state"><span>⌕</span><b>مفيش تنبيهات مطابقة</b><small>جرّب تغيير البحث أو الفلتر.</small></div>`;
  document.querySelectorAll("[data-analyze]").forEach((button) => button.addEventListener("click", () => analyze(button.dataset.analyze, button)));
  document.querySelectorAll("[data-disposition]").forEach((button) => button.addEventListener("click", () => setDisposition(button.dataset.disposition, button.dataset.value)));
}

function renderEvents() {
  const rows = state.events.map((e) => {
    const scenario = e.data_source === "simulated_live" ? `${scenarioNames[e.scenario] || e.event_type} · Ground truth: ${e.truth_label}` : e.dataset_class ? datasetClassNames[e.dataset_class] || `${e.dataset_class} · تصنيف بحثي` : scenarioNames[e.scenario] || e.event_type || "telemetry";
    const signal = e.signal?.strength ?? "—";
    const gps = e.gps ? `${Number(e.gps.lat).toFixed(3)}, ${Number(e.gps.lon).toFixed(3)}` : "—";
    const bad = state.alerts.some((alert) => (alert.evidence || []).some((item) => item.event_id === e.event_id));
    const altitude = e.flight?.altitude_m == null ? "—" : `${Number(e.flight.altitude_m).toFixed(0)} m`;
    const speed = e.flight?.speed_m_s == null ? "—" : `${Number(e.flight.speed_m_s).toFixed(1)} m/s`;
    const battery = e.flight?.battery_percent == null ? "—" : `${Number(e.flight.battery_percent).toFixed(0)}%`;
    const source = e.data_source === "simulated_live" ? "محاكاة" : e.data_source === "live" ? `حي · ${e.source_protocol || "موصل"}` : "ملف";
    return `<tr><td class="time-cell">${fmtTime(e["@timestamp"])}</td><td><b class="drone-id">${escapeHtml(e.drone_id)}</b></td><td><span class="scenario-tag ${bad ? "scenario-bad" : ""}">${escapeHtml(scenario)}</span></td><td class="mono-cell">${escapeHtml(gps)}</td><td class="mono-cell">${escapeHtml(altitude)}<br>${escapeHtml(speed)}</td><td class="mono-cell">${escapeHtml(battery)}</td><td><span class="signal-cell"><i><b style="width:${Number(signal) || 0}%"></b></i>${signal}${signal === "—" ? "" : "%"}</span></td><td>${escapeHtml(source)}</td><td><span class="event-state ${bad ? "event-alert" : "event-ok"}">${bad ? "مطابقة قاعدة" : "لا مطابقة معروفة"}</span></td></tr>`;
  });
  $("events-body").innerHTML = rows.length ? rows.join("") : `<tr><td colspan="9" class="empty-state">لا توجد سجلات بعد.</td></tr>`;
  $("event-total").textContent = `${state.events.length.toLocaleString("ar-EG")} حدث`;
}

function renderSimulation() {
  const running = Boolean(state.simulation.running);
  $("sim-state-badge").textContent = running ? "المحاكي يعمل" : "المحاكي متوقف";
  $("sim-state-badge").classList.toggle("sim-running", running);
  $("simulation-start").disabled = running || state.simulationAction === "start";
  $("simulation-start").textContent = state.simulationAction === "start" ? "جارٍ تشغيل المحاكي…" : "▶ ابدأ البث التجريبي";
  $("simulation-stop").disabled = !running || Boolean(state.simulationAction);
  $("simulation-stop").textContent = state.simulationAction === "stop" ? "جارٍ إيقاف المحاكي…" : "■ أوقف البث";
  $("simulation-generated").textContent = `${Number(state.simulation.generated || 0).toLocaleString("ar-EG")} حدث`;
  $("sim-tp").textContent = Number(state.simMetrics.true_positive || 0).toLocaleString("ar-EG");
  $("sim-fp").textContent = Number(state.simMetrics.false_positive || 0).toLocaleString("ar-EG");
  $("sim-fn").textContent = Number(state.simMetrics.false_negative || 0).toLocaleString("ar-EG");
  $("sim-pending").textContent = Number(state.simMetrics.pending || 0).toLocaleString("ar-EG");
  const devices = state.devices || [];
  $("device-count").textContent = `${devices.length.toLocaleString("ar-EG")} جهاز`;
  $("live-device-list").innerHTML = devices.length ? devices.map((d) => {
    const gps = d.gps?.lat == null || d.gps?.lon == null ? "لا يوجد موقع" : `${Number(d.gps.lat).toFixed(5)}, ${Number(d.gps.lon).toFixed(5)}`;
    const battery = d.flight?.battery_percent == null ? "—" : `${Number(d.flight.battery_percent).toFixed(0)}%`;
    const identity = [d.manufacturer, d.model].filter(Boolean).join(" · ");
    const sourceLabel = identity ? `${identity} · ${d.protocol || ""}` : (d.protocol || d.source || "مصدر غير محدد");
    const status = d.connected ? "متصل · قياسات حديثة" : d.registered ? "مسجّل · ينتظر بيانات الطيران" : "لا توجد قياسات حديثة";
    return `<div class="device-row"><span class="device-light ${d.connected ? "online" : "offline"}"></span><b>${escapeHtml(d.drone_id)}</b><span>${escapeHtml(sourceLabel)}</span><span>${escapeHtml(gps)}</span><span>${escapeHtml(battery)}</span><small>${status}</small></div>`;
  }).join("") : `<div class="empty-state">لم تسجّل أي طائرة ولم تصل قياسات بعد. استخدم استمارة «سجّل الدرون هنا» أعلاه.</div>`;
  drawTrack();
}

function drawTrack() {
  const canvas = $("live-track-canvas"); if (!canvas) return;
  const rect = canvas.getBoundingClientRect(); if (rect.width < 10) return;
  const dpr = window.devicePixelRatio || 1; canvas.width = rect.width * dpr; canvas.height = rect.height * dpr;
  const ctx = canvas.getContext("2d"); ctx.scale(dpr, dpr);
  const w = rect.width, h = rect.height; ctx.clearRect(0, 0, w, h);
  ctx.strokeStyle = "rgba(161,180,207,.13)"; ctx.lineWidth = 1;
  for (let i = 1; i < 5; i++) { ctx.beginPath(); ctx.moveTo(w * i / 5, 8); ctx.lineTo(w * i / 5, h - 8); ctx.stroke(); }
  for (let i = 1; i < 4; i++) { ctx.beginPath(); ctx.moveTo(8, h * i / 4); ctx.lineTo(w - 8, h * i / 4); ctx.stroke(); }
  const points = state.events.filter((e) => Number.isFinite(Number(e.gps?.lat)) && Number.isFinite(Number(e.gps?.lon))).slice(0, 120);
  if (!points.length) { $("track-caption").textContent = "لا توجد إحداثيات مستلمة بعد."; return; }
  const minLat = Math.min(...points.map((e) => Number(e.gps.lat))), maxLat = Math.max(...points.map((e) => Number(e.gps.lat)));
  const minLon = Math.min(...points.map((e) => Number(e.gps.lon))), maxLon = Math.max(...points.map((e) => Number(e.gps.lon)));
  const px = (lon) => 18 + ((lon - minLon) / (maxLon - minLon || 1)) * (w - 36);
  const py = (lat) => h - 18 - ((lat - minLat) / (maxLat - minLat || 1)) * (h - 36);
  const byDrone = new Map();
  for (const event of [...points].reverse()) { if (!byDrone.has(event.drone_id)) byDrone.set(event.drone_id, []); byDrone.get(event.drone_id).push(event); }
  const colors = ["#b9ec64", "#39d6d0", "#a997ff", "#ffbf69", "#ff7186"];
  [...byDrone.entries()].forEach(([id, path], index) => {
    const color = colors[index % colors.length]; ctx.beginPath();
    path.forEach((event, i) => i ? ctx.lineTo(px(Number(event.gps.lon)), py(Number(event.gps.lat))) : ctx.moveTo(px(Number(event.gps.lon)), py(Number(event.gps.lat))));
    ctx.strokeStyle = color; ctx.lineWidth = 2; ctx.stroke();
    const last = path[path.length - 1]; ctx.beginPath(); ctx.arc(px(Number(last.gps.lon)), py(Number(last.gps.lat)), 4, 0, Math.PI * 2); ctx.fillStyle = color; ctx.fill();
  });
  $("track-caption").textContent = `${points.length.toLocaleString("ar-EG")} نقطة موقع مستلمة · عرض نسبي للإحداثيات وليس خريطة جغرافية.`;
}

function drawChart() {
  const canvas = $("traffic-chart"); if (!canvas) return;
  const rect = canvas.getBoundingClientRect(); if (rect.width < 10) return;
  const dpr = window.devicePixelRatio || 1; canvas.width = rect.width * dpr; canvas.height = rect.height * dpr;
  const ctx = canvas.getContext("2d"); ctx.scale(dpr, dpr);
  const w = rect.width, h = rect.height, pad = { top: 12, right: 8, bottom: 8, left: 8 };
  ctx.clearRect(0, 0, w, h);
  ctx.strokeStyle = "rgba(148,163,184,.12)"; ctx.lineWidth = 1;
  for (let i = 0; i < 4; i++) { const y = pad.top + (h - pad.top - pad.bottom) * i / 3; ctx.beginPath(); ctx.moveTo(pad.left, y); ctx.lineTo(w - pad.right, y); ctx.stroke(); }
  const bins = Array(24).fill(0), bad = Array(24).fill(0), now = Date.now();
  const alertedEvents = new Set(state.alerts.flatMap((alert) => (alert.evidence || []).map((item) => item.event_id).filter(Boolean)));
  for (const e of state.events) { const age = (now - new Date(e["@timestamp"]).getTime()) / (30 * 60 * 1000); const i = 23 - Math.floor(age * 24); if (i >= 0 && i < 24) { bins[i]++; if (alertedEvents.has(e.event_id)) bad[i]++; } }
  const max = Math.max(4, ...bins), x = (i) => pad.left + (w - pad.left - pad.right) * i / 23, y = (v) => h - pad.bottom - (h - pad.top - pad.bottom) * (v / max);
  const line = (arr, color, fill) => { ctx.beginPath(); arr.forEach((v, i) => i ? ctx.lineTo(x(i), y(v)) : ctx.moveTo(x(i), y(v))); ctx.strokeStyle = color; ctx.lineWidth = 2.5; ctx.lineJoin = "round"; ctx.stroke(); if (fill) { ctx.lineTo(x(23), h); ctx.lineTo(x(0), h); ctx.closePath(); const g = ctx.createLinearGradient(0, pad.top, 0, h); g.addColorStop(0, fill); g.addColorStop(1, "rgba(50,213,224,0)"); ctx.fillStyle = g; ctx.fill(); } };
  line(bins, "#b9ec64", "rgba(185,236,100,.16)"); line(bad, "#ff6e68", null);
}

async function analyze(id, button) {
  if (!state.health.ollama) { showToast("Ollama مش شغال. افتح طريقة التفعيل من الشريط الجانبي.", "warning"); return; }
  button.disabled = true; button.classList.add("loading"); button.textContent = "جارٍ التحليل…";
  try { await api(`/alerts/${encodeURIComponent(id)}/analyze`, { method: "POST", timeoutMs: 260000 }); await loadData(); showToast("اكتمل التحليل وحُفظ في التنبيه.", "success"); }
  catch (error) { button.disabled = false; button.classList.remove("loading"); button.textContent = "✳ حلل بواسطة Ollama"; showToast(error.message, "error"); }
}

async function setDisposition(id, disposition) {
  try {
    await api(`/alerts/${encodeURIComponent(id)}/disposition`, { method: "POST", body: JSON.stringify({ disposition }) });
    await loadData();
    showToast(disposition === "true_positive" ? "سُجّل تأكيد المحلل للهجوم." : "سُجّل قرار الإنذار الكاذب.", "success");
  } catch (error) { showToast(error.message, "error"); }
}

let lastMetricsRefresh = 0;
async function loadSimulationMetrics() {
  if (Date.now() - lastMetricsRefresh < 12000) return;
  lastMetricsRefresh = Date.now();
  try { state.simMetrics = await api("/simulation/metrics"); renderSimulation(); }
  catch (_) { /* Metrics can load after Elastic starts. */ }
}

async function loadData() {
  try {
    const [health, overview, events, alerts, devices, simulation] = await Promise.all([api("/health"), api("/overview"), api("/events?limit=120"), api("/alerts?limit=200"), api("/devices?limit=100"), api("/simulation")]);
    const currentIds = new Set(alerts.filter((a) => a.status === "open" && Number(a.risk_score) >= 80).map((a) => a.id));
    if (state.knownAlerts !== null) {
      const fresh = [...currentIds].filter((id) => !state.knownAlerts.has(id));
      if (fresh.length) {
        if (state.soundEnabled) playAlertSound();
        showToast(`تنبيه أمني جديد (${fresh.length}). افتح مركز التنبيهات للمراجعة.`, "warning");
      }
    }
    state.knownAlerts = currentIds;
    state.health = health; state.events = events; state.alerts = alerts; state.overview = overview; state.devices = devices; state.simulation = simulation;
    const mavlink = health.mavlink || {};
    $("mavlink-status").textContent = mavlink.error ? "خطأ في المستمع: " + mavlink.error :
      !mavlink.enabled ? "المستقبل متوقف من الإعدادات." :
      !mavlink.listening ? "المستقبل لم يبدأ بعد؛ أعد تشغيل الخدمة وراجع سجلّاتها." :
      mavlink.last_packet_at ? "وصلت بيانات MAVLink · " + Number(mavlink.vehicles || 0).toLocaleString("ar-EG") + " جهاز" :
      "جاهز وينتظر HEARTBEAT على UDP " + (mavlink.port || 14560) + ".";
    $("metric-events").dataset.value = String(overview.events_15m || 0);
    $("connection-text").textContent = !health.elasticsearch ? "Elastic غير متاح" : health.elastic_rules ? "Elastic متصل · قواعد الكشف جاهزة" : "Elastic متصل لكن قواعد الكشف لم تجهز";
    $("connection-dot").classList.toggle("offline", !health.elasticsearch || !health.elastic_rules);
    $("ollama-side-status").textContent = health.ollama ? "متصل" : "غير متصل";
    $("ollama-side-status").classList.toggle("online", health.ollama);
    renderOverview(); renderAlerts(); renderEvents();
    loadSimulationMetrics();
  } catch (error) {
    $("connection-text").textContent = "تعذر الوصول للخادم"; $("connection-dot").classList.add("offline");
    showToast(error.message || "تعذر تحميل بيانات النظام.", "error");
  }
}

async function playAlertSound() {
  try {
    const Ctx = window.AudioContext || window.webkitAudioContext;
    if (!Ctx) return;
    state.audioContext ||= new Ctx();
    if (state.audioContext.state === "suspended") await state.audioContext.resume();
    // Strong, clearly synthetic emergency siren; no explosion/impact effect or external audio.
    const limiter = state.audioContext.createDynamicsCompressor();
    limiter.threshold.setValueAtTime(-9, state.audioContext.currentTime);
    limiter.knee.setValueAtTime(8, state.audioContext.currentTime);
    limiter.ratio.setValueAtTime(12, state.audioContext.currentTime);
    limiter.attack.setValueAtTime(0.003, state.audioContext.currentTime);
    limiter.release.setValueAtTime(0.18, state.audioContext.currentTime);
    limiter.connect(state.audioContext.destination);
    [0, 1.2, 2.4].forEach((delay) => {
      const osc = state.audioContext.createOscillator(), gain = state.audioContext.createGain();
      const start = state.audioContext.currentTime + delay;
      osc.type = "sawtooth";
      osc.frequency.setValueAtTime(430, start);
      osc.frequency.linearRampToValueAtTime(1450, start + 0.42);
      osc.frequency.linearRampToValueAtTime(430, start + 0.92);
      gain.gain.setValueAtTime(0.0001, state.audioContext.currentTime + delay);
      gain.gain.exponentialRampToValueAtTime(0.98, start + 0.05);
      gain.gain.setValueAtTime(0.98, start + 0.82);
      gain.gain.exponentialRampToValueAtTime(0.0001, start + 1.02);
      osc.connect(gain); gain.connect(limiter);
      osc.start(start); osc.stop(start + 1.04);
    });
  } catch (_) { showToast("المتصفح لم يسمح بتشغيل الصوت. اضغط زر الصوت مرة أخرى.", "warning"); }
}

document.querySelectorAll("[data-page]").forEach((button) => button.addEventListener("click", () => setPage(button.dataset.page)));
document.querySelectorAll("[data-jump]").forEach((button) => button.addEventListener("click", () => setPage(button.dataset.jump)));
document.querySelectorAll(".filter-chip").forEach((button) => button.addEventListener("click", () => { state.filter = button.dataset.filter; document.querySelectorAll(".filter-chip").forEach((b) => b.classList.toggle("active", b === button)); renderAlerts(); }));
$("alert-search").addEventListener("input", (event) => { state.search = event.target.value; renderAlerts(); });
$("refresh-button").addEventListener("click", () => { lastMetricsRefresh = 0; loadData(); showToast("تم تحديث البيانات.", "success"); });
async function setSimulation(running) {
  state.simulationAction = running ? "start" : "stop";
  renderSimulation();
  try {
    state.simulation = await api(`/simulation/${running ? "start" : "stop"}`, { method: "POST" });
    renderSimulation();
    await loadData();
    if (Boolean(state.simulation.running) !== running) throw new Error("الخادم لم يؤكد تغيير حالة المحاكي. راجع اتصال Elasticsearch.");
    showToast(running ? "المحاكي يعمل الآن، وبدأ إرسال السجلات إلى Elastic." : "توقف بث المحاكاة.", "success");
  } catch (error) { showToast(error.message, "error"); }
  finally { state.simulationAction = ""; renderSimulation(); }
}
$("simulation-start").addEventListener("click", () => setSimulation(true));
$("simulation-stop").addEventListener("click", () => setSimulation(false));
$("device-register-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const button = $("device-register-submit"), status = $("device-register-status");
  const payload = Object.fromEntries(new FormData(form).entries());
  button.disabled = true; button.textContent = "جارٍ الحفظ في Elasticsearch…";
  status.className = "sim-rule-note"; status.textContent = "جارٍ حفظ تعريف الطائرة…";
  try {
    const result = await api("/devices/register", { method: "POST", body: JSON.stringify(payload) });
    status.textContent = result.message + (payload.protocol === "mavlink" ? " إذا عرفت رقم MAVLink لاحقًا، سجّل الطائرة بنفس المعرّف وأضف الرقم لربط البث بها." : " يتطلب هذا النوع تشغيل موصل الشركة أو موصل JSON قبل وصول القياسات.");
    status.classList.add("register-success");
    form.reset();
    await loadData();
    showToast("تم حفظ تعريف الدرون في Elasticsearch.", "success");
  } catch (error) {
    status.textContent = error.message || "تعذر حفظ بيانات الدرون.";
    status.classList.add("register-error");
  } finally {
    button.disabled = false; button.textContent = "احفظ بيانات الدرون في Elastic";
  }
});
$("sound-button").addEventListener("click", async () => {
  state.soundEnabled = !state.soundEnabled;
  const button = $("sound-button");
  button.setAttribute("aria-pressed", String(state.soundEnabled));
  button.classList.toggle("enabled", state.soundEnabled);
  button.querySelector("span").textContent = state.soundEnabled ? "الصوت مفعّل" : "الصوت مغلق";
  if (state.soundEnabled) { await playAlertSound(); showToast("تم تفعيل صوت التنبيهات.", "success"); }
});
const modal = $("ai-modal"); $("ai-howto").addEventListener("click", () => { modal.classList.add("open"); modal.setAttribute("aria-hidden", "false"); });
$("modal-close").addEventListener("click", () => { modal.classList.remove("open"); modal.setAttribute("aria-hidden", "true"); });
modal.addEventListener("click", (e) => { if (e.target === modal) { modal.classList.remove("open"); modal.setAttribute("aria-hidden", "true"); } });
let chosenFile = null;
const fileInput = $("log-file"), dropZone = $("drop-zone"), uploadButton = $("upload-button");
function chooseFile(file) {
  if (!file) return;
  chosenFile = file;
  $("selected-file").textContent = `${file.name} · ${(file.size / 1024).toFixed(1)} KB`;
  uploadButton.disabled = file.size > 10 * 1024 * 1024;
  if (file.size > 10 * 1024 * 1024) showToast("حجم الملف أكبر من الحد المسموح 10 ميجابايت.", "error");
}
dropZone.addEventListener("click", () => fileInput.click());
fileInput.addEventListener("change", () => chooseFile(fileInput.files[0]));
dropZone.addEventListener("dragover", (event) => { event.preventDefault(); dropZone.classList.add("dragging"); });
dropZone.addEventListener("dragleave", () => dropZone.classList.remove("dragging"));
dropZone.addEventListener("drop", (event) => { event.preventDefault(); dropZone.classList.remove("dragging"); chooseFile(event.dataTransfer.files[0]); });
uploadButton.addEventListener("click", async () => {
  if (!chosenFile) return;
  uploadButton.disabled = true; uploadButton.textContent = "جارٍ الفحص والاستيراد…";
  const result = $("ingest-result"); result.className = "ingest-result"; result.textContent = "";
  try {
    const response = await api(`/ingest?filename=${encodeURIComponent(chosenFile.name)}`, { method: "POST",
      headers: { "Content-Type": chosenFile.type || "application/octet-stream" }, body: chosenFile });
    result.className = `ingest-result visible ${state.health.elastic_rules ? "success" : "error"}`;
    const message = state.health.elastic_rules ? response.message : "تم حفظ السجلات، لكن قواعد Elastic غير جاهزة؛ لن يظهر تنبيه حتى يصلح اتصال Kibana بقواعد الكشف.";
    result.innerHTML = `<b>${state.health.elastic_rules ? "تم الاستيراد" : "السجلات محفوظة والكشف متوقف"}</b><p>${escapeHtml(message)}</p><button type="button" id="go-alerts">افتح التنبيهات</button>`;
    $("go-alerts").addEventListener("click", () => setPage("alerts"));
    await loadData(); showToast("انتهى فحص الملف.", "success");
  } catch (error) {
    result.className = "ingest-result visible error"; result.innerHTML = `<b>تعذر استيراد الملف</b><p>${escapeHtml(error.message)}</p>`;
  } finally {
    uploadButton.disabled = !chosenFile; uploadButton.innerHTML = 'افحص واستورد السجلات <span>←</span>';
  }
});
window.addEventListener("resize", () => { drawChart(); drawTrack(); });
loadData(); setInterval(loadData, 3000);
