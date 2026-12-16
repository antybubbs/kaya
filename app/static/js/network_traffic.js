(function () {
  const app = document.querySelector("[data-traffic-app]");
  if (!app) return;
  const csrf = app.dataset.csrf || "";
  const canManage = app.dataset.canManage === "true";
  const page = app.dataset.page || "overview";
  const message = app.querySelector("[data-traffic-message]");
  const stateLabel = app.querySelector("[data-traffic-module-state]");
  const panels = app.querySelectorAll("[data-traffic-panel]");
  const stateClass = (value) => String(value || "unknown").toLowerCase().replace(/[^a-z0-9_-]/g, "");
  const escape = (value) => { const node = document.createElement("span"); node.textContent = value == null ? "" : String(value); return node.innerHTML; };
  const setMessage = (text, error = false) => { if (!message) return; message.textContent = text || ""; message.hidden = !text; message.classList.toggle("is-error", error); };
  const request = async (url, options = {}) => {
    const response = await fetch(url, { credentials: "same-origin", headers: { Accept: "application/json", ...(options.body ? { "Content-Type": "application/json" } : {}), ...(options.method && options.method !== "GET" ? { "X-CSRF-Token": csrf } : {}), ...(options.headers || {}) }, ...options });
    let payload = null;
    try { payload = await response.json(); } catch (_) { payload = {}; }
    if (!response.ok) { const error = new Error(payload.detail || "The request could not be completed."); error.status = response.status; throw error; }
    return payload;
  };
  const formatRate = (value) => {
    if (value == null || Number.isNaN(Number(value))) return "No data";
    const units = ["bps", "Kbps", "Mbps", "Gbps", "Tbps"]; let number = Number(value); let index = 0;
    while (number >= 1000 && index < units.length - 1) { number /= 1000; index += 1; }
    return `${number.toFixed(number >= 100 || index === 0 ? 0 : 1)} ${units[index]}`;
  };
  const formatBytes = (value) => {
    if (value == null || !Number.isFinite(Number(value))) return "No data";
    const units = ["B", "KB", "MB", "GB", "TB"]; let number = Number(value); let index = 0;
    while (number >= 1024 && index < units.length - 1) { number /= 1024; index += 1; }
    return `${number.toFixed(number >= 100 || index === 0 ? 0 : 1)} ${units[index]}`;
  };
  const dateLabel = (value) => value ? new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" }).format(new Date(value)) : "No data";
  const setSummary = (key, value, approximate = false) => {
    const target = app.querySelector(`[data-summary="${key}"]`);
    if (target) target.textContent = key.includes("bps") ? formatRate(value) : key.includes("bytes") ? formatBytes(value) : dateLabel(value);
    const quality = app.querySelector(`[data-summary-quality="${key}"]`);
    if (quality) quality.textContent = approximate ? "Estimated from counter intervals" : value == null ? "Awaiting measurements" : "Observed data";
  };
  const customRangeQuery = (startSelector, endSelector) => {
    const start = app.querySelector(startSelector)?.value || ""; const end = app.querySelector(endSelector)?.value || "";
    if (!start || !end || start >= end) return null;
    return `&start=${encodeURIComponent(start)}&end=${encodeURIComponent(end)}`;
  };
  const overviewRangeQuery = () => {
    const selectedRange = app.querySelector("[data-traffic-range]")?.value || "24h";
    if (selectedRange !== "custom") return `range=${encodeURIComponent(selectedRange)}`;
    const custom = customRangeQuery("[data-traffic-start]", "[data-traffic-end]");
    return custom ? `range=custom${custom}` : null;
  };
  const setPeriodSummary = (direction, summary) => {
    const period = summary.period || {}; const key = `${direction}_bytes_period`;
    const target = app.querySelector(`[data-summary="${key}"]`); if (target) target.textContent = formatBytes(period[`${direction}_bytes`]);
    const coverage = period[`${direction}_coverage_percent`];
    const quality = app.querySelector(`[data-summary-quality="${key}"]`);
    if (quality) quality.textContent = period[`${direction}_bytes`] == null ? "No counter data in this period" : `Counter-derived · ${coverage == null ? "unknown" : `${coverage}%`} coverage${period.coverage === "partial" ? " (partial)" : ""}`;
  };
  const cssToken = (name, fallback) => (getComputedStyle(app).getPropertyValue(name) || "").trim() || fallback;
  // Colours come from the --ui-* theme tokens (hex values), so charts follow light and dark.
  const chartTheme = () => ({ download: cssToken("--ui-chart-1", "currentColor"), upload: cssToken("--ui-chart-5", "currentColor"), muted: cssToken("--ui-muted", "currentColor"), grid: cssToken("--ui-divider", "currentColor"), line: cssToken("--ui-line", "currentColor"), panel: cssToken("--ui-panel", "Canvas"), text: cssToken("--ui-strong", "CanvasText") });
  const areaFill = (colour) => window.echarts ? new window.echarts.graphic.LinearGradient(0, 0, 0, 1, [{ offset: 0, color: `${colour}40` }, { offset: 1, color: `${colour}00` }]) : undefined;
  const lineChartOptions = (history, valueKey, formatter) => { const theme = chartTheme(); const series = (name, key, colour, filled) => ({ name, type: "line", connectNulls: false, showSymbol: false, smooth: 0.25, lineStyle: { width: 2, color: colour }, itemStyle: { color: colour }, areaStyle: filled ? { color: areaFill(colour) } : undefined, emphasis: { focus: "series" }, data: history.map((item) => [item.at, item[`${key}_${valueKey}`] || 0]) }); return { animation: false, color: [theme.download, theme.upload], tooltip: { trigger: "axis", backgroundColor: theme.panel, borderColor: theme.line, textStyle: { color: theme.text, fontSize: 12 }, axisPointer: { type: "line", lineStyle: { color: theme.muted, type: "dashed" } }, valueFormatter: (value) => formatter(value) }, legend: { show: false }, grid: { left: 64, right: 12, top: 12, bottom: 28 }, xAxis: { type: "time", axisLine: { lineStyle: { color: theme.line } }, axisTick: { show: false }, axisLabel: { color: theme.muted, fontSize: 11, hideOverlap: true }, splitLine: { show: false } }, yAxis: { type: "value", axisLabel: { color: theme.muted, fontSize: 11, formatter: (value) => formatter(value) }, splitLine: { lineStyle: { color: theme.grid } } }, series: [series("Download", "download", theme.download, true), series("Upload", "upload", theme.upload, false)] }; };
  let trafficChart = null;
  let lastHistory = [];
  let lastDeviceHistory = null;
  let deviceChart = null;
  const renderChart = (history) => {
    const target = app.querySelector("[data-traffic-chart]"); if (!target) return;
    if (!history.length) { target.innerHTML = ""; app.querySelector("[data-traffic-overview-empty]")?.removeAttribute("hidden"); return; }
    app.querySelector("[data-traffic-overview-empty]")?.setAttribute("hidden", "hidden");
    if (!window.echarts) return;
    trafficChart = trafficChart || window.echarts.init(target);
    lastHistory = history; trafficChart.setOption(lineChartOptions(history, "bps", formatRate), true);
  };
  const renderDeviceDetail = (detail) => { const section = app.querySelector("[data-device-detail]"); const target = app.querySelector("[data-device-chart]"); if (!section || !target || !detail) { if (section) section.hidden = true; return; } section.hidden = false; app.querySelector("[data-device-detail-title]").textContent = `Device history · ${detail.ip_address_id}`; app.querySelector("[data-device-detail-quality]").textContent = `${detail.bucket_seconds}s persisted volume buckets`; if (!window.echarts) return; deviceChart = deviceChart || window.echarts.init(target); const history = detail.history || []; lastDeviceHistory = history; deviceChart.setOption(lineChartOptions(history, "bytes", formatBytes), true); };
  const renderDevices = (devices) => { const target = app.querySelector("[data-device-rows]"); const empty = app.querySelector("[data-device-empty]"); if (!target) return; const query = (app.querySelector("[data-device-search]")?.value || "").trim().toLowerCase(); const sort = app.querySelector("[data-device-sort]")?.value || "total"; const visible = devices.filter((item) => !query || `${item.name} ${item.address} ${item.vlan || ""}`.toLowerCase().includes(query)).sort((left, right) => sort === "name" ? left.name.localeCompare(right.name) : sort === "last" ? String(right.last_observed_at || "").localeCompare(String(left.last_observed_at || "")) : Number(right[`${sort}_bytes`] || 0) - Number(left[`${sort}_bytes`] || 0)); empty && (empty.hidden = visible.length > 0); const peak = Math.max(1, ...visible.map((item) => Number(item.total_bytes) || 0)); const pct = (value) => Math.max(0, Math.min(100, ((Number(value) || 0) / peak) * 100)).toFixed(1); target.innerHTML = visible.length ? visible.map((item) => `<tr><th scope="row"><a href="/networking/vlan-ip-manager/${encodeURIComponent(item.id)}">${escape(item.name)}</a><small class="mono">${escape(item.address)}</small></th><td class="traffic-muted-cell">${escape(item.vlan || "-")}</td><td class="num">${formatBytes(item.download_bytes)}</td><td class="num">${formatBytes(item.upload_bytes)}</td><td><div class="traffic-total"><strong>${formatBytes(item.total_bytes)}</strong><span class="traffic-share" aria-hidden="true"><i class="traffic-download" style="width:${pct(item.download_bytes)}%"></i><i class="traffic-upload" style="width:${pct(item.upload_bytes)}%"></i></span></div></td><td class="traffic-muted-cell">${escape(dateLabel(item.last_observed_at))}</td><td class="traffic-muted-cell">${escape(item.quality)} · ${escape(item.confidence)}</td><td><span class="traffic-status traffic-status-${stateClass(item.status)}">${escape(item.status)}</span></td><td><button class="button secondary compact" type="button" data-device-select="${escape(item.id)}" aria-label="View history for ${escape(item.name)}">View</button></td></tr>`).join("") : `<tr><td colspan="9" class="muted">No matching opted-in devices.</td></tr>`; target.querySelectorAll("[data-device-select]").forEach((button) => button.addEventListener("click", () => loadDeviceDetail(button.dataset.deviceSelect))); };
  const loadDeviceDetail = async (deviceId) => { const rangeQuery = overviewRangeQuery(); if (!rangeQuery) return; const payload = await request(`/networking/ip-wan-monitor/traffic/report?${rangeQuery}&device_id=${encodeURIComponent(deviceId)}`); renderDeviceDetail(payload.device); };
  const renderHealth = (sources) => {
    const target = app.querySelector("[data-traffic-source-health]"); if (!target) return;
    if (!sources.length) { target.innerHTML = `<p class="traffic-empty">No sources configured. ${canManage ? "Add a source to begin monitoring." : "Ask an administrator to configure a source."}</p>`; return; }
    const labels = { collector_offline: "Collector offline", collector_healthy_awaiting_traffic: "Awaiting traffic", receiving_awaiting_template: "Awaiting template", receiving_awaiting_record: "Awaiting record", receiving_decoding: "Receiving and decoding", degraded: "Degraded", stale: "Stale", healthy: "Polling successfully", error: "Polling failed", unconfigured: "Configured / awaiting poll", disabled: "Disabled" };
    target.innerHTML = sources.map((source) => `<div class="traffic-health-row"><div><strong>${escape(source.name)}</strong><span class="traffic-health-meta"><span class="traffic-provider">${escape(source.provider_key)}</span><small>${source.is_enabled ? "Enabled" : "Disabled"}</small></span><small>${escape(source.health_reason || (source.provider_key === "snmpv3" ? `Last poll: ${dateLabel(source.last_success_at)}` : `Last packet: ${dateLabel(source.last_received_at)} · Last decoded: ${dateLabel(source.last_decoded_at)}`))}</small></div><span class="traffic-status traffic-status-${stateClass(source.health_state)}">${escape(labels[source.health_state] || source.health_state || "Unknown")}</span></div>`).join("");
  };
  const renderFlowSummary = (legacy) => {
    const target = app.querySelector("[data-flow-summary]"); const badge = app.querySelector("[data-flow-summary-state]"); if (!target) return;
    const flowSources = (legacy.sources || []).filter((source) => ["cisco_nsel", "netflow_v9"].includes(source.provider_key));
    if (!flowSources.length) { if (badge) { badge.textContent = "Not configured"; badge.className = "traffic-status traffic-status-unconfigured"; } target.innerHTML = `<p class="traffic-empty">No flow source is configured. Add Cisco NSEL or NetFlow v9 to collect device usage.</p>`; return; }
    const tone = (state) => ["error", "collector_offline"].includes(state) ? "is-bad" : ["healthy", "receiving_decoding"].includes(state) ? "" : "is-warn";
    const states = [...new Set(flowSources.map((source) => stateClass(source.health_state || "unknown")))];
    if (badge) { badge.textContent = states.map((state) => state.replace(/_/g, " ")).join(", "); badge.className = `traffic-status traffic-status-${states.find((state) => tone(state) === "is-bad") || states.find((state) => tone(state) === "is-warn") || states[0]}`; }
    target.innerHTML = flowSources.map((source) => `<div class="traffic-flow-source ${tone(source.health_state)}"><strong>${escape(source.name)}</strong><span>${escape(source.health_reason || source.health_state || "Unknown")}</span><small class="muted">Last packet: ${escape(dateLabel(source.last_received_at))} · Last decoded: ${escape(dateLabel(source.last_decoded_at))}</small></div>`).join("");
  };
  const loadOverview = async () => {
    const rangeQuery = overviewRangeQuery();
    if (!rangeQuery) { setMessage("Choose a custom start and end, with the start before the end."); return; }
    setMessage("");
    const rangeSelect = app.querySelector("[data-traffic-range]");
    app.querySelectorAll("[data-period-label]").forEach((label) => { label.textContent = `· ${rangeSelect?.selectedOptions?.[0]?.textContent || "selected period"}`; });
    const legacy = await request("/networking/ip-wan-monitor/traffic/overview");
    const configuredProviders = new Set((legacy.sources || []).map((source) => source.provider_key));
    // A successful response can confirm a transition from unconfigured to configured.
    // It must not make an established configured state look unconfigured because a
    // background response is temporarily empty. Failed requests leave the DOM as-is.
    [
      ["wan", configuredProviders.has("snmpv3")],
      ["flow", configuredProviders.has("netflow_v9") || configuredProviders.has("cisco_nsel")],
    ].forEach(([path, isConfigured]) => {
      const panel = app.querySelector(`[data-onboarding-path="${path}"]`);
      if (!panel || panel.dataset.onboardingState !== "unconfigured") return;
      if (isConfigured) { panel.dataset.onboardingState = "configured"; panel.hidden = true; }
    });
    const sourceSelect = app.querySelector("[data-traffic-source]"); const selectedSource = sourceSelect?.value || "";
    if (sourceSelect) { const prior = selectedSource; sourceSelect.innerHTML = `<option value="">All enabled WAN interfaces</option>${(legacy.sources || []).filter((source) => source.provider_key === "snmpv3" && source.is_enabled).map((source) => `<option value="${escape(source.id)}">${escape(source.name)}</option>`).join("")}`; sourceSelect.value = prior; }
    const sourceQuery = selectedSource ? `&source_id=${encodeURIComponent(selectedSource)}` : ""; const selectedDevice = new URLSearchParams(window.location.search).get("device_id"); const deviceQuery = selectedDevice ? `&device_id=${encodeURIComponent(selectedDevice)}` : "";
    const payload = await request(`/networking/ip-wan-monitor/traffic/report?${rangeQuery}${sourceQuery}${deviceQuery}`);
    const summary = payload.wan.summary; stateLabel && (stateLabel.textContent = legacy.module_enabled ? (summary.interface_count ? "WAN monitoring active" : "WAN monitoring not configured") : "Monitoring disabled");
    setSummary("download_bps", summary.current_download_bps, summary.quality === "approximate"); setSummary("upload_bps", summary.current_upload_bps, summary.quality === "approximate"); setPeriodSummary("download", summary); setPeriodSummary("upload", summary); setSummary("last_observation_at", summary.last_observation_at);
    const quality = app.querySelector("[data-report-quality]"); if (quality) quality.textContent = `${payload.wan.bucket_seconds}s persisted resolution · ${summary.quality} · no synthetic gaps`;
    window.__trafficDevices = payload.devices.devices || []; renderChart(payload.wan.history || []); renderDevices(window.__trafficDevices); renderDeviceDetail(payload.device); renderHealth(legacy.sources || []); renderFlowSummary(legacy);
  };
  app.querySelector("[data-traffic-range]")?.addEventListener("change", () => {
    const custom = app.querySelector("[data-traffic-range]").value === "custom";
    app.querySelector("[data-traffic-custom-start]")?.toggleAttribute("hidden", !custom); app.querySelector("[data-traffic-custom-end]")?.toggleAttribute("hidden", !custom);
    if (!custom || overviewRangeQuery()) loadOverview().catch((error) => setMessage(error.message, true));
  });
  ["[data-traffic-start]", "[data-traffic-end]"].forEach((selector) => app.querySelector(selector)?.addEventListener("change", () => { if (overviewRangeQuery()) loadOverview().catch((error) => setMessage(error.message, true)); }));
  app.querySelector("[data-traffic-source]")?.addEventListener("change", () => loadOverview().catch((error) => setMessage(error.message, true)));
  app.querySelector("[data-device-search]")?.addEventListener("input", () => { if (window.__trafficDevices) renderDevices(window.__trafficDevices); });
  app.querySelector("[data-device-sort]")?.addEventListener("change", () => { if (window.__trafficDevices) renderDevices(window.__trafficDevices); });
  let deviceUsagePage = 1;
  const renderDeviceUsage = (payload) => {
    const target = app.querySelector("[data-device-usage-rows]"); if (!target) return;
    const formatUsage = (value) => formatBytes(value);
    const summary = payload.summary || {};
    app.querySelectorAll("[data-device-summary]").forEach((item) => {
      const value = summary[item.dataset.deviceSummary];
      item.textContent = item.dataset.deviceSummary === "coverage_percent" ? `${Number(value || 0)}%` : ["monitored_devices", "measured_endpoints"].includes(item.dataset.deviceSummary) ? String(value || 0) : summary.overlapping_sources ? "Per source" : formatUsage(value);
    });
    const summaryNote = app.querySelector('[data-device-summary-note="download_bytes"]');
    if (summaryNote) summaryNote.textContent = summary.overlapping_sources ? `Sources overlap: ${(summary.by_source || []).map((item) => `${item.source} ${formatUsage(item.download_bytes)} down / ${formatUsage(item.upload_bytes)} up`).join("; ")}` : "Persisted flow-derived usage";
    const rows = payload.devices || [];
    const accounting = summary.accounting || {};
    const accountingNotice = app.querySelector("[data-device-usage-accounting-notice]");
    if (accountingNotice) {
      const messages = { no_local_networks: "Automatic usage is not being recorded: no enabled local network is configured, so the totals below are not measurements. Usage is recorded from when a local network is added and is not backfilled.", traffic_disabled: "Automatic usage is not being recorded because Network Traffic monitoring is disabled, so the totals below are not measurements." };
      const message = messages[accounting.reason];
      accountingNotice.hidden = !message;
      accountingNotice.textContent = message || "";
      if (message) {
        const action = document.createElement("span");
        if (canManage) { action.innerHTML = ' <a href="/networking/ip-wan-monitor/traffic/settings#traffic-local-networks">Configure in Network Traffic Settings</a>'; } else { action.textContent = " Ask a Network Traffic administrator to configure it."; }
        accountingNotice.append(action);
      }
    }
    app.querySelector("[data-device-usage-quality]").textContent = rows.length ? `${payload.bucket_seconds}s persisted resolution` : "No usage data";
    app.querySelector("[data-device-usage-empty]")?.toggleAttribute("hidden", rows.length > 0);
    target.innerHTML = rows.length ? rows.map((item) => {
      const identityLabel = { suggested: "Recognised", unidentified: "Unidentified" }[item.identity_status] || "Unidentified";
      const identity = item.identity_status === "confirmed" && item.asset_url ? `<a href="${escape(item.asset_url)}">${escape(item.asset_name || "Confirmed asset")}</a>${item.identity_whole_period === false ? "<small>Current holder of this address; usage shown is for the address and may include earlier occupants.</small>" : ""}` : `${escape(identityLabel)}<small><a href="/infrastructure/asset-manager/discovered">Review in Asset Manager</a></small>`;
      // Usage is shown whenever it was measured; tracking never hides it.
      const noUsage = item.usage_available ? null : "Traffic observed — usage unavailable";
      const usage = noUsage || formatUsage(item.download_bytes);
      const upload = noUsage || formatUsage(item.upload_bytes);
      const total = noUsage || formatUsage(item.total_bytes);
      const monitoringLabel = { monitored: "Device tracking on", awaiting_data: "Device tracking — awaiting data", review_required: "Device tracking — review required", not_monitored: "" }[item.monitoring_status] ?? "";
      const vlanStatus = ["confirmed", "none", "stale", "conflicting", "unresolved"].includes(item.vlan_status) ? item.vlan_status : "unknown";
      const vlanLabel = item.vlan || { none: "No VLAN", stale: "VLAN context stale", conflicting: "VLAN conflicting", unresolved: "VLAN unresolved" }[vlanStatus] || "VLAN unknown";
      const breakdown = (item.source_breakdown || []).map((entry) => `<span class="device-usage-source">${escape(entry.source)}${entry.exporter_identity ? ` <span class="mono">${escape(entry.exporter_identity)}</span>` : ""}<small>${escape(entry.usage === "measured" ? `measured · ${formatUsage(entry.download_bytes)} down / ${formatUsage(entry.upload_bytes)} up` : "observed — usage unavailable")}${entry.coverage_percent != null ? ` · ${escape(String(entry.coverage_percent))}% observed` : ""}</small></span>`).join("");
      const sourceCell = `${breakdown || escape((item.source_context || []).join(", ") || "Unknown source")}${item.separate_source_observation ? `<small class="device-usage-separate">Separate source observation</small>` : ""}`;
      return `<tr><th scope="row">${escape(item.name)}<small class="mono">${escape(item.address)}</small></th><td><span class="traffic-status traffic-status-${stateClass(item.identity_status)}">${identity}</span>${monitoringLabel ? `<small class="muted"${item.monitoring_reason ? ` title="${escape(item.monitoring_reason)}"` : ""}>${escape(monitoringLabel)}</small>` : ""}</td><td>${escape(item.address)}<small class="muted" data-vlan-status="${vlanStatus}">${escape(vlanLabel)}</small></td><td class="traffic-muted-cell device-usage-sources">${sourceCell}</td><td class="num">${usage}</td><td class="num">${upload}</td><td class="num"><strong>${total}</strong></td><td class="traffic-muted-cell">${escape(dateLabel(item.last_observed_at))}</td><td>${escape(String(item.coverage_percent || 0))}%</td></tr>`;
    }).join("") : `<tr><td colspan="9" class="muted">No observed endpoints match.</td></tr>`;
    app.querySelector("[data-device-usage-page-label]").textContent = `Page ${payload.page} of ${payload.page_count} · ${payload.total} endpoint${payload.total === 1 ? "" : "s"}`;
    app.querySelector("[data-device-usage-prev]").disabled = payload.page <= 1;
    app.querySelector("[data-device-usage-next]").disabled = payload.page >= payload.page_count;
  };
  const loadDeviceUsage = async () => {
    const range = app.querySelector("[data-device-usage-range]")?.value || "24h";
    const sort = app.querySelector("[data-device-usage-sort]")?.value || "total";
    const query = app.querySelector("[data-device-usage-search]")?.value || "";
    const customQuery = range === "custom" ? customRangeQuery("[data-device-usage-start]", "[data-device-usage-end]") : "";
    if (customQuery === null) { setMessage("Choose a custom start and end, with the start before the end."); return; }
    setMessage("");
    const payload = await request(`/networking/ip-wan-monitor/traffic/device-usage?range=${encodeURIComponent(range)}&q=${encodeURIComponent(query)}&page=${deviceUsagePage}&sort=${encodeURIComponent(sort)}${customQuery}`);
    renderDeviceUsage(payload);
  };
  const syncDeviceUsageCustomRange = () => { const custom = app.querySelector("[data-device-usage-range]")?.value === "custom"; app.querySelector("[data-device-usage-custom-start]")?.toggleAttribute("hidden", !custom); app.querySelector("[data-device-usage-custom-end]")?.toggleAttribute("hidden", !custom); };
  app.querySelector("[data-device-usage-range]")?.addEventListener("change", () => { deviceUsagePage = 1; syncDeviceUsageCustomRange(); if (app.querySelector("[data-device-usage-range]").value !== "custom") loadDeviceUsage().catch((error) => setMessage(error.message, true)); });
  app.querySelector("[data-device-usage-sort]")?.addEventListener("change", () => { deviceUsagePage = 1; loadDeviceUsage().catch((error) => setMessage(error.message, true)); });
  app.querySelector("[data-device-usage-search]")?.addEventListener("input", () => { deviceUsagePage = 1; window.clearTimeout(window.__deviceUsageSearchTimer); window.__deviceUsageSearchTimer = window.setTimeout(() => loadDeviceUsage().catch((error) => setMessage(error.message, true)), 250); });
  app.querySelector("[data-device-usage-prev]")?.addEventListener("click", () => { deviceUsagePage = Math.max(1, deviceUsagePage - 1); loadDeviceUsage().catch((error) => setMessage(error.message, true)); });
  app.querySelector("[data-device-usage-next]")?.addEventListener("click", () => { deviceUsagePage += 1; loadDeviceUsage().catch((error) => setMessage(error.message, true)); });
  app.querySelector("[data-device-usage-start]")?.addEventListener("change", () => loadDeviceUsage().catch((error) => setMessage(error.message, true)));
  app.querySelector("[data-device-usage-end]")?.addEventListener("change", () => loadDeviceUsage().catch((error) => setMessage(error.message, true)));
  syncDeviceUsageCustomRange();
  window.addEventListener("resize", () => { trafficChart?.resize(); deviceChart?.resize(); }, { passive: true });
  document.addEventListener("kaya:themechange", () => { if (trafficChart && lastHistory.length) trafficChart.setOption(lineChartOptions(lastHistory, "bps", formatRate), true); if (deviceChart && lastDeviceHistory) deviceChart.setOption(lineChartOptions(lastDeviceHistory, "bytes", formatBytes), true); });
  const editor = app.querySelector("[data-source-editor]"); const sourceForm = app.querySelector("[data-source-form]"); let sources = [];
  const updateProviderActions = () => { const provider = sourceForm?.elements.provider_key?.value || "snmpv3"; const flow = provider !== "snmpv3"; const label = app.querySelector("[data-source-enable-label]"); if (label) label.textContent = flow ? "Enable flow collection after saving" : "Enable polling after saving"; ["[data-source-test]", "[data-source-discover]"].forEach((selector) => { const button = app.querySelector(selector); if (button) button.hidden = flow; }); };
  const formValue = (name) => sourceForm?.elements[name]?.value || "";
  const renderSources = () => {
    const target = app.querySelector("[data-source-list]"); if (!target) return;
    if (!sources.length) { target.innerHTML = `<p class="traffic-empty">No sources configured. ${canManage ? "Add a disabled source to begin." : "No monitoring sources are configured."}</p>`; return; }
    target.innerHTML = sources.map((source) => { const flow = ["cisco_nsel", "netflow_v9"].includes(source.provider_key); const successLabel = flow ? "Last decoded flow" : "Last success"; const successAt = flow ? source.last_decoded_at : source.last_success_at; return `<article class="traffic-source-row"><div><strong>${escape(source.name)}</strong><small class="muted">${escape(source.destination_ip || (source.collector_port ? `UDP ${source.collector_port}` : "Unconfigured"))} · ${escape(source.provider_key)}</small><small class="muted">Capabilities: ${escape((source.capabilities || []).join(", ") || "none")}</small><small class="muted">${escape(source.configuration_guidance || "")} · ${successLabel}: ${escape(dateLabel(successAt))}</small></div><div class="traffic-source-actions"><span class="traffic-status traffic-status-${stateClass(source.health_state)}">${escape(source.health_state || "unconfigured")}</span>${canManage ? `<button class="button secondary compact" type="button" data-source-edit="${source.id}">Edit</button>` : ""}</div></article>`; }).join("");
    target.querySelectorAll("[data-source-edit]").forEach((button) => button.addEventListener("click", () => openEditor(sources.find((source) => String(source.id) === button.dataset.sourceEdit))));
  };
  const updateProviderFields = () => { const provider = sourceForm?.elements.provider_key?.value || "snmpv3"; const flow = provider !== "snmpv3"; const flowFields = app.querySelector("[data-flow-fields]"); const snmpFields = app.querySelector("[data-snmp-fields]"); if (flowFields) flowFields.hidden = !flow; if (snmpFields) snmpFields.hidden = flow; if (sourceForm?.elements.destination_ip) sourceForm.elements.destination_ip.required = !flow; if (sourceForm?.elements.security_name) sourceForm.elements.security_name.required = !flow; if (sourceForm?.elements.destination_port) sourceForm.elements.destination_port.required = !flow; if (sourceForm?.elements.polling_interval_seconds) sourceForm.elements.polling_interval_seconds.required = !flow; app.querySelector("[data-source-editor-title]")?.replaceChildren(document.createTextNode(flow ? `Add ${provider === "cisco_nsel" ? "Cisco NSEL" : "NetFlow v9"} source` : "Add SNMPv3 source")); };
  const resetEditor = () => { sourceForm?.reset(); if (!sourceForm) return; sourceForm.elements.id.value = ""; sourceForm.elements.provider_key.value = "snmpv3"; sourceForm.elements.destination_port.value = 161; sourceForm.elements.collector_port.value = 2055; sourceForm.elements.polling_interval_seconds.value = 60; sourceForm.elements.exporter_allowlist_text.value = ""; sourceForm.elements.is_enabled.checked = false; app.querySelector("[data-source-test]")?.setAttribute("disabled", "disabled"); app.querySelector("[data-source-discover]")?.setAttribute("disabled", "disabled"); app.querySelector("[data-interface-editor]")?.setAttribute("hidden", "hidden"); app.querySelector("[data-secret-help]").textContent = "Required for a new enabled source."; updateProviderFields(); };
  const openEditor = (source = null) => {
    if (!canManage || !editor || !sourceForm) return;
    editor.hidden = false; resetEditor();
    if (source) { Object.entries({ id: source.id, name: source.name, provider_key: source.provider_key || "snmpv3", destination_ip: source.destination_ip || "", destination_port: source.destination_port, collector_port: source.collector_port || 2055, exporter_allowlist_text: (source.exporter_allowlist || []).join(", "), polling_interval_seconds: source.polling_interval_seconds, security_name: source.security_name || "", snmp_auth_protocol: source.snmp_auth_protocol || "SHA", snmp_privacy_protocol: source.snmp_privacy_protocol || "AES128" }).forEach(([key, value]) => { if (sourceForm.elements[key]) sourceForm.elements[key].value = value; }); sourceForm.elements.is_enabled.checked = !!source.is_enabled; app.querySelector("[data-secret-help]").textContent = "Leave blank to retain the existing credential."; updateProviderFields(); const snmpSource = source.provider_key === "snmpv3"; if (snmpSource) { app.querySelector("[data-source-test]")?.removeAttribute("disabled"); app.querySelector("[data-source-discover]")?.removeAttribute("disabled"); loadInterfaces(source.id); } else { app.querySelector("[data-source-test]")?.setAttribute("disabled", "disabled"); app.querySelector("[data-source-discover]")?.setAttribute("disabled", "disabled"); } }
    updateProviderActions(); editor.scrollIntoView({ behavior: "smooth", block: "start" });
  };
  const sourcePayload = () => { const provider = formValue("provider_key") || "snmpv3"; const exporters = formValue("exporter_allowlist_text").split(/[\s,]+/).map((value) => value.trim()).filter(Boolean); const payload = { name: formValue("name"), provider_key: provider, source_category: provider === "snmpv3" ? "interface_polling" : "flow_export", is_enabled: sourceForm.elements.is_enabled.checked }; if (provider === "snmpv3") { payload.destination_ip = formValue("destination_ip") || null; payload.destination_port = Number(formValue("destination_port") || 161); payload.polling_interval_seconds = Number(formValue("polling_interval_seconds") || 60); payload.security_name = formValue("security_name"); payload.snmp_auth_protocol = formValue("snmp_auth_protocol"); payload.snmp_privacy_protocol = formValue("snmp_privacy_protocol"); const auth = formValue("snmp_authentication"); const privacy = formValue("snmp_privacy"); if (auth) payload.snmp_authentication = auth; if (privacy) payload.snmp_privacy = privacy; } else { payload.collector_port = Number(formValue("collector_port") || 2055); payload.exporter_allowlist = exporters; } return payload; };
  const loadSources = async () => { const payload = await request("/networking/ip-wan-monitor/traffic/sources"); sources = payload.sources || []; renderSources(); renderHealth(sources); };
  const loadInterfaces = async (sourceId) => { const payload = await request(`/networking/ip-wan-monitor/traffic/sources/${sourceId}/interfaces`); const target = app.querySelector("[data-interface-list]"); const section = app.querySelector("[data-interface-editor]"); if (!target || !section) return; section.hidden = false; target.innerHTML = payload.interfaces.length ? payload.interfaces.map((item) => `<div class="traffic-interface-row" data-interface-id="${item.id}"><div><strong>${escape(item.display_name)}</strong><small class="muted">ifIndex ${escape(item.interface_index)} · ${escape(item.oper_status == null ? "status unknown" : item.oper_status === 1 ? "up" : "down")} · ${item.speed_bps ? formatRate(item.speed_bps) : "speed unknown"}</small></div><label class="checkbox-row"><input type="checkbox" data-interface-enabled ${item.is_enabled ? "checked" : ""}> Monitor</label><label>WAN<select data-interface-wan><option value="false" ${item.is_wan ? "" : "selected"}>No</option><option value="true" ${item.is_wan ? "selected" : ""}>Yes</option></select></label><label>Inbound<select data-interface-in><option value="download" ${item.inbound_direction === "download" ? "selected" : ""}>Download</option><option value="upload" ${item.inbound_direction === "upload" ? "selected" : ""}>Upload</option><option value="unknown" ${item.inbound_direction === "unknown" ? "selected" : ""}>Unknown</option></select></label><label>Outbound<select data-interface-out><option value="upload" ${item.outbound_direction === "upload" ? "selected" : ""}>Upload</option><option value="download" ${item.outbound_direction === "download" ? "selected" : ""}>Download</option><option value="unknown" ${item.outbound_direction === "unknown" ? "selected" : ""}>Unknown</option></select></label><button class="button secondary compact" type="button" data-interface-save>Save</button></div>`).join("") : `<p class="traffic-empty">No interfaces discovered yet.</p>`; target.querySelectorAll("[data-interface-save]").forEach((button) => button.addEventListener("click", async () => { const row = button.closest("[data-interface-id]"); const item = payload.interfaces.find((entry) => String(entry.id) === row.dataset.interfaceId); try { await request(`/networking/ip-wan-monitor/traffic/sources/${sourceId}/interfaces/${item.id}`, { method: "PUT", body: JSON.stringify({ interface_key: item.interface_key, interface_index: item.interface_index, display_name: item.display_name, speed_bps: item.speed_bps, is_enabled: row.querySelector("[data-interface-enabled]").checked, is_wan: row.querySelector("[data-interface-wan]").value === "true", inbound_direction: row.querySelector("[data-interface-in]").value, outbound_direction: row.querySelector("[data-interface-out]").value }) }); button.textContent = "Saved"; setTimeout(() => { button.textContent = "Save"; }, 1200); } catch (error) { setMessage(error.message, true); } })); };
  const runSourceAction = async (kind) => { const id = sourceForm?.elements.id.value; if (!id) return; const status = app.querySelector("[data-source-form-status]"); status.textContent = kind === "test" ? "Testing connection..." : "Discovering interfaces..."; try { const result = await request(`/networking/ip-wan-monitor/traffic/sources/${id}/${kind === "test" ? "test" : "interfaces/discover"}`, { method: "POST", body: "{}" }); status.textContent = kind === "test" ? `Connection successful; ${result.probe || "SNMP scalar probe"} responded.` : `Discovered ${(result.interfaces || []).length} interfaces.`; await loadInterfaces(id); await loadSources(); } catch (error) { status.textContent = error.message; } };
  sourceForm?.addEventListener("submit", async (event) => { event.preventDefault(); const status = app.querySelector("[data-source-form-status]"); status.textContent = "Saving..."; try { const id = sourceForm.elements.id.value; const saved = await request(id ? `/networking/ip-wan-monitor/traffic/sources/${id}` : "/networking/ip-wan-monitor/traffic/sources", { method: id ? "PUT" : "POST", body: JSON.stringify(sourcePayload()) }); status.textContent = "Source saved."; await loadSources(); openEditor(saved); } catch (error) { status.textContent = error.message; } });
  app.querySelector("[data-source-new]")?.addEventListener("click", () => openEditor()); app.querySelector("[data-source-close]")?.addEventListener("click", () => { editor.hidden = true; }); app.querySelector("[data-source-test]")?.addEventListener("click", () => runSourceAction("test")); app.querySelector("[data-source-discover]")?.addEventListener("click", () => runSourceAction("discover")); sourceForm?.elements.provider_key?.addEventListener("change", () => { updateProviderFields(); updateProviderActions(); });
  const localNetworkStatus = (text) => { const target = app.querySelector("[data-local-network-status]"); if (target) target.textContent = text || ""; };
  const loadLocalNetworks = async () => {
    const target = app.querySelector("[data-local-network-rows]"); if (!target) return;
    const payload = await request("/networking/ip-wan-monitor/traffic/local-networks");
    const rows = payload.local_networks || [];
    // Names and CIDRs are written as text only, never into attributes.
    target.innerHTML = rows.length ? rows.map((row) => `<tr data-local-network-id="${Number(row.id)}"><th scope="row">${canManage ? `<input class="local-network-name" aria-label="Name" maxlength="120" data-local-network-name>` : escape(row.name)}</th><td class="mono">${escape(row.network_cidr)}${row.overlaps && row.overlaps.length ? `<small class="muted">Overlaps ${escape(row.overlaps.join(", "))}</small>` : ""}${row.policy && row.policy.message ? `<small class="${row.policy.allowed ? "muted" : "local-network-invalid"}" data-local-network-policy>${escape(row.policy.message)}</small>` : ""}</td><td><span class="traffic-status traffic-status-${row.is_enabled ? "healthy" : "disabled"}">${row.is_enabled ? "Enabled" : "Disabled"}</span></td>${canManage ? `<td class="traffic-form-actions"><button class="button secondary compact" type="button" data-local-network-save>Save name</button>${row.is_enabled || !row.policy || row.policy.allowed ? `<button class="button secondary compact" type="button" data-local-network-toggle>${row.is_enabled ? "Disable" : "Enable"}</button>` : ""}<button class="button danger compact" type="button" data-local-network-delete>Remove</button></td>` : ""}</tr>`).join("") : `<tr><td colspan="4" class="muted">No local networks are configured. Automatic per-IP traffic accounting records nothing until at least one is added.</td></tr>`;
    rows.forEach((row) => { const input = target.querySelector(`[data-local-network-id="${Number(row.id)}"] [data-local-network-name]`); if (input) input.value = row.name; });
    if (!canManage) return;
    target.querySelectorAll("[data-local-network-id]").forEach((element) => {
      const id = Number(element.dataset.localNetworkId); const row = rows.find((item) => item.id === id); const path = `/networking/ip-wan-monitor/traffic/local-networks/${id}`;
      const run = async (action, message) => { try { await action(); await loadLocalNetworks(); localNetworkStatus(message); } catch (error) { localNetworkStatus(error.message); } };
      element.querySelector("[data-local-network-save]")?.addEventListener("click", () => run(() => request(path, { method: "PATCH", body: JSON.stringify({ name: element.querySelector("[data-local-network-name]").value }) }), "Local network name saved."));
      element.querySelector("[data-local-network-toggle]")?.addEventListener("click", () => run(() => request(path, { method: "PATCH", body: JSON.stringify({ is_enabled: !row.is_enabled }) }), row.is_enabled ? "Local network disabled. New flows in this range are no longer accounted." : "Local network enabled. New flows in this range are accounted from now on."));
      element.querySelector("[data-local-network-delete]")?.addEventListener("click", () => { if (!window.confirm(`Remove local network ${row.network_cidr}? Usage already recorded is kept; new flows in this range stop being accounted.`)) return; run(() => request(path, { method: "DELETE" }), "Local network removed."); });
    });
  };
  app.querySelector("[data-local-network-form]")?.addEventListener("submit", async (event) => {
    event.preventDefault(); const form = event.currentTarget;
    try {
      const body = { name: form.elements.name.value, network_cidr: form.elements.network_cidr.value, is_enabled: true };
      try {
        await request("/networking/ip-wan-monitor/traffic/local-networks", { method: "POST", body: JSON.stringify(body) });
      } catch (error) {
        // 428: a broad but permitted range needs explicit confirmation; the server re-checks it.
        if (error.status !== 428) throw error;
        if (!window.confirm(error.message)) { localNetworkStatus("Not added."); return; }
        await request("/networking/ip-wan-monitor/traffic/local-networks", { method: "POST", body: JSON.stringify({ ...body, confirm_broad: true }) });
      }
      form.reset(); await loadLocalNetworks(); localNetworkStatus("Local network added. New flows in this range are accounted from now on.");
    } catch (error) { localNetworkStatus(error.message); }
  });
  const loadSettings = async () => { const payload = await request("/networking/ip-wan-monitor/traffic/config"); const form = app.querySelector("[data-traffic-settings-form]"); if (!form) return; Object.entries(payload).forEach(([key, value]) => { if (form.elements[key]) { if (form.elements[key].type === "checkbox") form.elements[key].checked = !!value; else form.elements[key].value = value; } }); if (!canManage) form.querySelectorAll("input,button").forEach((item) => { item.disabled = true; }); };
  app.querySelector("[data-traffic-settings-form]")?.addEventListener("submit", async (event) => { event.preventDefault(); const form = event.currentTarget; const status = app.querySelector("[data-settings-status]"); try { await request("/networking/ip-wan-monitor/traffic/config", { method: "PUT", body: JSON.stringify({ is_enabled: form.elements.is_enabled.checked, high_resolution_retention_hours: Number(form.elements.high_resolution_retention_hours.value), five_minute_retention_days: Number(form.elements.five_minute_retention_days.value), hourly_retention_days: Number(form.elements.hourly_retention_days.value), daily_retention_days: Number(form.elements.daily_retention_days.value) }) }); status.textContent = "Settings saved. Historical observations are preserved."; if (page === "overview") await loadOverview(); } catch (error) { status.textContent = error.message; } });
  const loadDiagnostics = async () => { const target = app.querySelector("[data-traffic-diagnostics]"); if (!target) return; const payload = await request("/networking/ip-wan-monitor/traffic/diagnostics"); const scheduler = payload.scheduler || {}; const schedulerWarning = ["stopped", "disabled", "standby"].includes(scheduler.state) ? `<div class="traffic-notice is-error">Collection is not currently running: ${escape(scheduler.state)}.</div>` : ""; target.innerHTML = `${schedulerWarning}<div class="traffic-diagnostic-grid"><div><span class="muted">Scheduler</span><strong>${escape(scheduler.state || "unknown")}</strong></div><div><span class="muted">Lease owner</span><strong>${scheduler.owner ? "This worker" : "Not owned"}</strong></div><div><span class="muted">Sources</span><strong>${payload.sources.length}</strong></div></div><div class="traffic-diagnostic-list">${payload.sources.length ? payload.sources.map((source) => `<article class="traffic-diagnostic-row"><div><strong>${escape(source.name)}</strong><small class="muted">${escape(source.collection_state || source.health_state)} · ${source.is_enabled ? "enabled" : "disabled"}</small></div><div><span>Last success: ${escape(dateLabel(source.last_success_at))}</span><span>Failures: ${escape(source.consecutive_failures)}</span><span>Error: ${escape(source.last_error_category || "none")}</span><span>Duration: ${escape(source.last_poll_duration_ms == null ? "No data" : `${source.last_poll_duration_ms} ms`)}</span><span>Fresh: ${source.data_fresh ? "yes" : "no"}</span></div></article>`).join("") : `<p class="traffic-empty">No sources configured.</p>`}</div>`; const flow = payload.flow_collector || {}; const flowTarget = app.querySelector("[data-flow-collector-diagnostics]"); if (flowTarget) flowTarget.innerHTML = `<div class="traffic-diagnostic-grid"><div><span class="muted">Listener</span><strong>${escape(flow.listener_state || "unknown")}</strong></div><div><span class="muted">Bind</span><strong>${escape(`${flow.bind_address || "unknown"}:${flow.port || "unknown"}`)}</strong></div><div><span class="muted">Packets</span><strong>${escape(flow.packets_received || 0)}</strong></div><div><span class="muted">Unknown exporters</span><strong>${escape(flow.unknown_exporter_packets || 0)}</strong></div><div><span class="muted">Rate-limited</span><strong>${escape(flow.rate_limited_packets || 0)}</strong></div><div><span class="muted">Oversized</span><strong>${escape(flow.oversized_packets || 0)}</strong></div></div><div class="traffic-diagnostic-list">${(flow.sources || []).length ? flow.sources.map((source) => `<article class="traffic-diagnostic-row"><div><strong>${escape(source.name)}</strong><small class="muted">${escape(source.provider_key)} · ${escape(source.listener_state || "not started")}</small></div><div><span>Last datagram: ${escape(dateLabel(source.last_datagram_at))}</span><span>Valid flow: ${escape(dateLabel(source.last_valid_flow_at))}</span><span>Rejected: ${escape(source.packets_rejected || 0)}</span><span>Unknown templates: ${escape(source.unknown_templates || 0)}</span><span>Queue drops: ${escape(source.queue_drops || 0)}</span><span>Duplicates: ${escape(source.duplicate_events || 0)}</span></div></article>`).join("") : `<p class="traffic-empty">No flow sources are configured.</p>`}</div>`; };
  app.querySelector("[data-diagnostics-refresh]")?.addEventListener("click", () => loadDiagnostics().catch((error) => setMessage(error.message, true)));
  const start = async () => { try { if (page === "overview") await loadOverview(); if (page === "devices") await loadDeviceUsage(); if (page === "sources") await loadSources(); if (page === "settings") { await loadSettings(); await loadLocalNetworks(); } if (page === "diagnostics") await loadDiagnostics(); } catch (error) { setMessage(error.message, true); } };
  panels.forEach((panel) => { panel.hidden = panel.dataset.trafficPanel !== page; }); start();
})();
