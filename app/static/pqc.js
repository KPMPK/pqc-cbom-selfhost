const cbomReportCache = new Map();
let allHistoryItems = [];
let activePolicyFilter = "all";
let historySearchQuery = "";
const expandedDomainGroups = new Set();
const selectedItemIds = new Set();
let latestQueueSummary = null;
let queuePollTimer = null;

const MULTI_PART_TLDS = new Set([
  "co.th", "go.th", "or.th", "ac.th", "in.th", "mi.th", "net.th",
  "co.uk", "org.uk", "gov.uk", "ac.uk", "com.au", "gov.au", "edu.au",
  "co.jp", "ne.jp", "or.jp", "com.sg", "gov.sg", "edu.sg",
  "com.my", "gov.my", "co.id", "go.id", "com.vn", "gov.vn"
]);

function stripPortFromHost(hostname) {
  const h = String(hostname || "").trim().toLowerCase().replace(/^https?:\/\//i, "").split("/")[0];
  if (!h) return "";
  if (h.startsWith("[") && h.includes("]")) {
    return h.slice(0, h.indexOf("]") + 1);
  }
  const m = h.match(/^([^:]+):(\d+)$/);
  if (m) return m[1];
  return h;
}

function extractEndpointPort(item, rep) {
  if (rep && Number.isInteger(Number(rep.port)) && Number(rep.port) > 0) {
    return Number(rep.port);
  }
  const raw = String((item && item.hostname) || (rep && rep.hostname) || "").trim();
  const bracketMatch = raw.match(/^\[[^\]]+\]:(\d+)$/);
  if (bracketMatch) return Number(bracketMatch[1]);
  const plainMatch = raw.match(/^[^:]+:(\d+)$/);
  if (plainMatch) return Number(plainMatch[1]);
  return 443;
}

function getSupportedTlsVersions(rep) {
  if (!rep) return [];
  if (Array.isArray(rep.supported_tls_versions) && rep.supported_tls_versions.length > 0) {
    return rep.supported_tls_versions.map(v => String(v).replace("TLSv", "").replace("TLS ", "").trim());
  }
  if (rep.tls_versions && typeof rep.tls_versions === "object") {
    const out = [];
    for (const v of ["1.0", "1.1", "1.2", "1.3"]) {
      if (rep.tls_versions[v] && rep.tls_versions[v].supported) out.push(v);
    }
    if (out.length > 0) return out;
  }
  if (rep.tls_version && rep.tls_version !== "Unknown") {
    const clean = String(rep.tls_version).replace("TLSv", "").replace("TLS ", "").trim();
    return clean ? [clean] : [];
  }
  return [];
}

function renderTlsVersionChipsHtml(versions) {
  if (!versions || versions.length === 0) {
    return `<span class="mono-chip">Unknown</span>`;
  }
  return `<div class="tls-version-chips">${versions.map(v => {
    const isDep = v === "1.0" || v === "1.1";
    return `<span class="mono-chip${isDep ? " tls-deprecated" : ""}" title="${isDep ? "Deprecated TLS " + escapePqcHtml(v) + " (RFC 8996)" : "TLS " + escapePqcHtml(v)}">${escapePqcHtml(v)}${isDep ? " ⚠" : ""}</span>`;
  }).join("")}</div>`;
}

function getRootDomain(hostname) {
  const h = stripPortFromHost(hostname).replace(/\.$/, "");
  if (!h || /^\d+\.\d+\.\d+\.\d+$/.test(h) || h.includes(":")) return h || "unknown";
  const parts = h.split(".");
  if (parts.length <= 2) return h;
  const lastTwo = parts.slice(-2).join(".");
  if (MULTI_PART_TLDS.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join(".");
  }
  return lastTwo;
}

function parsePortList(rawPorts) {
  const raw = String(rawPorts ?? "").trim();
  if (!raw) return [443];
  const tokens = raw.split(/[\r\n,;\s]+/).filter(Boolean);
  const seen = new Set();
  const ports = [];
  for (const tok of tokens) {
    if (!/^\d+$/.test(tok)) return { error: `Invalid port "${tok}". Ports must be numbers between 1 and 65535.` };
    const n = Number(tok);
    if (!Number.isInteger(n) || n < 1 || n > 65535) {
      return { error: `Port ${tok} is out of range (1–65535).` };
    }
    if (!seen.has(n)) {
      seen.add(n);
      ports.push(n);
    }
  }
  return ports.length > 0 ? ports : [443];
}

function normalizeSingleTarget(raw) {
  if (!raw || typeof raw !== "string") return null;
  let cleaned = raw.trim().toLowerCase();
  cleaned = cleaned.replace(/^https?:\/\//i, "");
  cleaned = cleaned.split("/")[0].split("?")[0].split("#")[0];
  let explicitPort = null;

  if (cleaned.startsWith("[") && cleaned.includes("]")) {
    const endBracket = cleaned.indexOf("]");
    const ipv6 = cleaned.slice(1, endBracket);
    const rest = cleaned.slice(endBracket + 1);
    if (!/^[0-9a-f:]+$/.test(ipv6)) return null;
    if (rest.startsWith(":")) {
      const pStr = rest.slice(1);
      if (!/^\d+$/.test(pStr)) return null;
      const pNum = Number(pStr);
      if (pNum < 1 || pNum > 65535) return null;
      explicitPort = pNum;
    } else if (rest) {
      return null;
    }
    return { host: `[${ipv6}]`, port: explicitPort };
  }

  // Check host:port (non-IPv6)
  const portMatch = cleaned.match(/^([^:]+):(\d+)$/);
  if (portMatch) {
    const pNum = Number(portMatch[2]);
    if (pNum < 1 || pNum > 65535) return null;
    cleaned = portMatch[1];
    explicitPort = pNum;
  }

  cleaned = cleaned.replace(/\.+$/, "");
  if (!cleaned || cleaned.length > 253) return null;
  if (cleaned.includes(":")) {
    return /^[0-9a-f:]+$/.test(cleaned) ? { host: `[${cleaned}]`, port: explicitPort } : null;
  }
  if (!cleaned.includes(".")) return null;
  if (!/^[a-z0-9.-]+$/.test(cleaned) || cleaned.startsWith("-") || cleaned.endsWith("-")) return null;
  return { host: cleaned, port: explicitPort };
}

function normalizeSingleFqdn(raw) {
  const t = normalizeSingleTarget(raw);
  if (!t) return "";
  return t.port && t.port !== 443 ? `${t.host}:${t.port}` : t.host;
}

function buildScanTargetList(rawText, rawPortsText) {
  const portList = parsePortList(rawPortsText);
  if (portList && !Array.isArray(portList) && portList.error) {
    return { error: portList.error, targets: [] };
  }
  const defaultPorts = Array.isArray(portList) && portList.length > 0 ? portList : [443];
  const tokens = String(rawText || "").split(/[\r\n,;\s]+/);
  const seen = new Set();
  const out = [];
  for (const tok of tokens) {
    const parsed = normalizeSingleTarget(tok);
    if (!parsed) continue;
    const portsForHost = parsed.port !== null ? [parsed.port] : defaultPorts;
    for (const p of portsForHost) {
      const target = p !== 443 ? `${parsed.host}:${p}` : parsed.host;
      if (!seen.has(target)) {
        seen.add(target);
        out.push(target);
        if (out.length >= 5000) break;
      }
    }
    if (out.length >= 5000) break;
  }
  return { error: null, targets: out };
}

function parseFqdnList(rawText) {
  return buildScanTargetList(rawText, "443").targets;
}

function expandRootDomainsForUris(urisOrHosts) {
  for (const item of (urisOrHosts || [])) {
    const fqdn = normalizeSingleFqdn(String(item || ""));
    if (fqdn) {
      expandedDomainGroups.add(getRootDomain(fqdn));
    }
  }
}

window.expandedDomainGroups = expandedDomainGroups;
window.getRootDomain = getRootDomain;
window.expandRootDomainsForUris = expandRootDomainsForUris;

function formatPqcDateTime(isoString) {
  const d = new Date(isoString);
  if (isNaN(d)) return isoString;
  const pad = n => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function isPurePqGroupName(groupName) {
  const low = String(groupName || "").toLowerCase();
  if (!low || !/(mlkem|kyber|frodo|bike|hqc|sntrup)/.test(low)) return false;
  return !/(x25519|x448|secp|p256|p384|p521|p-256|p-384|p-521)/.test(low);
}

function formatPqcPolicyInfo(pqc) {
  if (!pqc || !pqc.pqc_supported) {
    return {
      code: "none",
      cls: "classical",
      label: "Classical Only",
      shortLabel: "Classical Only",
      badgeStyle: "display:inline-block; padding:2px 8px; border-radius:999px; font-size:0.78em; font-weight:600; background:rgba(148,163,184,0.18); color:var(--text-muted);"
    };
  }
  let code = pqc.policy_code || (pqc.is_hrr ? "server_preference" : "client_preference");
  if (code === "pqc_only") {
    code = isPurePqGroupName(pqc.group_name) ? "pq_only" : "hybrid_only";
  }
  if (code === "pq_only") {
    return {
      code: "pq_only",
      cls: "pq-only",
      label: "PQ-only",
      shortLabel: "PQ-only",
      badgeStyle: "display:inline-block; padding:2px 8px; border-radius:999px; font-size:0.78em; font-weight:600; background:var(--purple-bg); color:var(--purple); border:1px solid var(--purple-border);"
    };
  }
  if (code === "hybrid_only") {
    return {
      code: "hybrid_only",
      cls: "enforced",
      label: "Hybrid-only",
      shortLabel: "Hybrid-only",
      badgeStyle: "display:inline-block; padding:2px 8px; border-radius:999px; font-size:0.78em; font-weight:600; background:rgba(34,197,94,0.18); color:#15803d; border:1px solid rgba(34,197,94,0.4);"
    };
  }
  if (code === "server_preference") {
    return {
      code: "server_preference",
      cls: "preferred",
      label: "Hybrid-preferred",
      shortLabel: "Hybrid-preferred",
      badgeStyle: "display:inline-block; padding:2px 8px; border-radius:999px; font-size:0.78em; font-weight:600; background:rgba(234,179,8,0.18); color:#a16207; border:1px solid rgba(234,179,8,0.42);"
    };
  }
  return {
    code: "client_preference",
    cls: "client",
    label: "Client-driven",
    shortLabel: "Client-driven",
    badgeStyle: "display:inline-block; padding:2px 8px; border-radius:999px; font-size:0.78em; font-weight:600; background:rgba(249,115,22,0.16); color:#c2410c; border:1px solid rgba(249,115,22,0.38);"
  };
}

function formatPqcDetailText(pqc, policyInfo, groupName) {
  const isPqc = Boolean(pqc && pqc.pqc_supported);
  const raw = (pqc && pqc.details) ? String(pqc.details) : "";
  if (isPqc && policyInfo && policyInfo.code === "client_preference") {
    const m = raw.match(/follows client preference \(([^)\s]+)\s+when classical is offered first\)/i);
    if (m) {
      return `Server follows client group order — uses classical (${m[1]}) if offered first, and only uses ${groupName} when the client prioritizes PQC.`;
    }
    if (!raw || raw.startsWith("Negotiated ")) {
      return `Server follows client group order — uses classical if offered first, and only uses ${groupName} when the client prioritizes PQC.`;
    }
  }
  if (raw) return raw;
  return isPqc ? `Negotiated ${groupName}` : "Server negotiated classical key exchange";
}

function escapePqcHtml(val) {
  return String(val ?? "").replace(/[&<>'"]/g, c => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    "'": "&#39;",
    '"': "&quot;"
  }[c]));
}

async function generateCbom(event) {
  event.preventDefault();
  const uriEl = document.getElementById("cbom-uri");
  const uri = uriEl ? uriEl.value : "";
  if (!uri) return;

  const btn = document.getElementById("cbom-button");
  const errorEl = document.getElementById("cbom-error");
  const progressEl = document.getElementById("cbom-progress");
  const resultEl = document.getElementById("cbom-result");
  const pqcSumEl = document.getElementById("cbom-summary-pqc");
  const outputEl = document.getElementById("cbom-output");

  if (btn) btn.disabled = true;
  if (errorEl) errorEl.classList.add("hidden");
  if (resultEl) resultEl.classList.add("hidden");
  if (progressEl) progressEl.classList.remove("hidden");

  try {
    const res = await fetch("/api/pqc/cbom", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ uri: uri })
    });

    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }

    let pqcStatus = '<strong style="color:var(--text-danger);">Not Supported</strong>';
    let detail = "System uses Classical Cryptography";
    const policyInfo = formatPqcPolicyInfo(data.pqc);
    if (data.pqc && data.pqc.pqc_supported) {
      pqcStatus = `<strong style="color:var(--text-success);">Supported (${escapePqcHtml(data.pqc.group_name)})</strong>`;
      detail = formatPqcDetailText(data.pqc, policyInfo, data.pqc.group_name || "ML-KEM");
    } else if (data.pqc && data.pqc.error) {
      detail = `Issue detected: ${data.pqc.error}`;
    } else if (data.pqc && data.pqc.details) {
      detail = data.pqc.details;
    }

    if (pqcSumEl) {
      pqcSumEl.innerHTML = `
        <div><strong>TLS Version:</strong> ${escapePqcHtml(data.tls_version)}</div>
        <div><strong>Cipher Suite:</strong> ${escapePqcHtml(data.cipher)}</div>
        <div><strong>PQC Key Exchange:</strong> ${pqcStatus}</div>
        <div style="margin-top:0.25rem;"><strong>Server PQC Policy:</strong> <span class="policy-pill ${policyInfo.cls}">${escapePqcHtml(policyInfo.label)}</span></div>
        <div style="margin-top:0.5rem; font-size:0.9em; color:var(--text-muted);">${escapePqcHtml(detail)}</div>
      `;
    }

    if (outputEl) outputEl.textContent = JSON.stringify(data.cbom, null, 2);
    if (resultEl) resultEl.classList.remove("hidden");

    const dlBtn = document.getElementById("cbom-download");
    if (dlBtn) {
      dlBtn.onclick = () => {
        triggerJsonDownload(data.cbom, `cbom-${data.hostname}.json`);
      };
    }

    loadCbomHistory();
  } catch (err) {
    if (errorEl) {
      errorEl.textContent = err.message;
      errorEl.classList.remove("hidden");
    }
  } finally {
    if (progressEl) progressEl.classList.add("hidden");
    if (btn) btn.disabled = false;
  }
}

function getItemSummary(item) {
  if (!item) return null;
  return cbomReportCache.get(item.id) || item.summary || null;
}

async function fetchReportForItem(item) {
  if (cbomReportCache.has(item.id)) {
    return cbomReportCache.get(item.id);
  }
  if (item.outcome !== "success" || !item.has_report) {
    return null;
  }
  try {
    const res = await fetch(`/api/pqc/cbom/${item.id}`);
    if (!res.ok) return null;
    const data = await res.json();
    if (data && data.report) {
      cbomReportCache.set(item.id, data.report);
      return data.report;
    }
  } catch (_) {}
  return null;
}

function updateSidebarCounts() {
  const total = allHistoryItems.length;
  let pqOnlyCount = 0;
  let hybridOnlyCount = 0;
  let preferredCount = 0;
  let clientPrefCount = 0;
  let classicalCount = 0;

  allHistoryItems.forEach(item => {
    const rep = getItemSummary(item);
    if (!rep) {
      classicalCount++;
      return;
    }
    const policyInfo = formatPqcPolicyInfo(rep.pqc);
    if (rep.pqc && rep.pqc.pqc_supported) {
      if (policyInfo.code === "pq_only") pqOnlyCount++;
      else if (policyInfo.code === "hybrid_only") hybridOnlyCount++;
      else if (policyInfo.code === "server_preference") preferredCount++;
      else clientPrefCount++;
    } else {
      classicalCount++;
    }
  });

  const setTxt = (id, val) => {
    const el = document.getElementById(id);
    if (el) el.textContent = String(val);
  };

  const pqcAllCount = pqOnlyCount + hybridOnlyCount + preferredCount + clientPrefCount;
  setTxt("nav-history-count", total);
  setTxt("count-filter-all", total);
  setTxt("count-filter-pqc_all", pqcAllCount);
  setTxt("count-filter-pq_only", pqOnlyCount);
  setTxt("count-filter-hybrid_only", hybridOnlyCount);
  setTxt("count-filter-server_preference", preferredCount);
  setTxt("count-filter-client_preference", clientPrefCount);
  setTxt("count-filter-none", classicalCount);
}

function getEndpointNistQuantumInfo(rep, fullReport) {
  if (!rep && !fullReport) return null;
  let kexLevel = (rep && typeof rep.nist_quantum_level === "number") ? rep.nist_quantum_level : null;
  let encLevel = (rep && typeof rep.enc_quantum_level === "number") ? rep.enc_quantum_level : null;

  const cbomObj = (fullReport && fullReport.cbom) || (rep && rep.cbom) || null;
  if (cbomObj && Array.isArray(cbomObj.components)) {
    for (const comp of cbomObj.components) {
      const cname = String(comp?.name || "");
      const qv = comp?.cryptoProperties?.algorithmProperties?.nistQuantumSecurityLevel;
      if (typeof qv === "number") {
        if (cname.startsWith("Key Exchange:") && kexLevel === null) kexLevel = qv;
        else if (cname.startsWith("Encryption:") && encLevel === null) encLevel = qv;
      }
    }
  }

  if (kexLevel === null) {
    const isPqc = Boolean(rep?.pqc && rep.pqc.pqc_supported);
    if (!isPqc) {
      kexLevel = 0;
    } else {
      const grp = String(rep?.pqc?.group_name || "").toLowerCase();
      if (grp.includes("1024")) kexLevel = 5;
      else if (grp.includes("512")) kexLevel = 1;
      else kexLevel = 3;
    }
  }

  if (encLevel === null) {
    const cip = String(rep?.cipher || "").toUpperCase();
    if (cip.includes("3DES") || cip.includes("DES-CBC3")) encLevel = 0;
    else if (cip.includes("256") || cip.includes("CHACHA20")) encLevel = 5;
    else if (cip.includes("192")) encLevel = 3;
    else if (cip.includes("128") || cip) encLevel = 1;
  }

  const labelMap = {
    0: "Quantum-Vulnerable",
    1: "ML-KEM-512 (Cat 1)",
    2: "NIST Cat 2",
    3: "ML-KEM-768 (Cat 3)",
    4: "NIST Cat 4",
    5: "ML-KEM-1024 (Cat 5)",
    6: "NIST Cat 6"
  };
  const cls = kexLevel >= 5 ? "lvl-5" : (kexLevel >= 3 ? "lvl-3" : (kexLevel >= 1 ? "lvl-1" : "lvl-0"));
  const meaning = labelMap[kexLevel] || `NIST Level ${kexLevel}`;
  const tooltip = `CycloneDX v1.6 nistQuantumSecurityLevel — Key Exchange: Level ${kexLevel} (${meaning})${encLevel !== null ? ` · Encryption: Level ${encLevel}` : ""} · Cert Signature: Level 0 (classical X.509)`;

  return {
    level: kexLevel,
    encLevel,
    cls,
    meaning,
    tooltip
  };
}

function renderNistLevelCellHtml(qInfo) {
  if (!qInfo) return `<span class="mono-chip">—</span>`;
  const subText = qInfo.level > 0
    ? `KEX L${qInfo.level}${qInfo.encLevel !== null ? ` · Enc L${qInfo.encLevel}` : ""}`
    : `Vulnerable${qInfo.encLevel !== null ? ` · Enc L${qInfo.encLevel}` : ""}`;
  return `
    <div class="nist-level-cell" title="${escapePqcHtml(qInfo.tooltip)}">
      <span class="nist-level-pill ${qInfo.cls}">Level ${qInfo.level}</span>
      <span class="nist-level-sub">${escapePqcHtml(subText)}</span>
    </div>
  `;
}

function itemMatchesFilter(item) {
  const rep = getItemSummary(item);
  const policyInfo = formatPqcPolicyInfo(rep ? rep.pqc : null);

  if (activePolicyFilter === "pqc_all") {
    if (policyInfo.code === "none") return false;
  } else if (activePolicyFilter !== "all" && policyInfo.code !== activePolicyFilter) {
    return false;
  }

  if (historySearchQuery) {
    const q = historySearchQuery.toLowerCase();
    const host = (item.hostname || "").toLowerCase();
    const rootDom = getRootDomain(item.hostname).toLowerCase();
    const tlsList = getSupportedTlsVersions(rep);
    const tls = ((rep?.tls_version || "") + " " + tlsList.map(v => "tls " + v + " tlsv" + v).join(" ") + (tlsList.some(v => v === "1.0" || v === "1.1") ? " deprecated legacy" : "")).toLowerCase();
    const cipher = (rep?.cipher || "").toLowerCase();
    const group = (rep?.pqc?.group_name || "").toLowerCase();
    const pol = (policyInfo.label || "").toLowerCase();
    const qInfo = getEndpointNistQuantumInfo(rep, cbomReportCache.get(Number(item.id)));
    const qSearch = qInfo ? `nist level ${qInfo.level} l${qInfo.level} ${qInfo.meaning}`.toLowerCase() : "";
    const da = rep?.deep_audit;
    const deepSearch = da
      ? [
          rep?.scan_depth || "deep",
          da.weak_ciphers > 0 ? "weak" : "",
          da.dual_cert ? "dual cert ecdsa rsa" : "",
          ...(da.supported_groups || []).map(g => g.name || ""),
          ...(da.weak_cipher_names || [])
        ].join(" ").toLowerCase()
      : (rep?.scan_depth || "fast");
    if (
      !host.includes(q) &&
      !rootDom.includes(q) &&
      !tls.includes(q) &&
      !cipher.includes(q) &&
      !group.includes(q) &&
      !pol.includes(q) &&
      !qSearch.includes(q) &&
      !deepSearch.includes(q)
    ) {
      return false;
    }
  }
  return true;
}

function groupItemsByRootDomain(items) {
  const map = new Map();
  for (const item of items) {
    const rootDomain = getRootDomain(item.hostname);
    if (!map.has(rootDomain)) {
      map.set(rootDomain, {
        rootDomain,
        items: []
      });
    }
    map.get(rootDomain).items.push(item);
  }
  return Array.from(map.values());
}

function renderDeepAuditDetailsHtml(da) {
  if (!da || typeof da !== "object") return "";
  const sections = [];

  // 1. Supported Named Groups
  const groups = Array.isArray(da.supported_groups) ? da.supported_groups : [];
  if (groups.length > 0) {
    const groupChips = groups.map(g => {
      const cls = g.is_pqc ? "deep-group-chip pqc" : "deep-group-chip";
      return `<span class="${cls}">${escapePqcHtml(g.name)}</span>`;
    }).join("");
    sections.push(`
      <div class="deep-detail-section">
        <div class="deep-detail-heading">Supported Named Groups (${groups.length})</div>
        <div class="deep-chip-row">${groupChips}</div>
      </div>
    `);
  }

  // 2. Cipher Suites by TLS Version
  const cbv = da.ciphers_by_version && typeof da.ciphers_by_version === "object" ? da.ciphers_by_version : {};
  const verBlocks = [];
  for (const ver of ["1.3", "1.2", "1.1", "1.0"]) {
    const list = Array.isArray(cbv[ver]) ? cbv[ver] : [];
    if (!list.length) continue;
    const rowsHtml = list.map(ce => {
      const cname = typeof ce === "string" ? ce : (ce.name || "");
      const isWeak = Boolean(ce && ce.weak);
      const reasons = Array.isArray(ce?.weak_reasons) && ce.weak_reasons.length ? ce.weak_reasons.join(", ") : "";
      const weakTag = isWeak
        ? `<span class="deep-weak-tag" title="${escapePqcHtml(reasons || "Weak cipher")}">WEAK${reasons ? ` (${escapePqcHtml(reasons)})` : ""}</span>`
        : "";
      return `<div class="deep-cipher-item"><code>${escapePqcHtml(cname)}</code>${weakTag}</div>`;
    }).join("");
    verBlocks.push(`
      <div class="deep-ver-group">
        <div class="deep-ver-label">TLS ${escapePqcHtml(ver)} (${list.length} ${list.length === 1 ? "suite" : "suites"})</div>
        ${rowsHtml}
      </div>
    `);
  }
  if (verBlocks.length > 0) {
    const weakNote = da.weak_ciphers > 0
      ? ` · <span style="color:var(--danger); font-weight:700;">${da.weak_ciphers} weak</span>`
      : ` · <span style="color:var(--green); font-weight:600;">0 weak</span>`;
    sections.push(`
      <div class="deep-detail-section">
        <div class="deep-detail-heading">Accepted Cipher Suites (${da.total_ciphers || 0}${weakNote})</div>
        <div class="deep-cipher-scroll">${verBlocks.join("")}</div>
      </div>
    `);
  }

  // 3. Certificate Chains
  const certs = Array.isArray(da.certificates) ? da.certificates : [];
  if (certs.length > 0) {
    const dualTag = da.dual_cert
      ? `<span class="deep-group-chip pqc" style="margin-left:6px;">Dual-Cert (${escapePqcHtml((da.leaf_key_types || []).join(" + "))})</span>`
      : "";
    const certRows = certs.map(c => {
      const role = String(c.chainRole || "leaf").toUpperCase();
      const subj = String(c.subjectName || "Unknown");
      const pk = c.publicKeyLabel || c.publicKey?.label || c.publicKey?.algorithm || "";
      const exp = c.notValidAfter ? String(c.notValidAfter).slice(0, 10) : "";
      const expStyle = c.expired ? ' style="color:var(--danger); font-weight:700;"' : "";
      return `
        <div class="deep-cert-item">
          <span class="deep-cert-role">${escapePqcHtml(role)}</span>
          <span class="deep-cert-subj">${escapePqcHtml(subj)}</span>
          <span class="deep-cert-meta">${pk ? escapePqcHtml(pk) : ""}${exp ? ` · exp <span${expStyle}>${escapePqcHtml(exp)}</span>` : ""}</span>
        </div>
      `;
    }).join("");
    sections.push(`
      <div class="deep-detail-section">
        <div class="deep-detail-heading">X.509 Certificate Chains (${certs.length})${dualTag}</div>
        ${certRows}
      </div>
    `);
  }

  if (da.duration_sec) {
    sections.push(`<div class="deep-audit-foot">Full CBOM TLS audit completed in ${escapePqcHtml(String(da.duration_sec))}s</div>`);
  }
  return sections.join("");
}

function buildSubdomainRow(item, groupTr, groupCb, groupItems) {
  const rep = getItemSummary(item);
  const tr = document.createElement("tr");
  const isChecked = selectedItemIds.has(Number(item.id));
  if (isChecked) tr.classList.add("selected");

  // 1. Checkbox column
  const tdCheck = document.createElement("td");
  const cb = document.createElement("input");
  cb.type = "checkbox";
  cb.className = "history-row-check";
  cb.value = item.id;
  cb.checked = isChecked;
  cb.dataset.hostname = item.hostname || "";
  cb.dataset.hasReport = (item.outcome === "success" && item.has_report) ? "1" : "0";
  cb.setAttribute("aria-label", `Select ${item.hostname}`);
  cb.onchange = () => {
    const idNum = Number(item.id);
    if (cb.checked) selectedItemIds.add(idNum);
    else selectedItemIds.delete(idNum);
    tr.classList.toggle("selected", cb.checked);
    syncGroupCheckboxState(groupCb, groupTr, groupItems);
    updateDeleteSelectedState();
  };
  tdCheck.appendChild(cb);
  tr.appendChild(tdCheck);

  // 2. Subdomain + Cipher subtitle column
  const tdDomain = document.createElement("td");
  const cipherSub = rep?.cipher ? `<span class="domain-meta">${escapePqcHtml(rep.cipher)}</span>` : "";
  let deepSub = "";
  if (rep?.deep_audit) {
    const da = rep.deep_audit;
    const parts = [];
    if (da.total_ciphers > 0) parts.push(`${da.total_ciphers} ciphers${da.weak_ciphers > 0 ? ` (${da.weak_ciphers} weak)` : ""}`);
    if (Array.isArray(da.supported_groups) && da.supported_groups.length > 0) parts.push(`${da.supported_groups.length} groups`);
    if (da.dual_cert) parts.push(`Dual Cert (${(da.leaf_key_types || []).join("+")})`);
    else if (da.cert_count > 0) parts.push(`${da.cert_count} cert${da.cert_count > 1 ? "s" : ""}`);
    if (parts.length > 0) {
      deepSub = `<span class="domain-meta deep-meta-sub">${escapePqcHtml(parts.join(" · "))}</span>`;
    }
  }
  tdDomain.innerHTML = `
    <div class="domain-cell">
      <div style="display:flex; align-items:center; gap:6px; flex-wrap:wrap;">
        <a class="domain-link" href="https://${escapePqcHtml(item.hostname)}" target="_blank" rel="noopener">
          ${escapePqcHtml(item.hostname)}
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M7 17L17 7M7 7h10v10"/></svg>
        </a>
      </div>
      ${cipherSub}
      ${deepSub}
    </div>
  `;
  tr.appendChild(tdDomain);

  // 3. Port column
  const tdPort = document.createElement("td");
  const epPort = extractEndpointPort(item, rep);
  tdPort.innerHTML = `<span class="mono-chip">${escapePqcHtml(String(epPort))}</span>`;
  tr.appendChild(tdPort);

  // 4. TLS Version & 5. PQC Status columns
  const tdTls = document.createElement("td");
  const tdPqc = document.createElement("td");

  if (item.outcome === "success" && item.has_report) {
    if (rep) {
      const tlsVersionsList = getSupportedTlsVersions(rep);
      tdTls.innerHTML = renderTlsVersionChipsHtml(tlsVersionsList);

      const policyInfo = formatPqcPolicyInfo(rep.pqc);
      const isPqc = Boolean(rep.pqc && rep.pqc.pqc_supported);
      const groupName = rep.pqc?.group_name || (isPqc ? "ML-KEM" : "Classical");
      const detailText = formatPqcDetailText(rep.pqc, policyInfo, groupName);
      const isClientPref = isPqc && policyInfo.code === "client_preference";
      const groupRowHtml = isClientPref
        ? `<div><strong>Supported PQC Group:</strong> <code>${escapePqcHtml(groupName)}</code> <span style="color:var(--text-tertiary); font-size:11px;">(if client prefers)</span></div>`
        : `<div><strong>Group:</strong> <code>${escapePqcHtml(groupName)}</code></div>`;
      const deepDetailsHtml = rep.deep_audit ? renderDeepAuditDetailsHtml(rep.deep_audit) : "";

      tdPqc.innerHTML = `
        <div class="pqc-cell">
          <div class="pqc-badge-row">
            <span class="status-indicator ${isPqc ? "ok" : "classic"}">
              <span class="status-dot ${isPqc ? "ok" : "classic"}"></span>
              ${isPqc ? "Support" : "Not support"}
            </span>
            <span class="policy-pill ${policyInfo.cls}">${escapePqcHtml(policyInfo.shortLabel)}</span>
          </div>
          <details class="pqc-details">
            <summary>Show detail</summary>
            <div class="pqc-details-box${rep.deep_audit ? " has-deep" : ""}">
              ${groupRowHtml}
              <div><strong>Policy:</strong> ${escapePqcHtml(policyInfo.label)}</div>
              <div style="color:var(--text-tertiary); margin-top:2px;">${escapePqcHtml(detailText)}</div>
              ${deepDetailsHtml}
            </div>
          </details>
        </div>
      `;
    } else {
      tdTls.innerHTML = `<span class="mono-chip">...</span>`;
      tdPqc.innerHTML = `<span style="color:var(--text-tertiary);">Loading...</span>`;
    }
  } else if (item.outcome === "running") {
    tdTls.innerHTML = `<span class="mono-chip">Scanning...</span>`;
    tdPqc.innerHTML = `<span class="policy-pill preferred"><span class="queue-dot-spin"></span> Scanning now...</span>`;
  } else if (item.outcome === "queued") {
    tdTls.innerHTML = `<span class="mono-chip">Queued</span>`;
    tdPqc.innerHTML = `<span class="policy-pill client">Waiting in Queue</span>`;
  } else {
    tdTls.innerHTML = `<span class="mono-chip">Failed</span>`;
    tdPqc.innerHTML = `<span class="policy-pill classical">Failed</span>`;
  }

  tr.appendChild(tdTls);
  tr.appendChild(tdPqc);

  // 6. Actions column
  const tdAction = document.createElement("td");
  const actionsWrap = document.createElement("div");
  actionsWrap.className = "row-actions";

  if (item.outcome === "success" && item.has_report) {
    const viewBtn = document.createElement("button");
    viewBtn.type = "button";
    viewBtn.textContent = "CBOM";
    viewBtn.className = "secondary btn-sm";
    viewBtn.onclick = () => toggleJsonView(item.id, item.hostname, tr);
    actionsWrap.appendChild(viewBtn);

    const pdfRowBtn = document.createElement("button");
    pdfRowBtn.type = "button";
    pdfRowBtn.textContent = "📄 Report";
    pdfRowBtn.title = "Download Assessment Report";
    pdfRowBtn.className = "secondary btn-sm";
    pdfRowBtn.onclick = () => downloadEndpointPdfReport(item, pdfRowBtn);
    actionsWrap.appendChild(pdfRowBtn);

    const dlRowBtn = document.createElement("button");
    dlRowBtn.type = "button";
    dlRowBtn.textContent = "⬇";
    dlRowBtn.title = "Download CBOM JSON";
    dlRowBtn.className = "secondary btn-sm";
    dlRowBtn.onclick = () => downloadCbom(item.id, item.hostname);
    actionsWrap.appendChild(dlRowBtn);
  }

  const delRowBtn = document.createElement("button");
  delRowBtn.type = "button";
  delRowBtn.textContent = "🗑";
  delRowBtn.title = "Delete";
  delRowBtn.className = "btn-danger-ghost btn-sm";
  delRowBtn.onclick = async () => {
    if (confirm(`Delete ${item.hostname} from Asset Inventory?`)) {
      await fetch(`/api/pqc/cbom/${item.id}`, { method: "DELETE" });
      cbomReportCache.delete(item.id);
      selectedItemIds.delete(Number(item.id));
      loadCbomHistory();
    }
  };
  actionsWrap.appendChild(delRowBtn);
  tdAction.appendChild(actionsWrap);
  tr.appendChild(tdAction);

  return tr;
}

function syncGroupCheckboxState(groupCb, groupTr, groupItems) {
  const ids = groupItems.map(it => Number(it.id));
  const selCount = ids.filter(id => selectedItemIds.has(id)).length;
  groupCb.checked = ids.length > 0 && selCount === ids.length;
  groupCb.indeterminate = selCount > 0 && selCount < ids.length;
  if (groupTr) {
    groupTr.classList.toggle("selected", groupCb.checked);
  }
}

function renderInventoryQueueBanner(queue) {
  const banner = document.getElementById("inventory-queue-banner");
  if (!banner) return;

  const runningItems = allHistoryItems.filter(it => it.outcome === "running");
  const queuedItems = allHistoryItems.filter(it => it.outcome === "queued");
  const hasActiveItems = (queue && queue.active) || runningItems.length > 0 || queuedItems.length > 0;

  if (!hasActiveItems) {
    banner.classList.add("hidden");
    banner.innerHTML = "";
    return;
  }

  const total = (queue && queue.total > 0) ? queue.total : (runningItems.length + queuedItems.length);
  const completed = (queue && queue.total > 0) ? queue.completed : 0;
  const remaining = Math.max(0, total - completed);
  const pct = Math.min(100, Math.max(4, Math.round((completed / Math.max(1, total)) * 100)));
  const currentHost = (queue && queue.current_hostname)
    || (runningItems[0] && runningItems[0].hostname)
    || (queuedItems[0] && queuedItems[0].hostname)
    || "";
  const queuedList = (queue && Array.isArray(queue.queued_hostnames) && queue.queued_hostnames.length > 0)
    ? queue.queued_hostnames
    : queuedItems.map(it => it.hostname);

  const previewHosts = queuedList.slice(0, 5);
  const extraCount = Math.max(0, queuedList.length - previewHosts.length);
  const queuedChipsHtml = previewHosts
    .map(h => `<span class="queue-host-chip">${escapePqcHtml(h)}</span>`)
    .join("") + (extraCount > 0 ? `<span class="queue-host-chip more">+${extraCount} more</span>` : "");

  banner.classList.remove("hidden");
  banner.innerHTML = `
    <div class="queue-banner-top">
      <div class="queue-banner-title">
        <span class="queue-spinner" aria-hidden="true"></span>
        <span>Generating Asset Inventory Queue</span>
        <span class="queue-count-pill">${completed} / ${total} completed</span>
      </div>
      <div class="queue-banner-stat">
        <strong>${pct}%</strong> · ${remaining} ${remaining === 1 ? "domain" : "domains"} remaining
      </div>
    </div>
    <div class="queue-progress-track" aria-hidden="true">
      <div class="queue-progress-fill" style="width: ${pct}%;"></div>
    </div>
    <div class="queue-banner-details">
      ${currentHost ? `<div class="queue-current">Scanning now: <code>${escapePqcHtml(currentHost)}</code></div>` : ""}
      ${queuedList.length > 0 ? `<div class="queue-next-wrap"><span class="queue-next-label">Waiting in queue (${queuedList.length}):</span> ${queuedChipsHtml}</div>` : ""}
    </div>
  `;
}

function renderFilteredInventoryTable() {
  const tbody = document.getElementById("history-body");
  if (!tbody) return;

  tbody.innerHTML = "";
  const filtered = allHistoryItems.filter(itemMatchesFilter);
  const domainGroups = groupItemsByRootDomain(filtered);
  const allDomainGroupsCount = groupItemsByRootDomain(allHistoryItems).length;

  const meta = document.getElementById("history-meta");
  if (meta) {
    meta.textContent = allHistoryItems.length > 0
      ? `${allDomainGroupsCount} ${allDomainGroupsCount === 1 ? "domain" : "domains"} (${allHistoryItems.length} endpoints) · Showing ${domainGroups.length} ${domainGroups.length === 1 ? "domain" : "domains"} (${filtered.length} endpoints)`
      : "No asset inventory yet.";
  }

  if (domainGroups.length === 0) {
    const emptyTr = document.createElement("tr");
    emptyTr.innerHTML = `<td colspan="6" style="text-align:center; padding:32px 18px; color:var(--text-tertiary);">No matching domains or endpoints in Asset Inventory.</td>`;
    tbody.appendChild(emptyTr);
    updateDeleteSelectedState();
    return;
  }

  domainGroups.forEach(group => {
    const isExpanded = expandedDomainGroups.has(group.rootDomain);
    const totalEndpoints = group.items.length;
    let pqcReadyCount = 0;
    let pqOnlyCount = 0;
    let hybridOnlyCount = 0;
    let preferredCount = 0;
    let clientPrefCount = 0;
    let classicalCount = 0;
    let failedCount = 0;
    let queuedOrRunningCount = 0;
    let loadingCount = 0;
    const pqcGroupsSet = new Set();
    const tlsSet = new Set();

    group.items.forEach(item => {
      if (item.outcome === "running" || item.outcome === "queued") {
        queuedOrRunningCount++;
        return;
      }
      if (item.outcome !== "success" || !item.has_report) {
        failedCount++;
        return;
      }
      const rep = getItemSummary(item);
      if (!rep) {
        loadingCount++;
        return;
      }
      const itemVers = getSupportedTlsVersions(rep);
      itemVers.forEach(tv => tlsSet.add(tv));
      const policyInfo = formatPqcPolicyInfo(rep.pqc);
      if (rep.pqc && rep.pqc.pqc_supported) {
        pqcReadyCount++;
        if (rep.pqc.group_name) pqcGroupsSet.add(rep.pqc.group_name);
        if (policyInfo.code === "pq_only") pqOnlyCount++;
        else if (policyInfo.code === "hybrid_only") hybridOnlyCount++;
        else if (policyInfo.code === "server_preference") preferredCount++;
        else clientPrefCount++;
      } else {
        classicalCount++;
      }
    });

    const groupTr = document.createElement("tr");
    groupTr.className = "domain-group-row" + (isExpanded ? " expanded" : "");

    // 1. Group Checkbox column
    const tdCheck = document.createElement("td");
    const groupCb = document.createElement("input");
    groupCb.type = "checkbox";
    groupCb.className = "domain-group-check";
    groupCb.setAttribute("aria-label", `Select all endpoints in ${group.rootDomain}`);
    syncGroupCheckboxState(groupCb, groupTr, group.items);
    tdCheck.appendChild(groupCb);
    groupTr.appendChild(tdCheck);

    const toggleDomainGroup = () => {
      if (expandedDomainGroups.has(group.rootDomain)) {
        expandedDomainGroups.delete(group.rootDomain);
      } else {
        expandedDomainGroups.add(group.rootDomain);
      }
      renderFilteredInventoryTable();
    };

    // 2. Root Domain column (with clickable Subdomain Toggle)
    const tdDomain = document.createElement("td");
    const firstLetter = (group.rootDomain[0] || "D").toUpperCase();
    const latestTime = group.items[0]?.created_at ? formatPqcDateTime(group.items[0].created_at) : "";
    tdDomain.innerHTML = `
      <div class="domain-cell">
        <div class="domain-group-title domain-group-clickable" role="button" tabindex="0" title="Click to ${isExpanded ? "hide" : "view"} subdomains">
          <span class="domain-group-chevron" aria-hidden="true">${isExpanded ? "▾" : "▸"}</span>
          <span class="domain-group-icon" aria-hidden="true">${escapePqcHtml(firstLetter)}</span>
          <span>${escapePqcHtml(group.rootDomain)}</span>
        </div>
        <div class="domain-meta-row">
          <button type="button" class="domain-sub-toggle${isExpanded ? " active" : ""}">
            ${isExpanded ? "▴ Hide" : "▾ View"} ${totalEndpoints} ${totalEndpoints === 1 ? "subdomain" : "subdomains"}
          </button>
          ${latestTime ? `<span class="domain-meta">· Updated ${escapePqcHtml(latestTime)}</span>` : ""}
        </div>
      </div>
    `;
    const titleEl = tdDomain.querySelector(".domain-group-clickable");
    if (titleEl) {
      titleEl.onclick = toggleDomainGroup;
      titleEl.onkeydown = (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          toggleDomainGroup();
        }
      };
    }
    const subToggleBtn = tdDomain.querySelector(".domain-sub-toggle");
    if (subToggleBtn) {
      subToggleBtn.onclick = (e) => {
        e.stopPropagation();
        toggleDomainGroup();
      };
    }
    groupTr.appendChild(tdDomain);

    // 3. Assessed Endpoints column
    const tdAssessed = document.createElement("td");
    const portsSet = new Set(group.items.map(it => extractEndpointPort(it, getItemSummary(it))));
    const portChipLabel = portsSet.size <= 3
      ? `Port ${Array.from(portsSet).sort((a, b) => a - b).join(", ")}`
      : `${portsSet.size} Ports`;
    const orderedTls = ["1.0", "1.1", "1.2", "1.3"].filter(v => tlsSet.has(v));
    for (const v of tlsSet) {
      if (!orderedTls.includes(v)) orderedTls.push(v);
    }
    const hasDeprecatedInGroup = orderedTls.some(v => v === "1.0" || v === "1.1");
    const tlsSummary = orderedTls.length > 0
      ? `TLS ${orderedTls.join(" / ")} reachable`
      : (queuedOrRunningCount > 0 ? `${queuedOrRunningCount} in scan queue` : `HTTPS ${portChipLabel}`);
    const depWarnChip = hasDeprecatedInGroup
      ? `<span class="mono-chip tls-deprecated" style="font-size:10.5px; padding:1px 6px;">⚠ TLS 1.0/1.1</span>`
      : "";
    tdAssessed.innerHTML = `
      <div class="group-metric">
        <div class="group-metric-val">
          <span>${totalEndpoints}</span>
          <span class="mono-chip" style="font-size:11px; padding:1px 7px;">${escapePqcHtml(portChipLabel)}</span>
          ${depWarnChip}
        </div>
        <div class="group-metric-sub">${escapePqcHtml(tlsSummary)}</div>
      </div>
    `;
    groupTr.appendChild(tdAssessed);

    // 4. PQC Hybrid Ready column
    const tdPqcReady = document.createElement("td");
    const isAnyPqc = pqcReadyCount > 0;
    let pqcSubText = "Classical Key Exchange Only";
    if (pqcGroupsSet.size > 0) {
      pqcSubText = Array.from(pqcGroupsSet).join(" / ");
    } else if (queuedOrRunningCount > 0) {
      pqcSubText = `Scanning / Queued (${queuedOrRunningCount} pending)...`;
    } else if (loadingCount > 0) {
      pqcSubText = "Loading PQC key share...";
    }
    tdPqcReady.innerHTML = `
      <div class="group-metric">
        <div class="group-metric-val">
          <span class="status-dot ${isAnyPqc ? "ok" : "classic"}"></span>
          <span style="color:${isAnyPqc ? "var(--green)" : "var(--text-primary)"};">${pqcReadyCount} / ${totalEndpoints} Ready</span>
        </div>
        <div class="group-metric-sub">${escapePqcHtml(pqcSubText)}</div>
      </div>
    `;
    groupTr.appendChild(tdPqcReady);

    // 5. Server PQC Policy column
    const tdPolicy = document.createElement("td");
    const pillsHtml = [];
    if (pqOnlyCount > 0) {
      pillsHtml.push(`<span class="policy-pill pq-only">${pqOnlyCount} PQ-only</span>`);
    }
    if (hybridOnlyCount > 0) {
      pillsHtml.push(`<span class="policy-pill enforced">${hybridOnlyCount} Hybrid-only</span>`);
    }
    if (preferredCount > 0) {
      pillsHtml.push(`<span class="policy-pill preferred">${preferredCount} Hybrid-preferred</span>`);
    }
    if (clientPrefCount > 0) {
      pillsHtml.push(`<span class="policy-pill client">${clientPrefCount} Client-driven</span>`);
    }
    if (classicalCount > 0) {
      pillsHtml.push(`<span class="policy-pill classical">${classicalCount} Classical</span>`);
    }
    if (queuedOrRunningCount > 0) {
      pillsHtml.push(`<span class="policy-pill preferred"><span class="queue-dot-spin"></span> ${queuedOrRunningCount} In Queue</span>`);
    }
    if (failedCount > 0) {
      pillsHtml.push(`<span class="policy-pill classical">${failedCount} Failed</span>`);
    }
    if (pillsHtml.length === 0 && loadingCount > 0) {
      pillsHtml.push(`<span style="color:var(--text-tertiary); font-size:12px;">Loading...</span>`);
    }

    tdPolicy.innerHTML = `
      <div class="group-policy-stack">
        <div class="group-policy-pills">${pillsHtml.join("")}</div>
        <div class="group-metric-sub">${pqOnlyCount} PQ-only · ${hybridOnlyCount} Hybrid-only · ${preferredCount} Hybrid-preferred · ${clientPrefCount} Client-driven</div>
      </div>
    `;
    groupTr.appendChild(tdPolicy);

    // 6. Actions column (View Details + Download Group Report/CBOM + Delete Group)
    const tdAction = document.createElement("td");
    const actionsWrap = document.createElement("div");
    actionsWrap.className = "row-actions";

    const detailBtn = document.createElement("button");
    detailBtn.type = "button";
    detailBtn.className = "secondary btn-sm btn-detail-toggle" + (isExpanded ? " active" : "");
    detailBtn.textContent = isExpanded ? "Hide Subdomains ▴" : "Subdomains ▾";
    detailBtn.title = isExpanded ? `Hide subdomains of ${group.rootDomain}` : `Show ${totalEndpoints} subdomains of ${group.rootDomain}`;
    detailBtn.onclick = toggleDomainGroup;
    actionsWrap.appendChild(detailBtn);

    const validGroupItems = group.items.filter(it => it.outcome === "success" && it.has_report);
    if (group.items.length > 0) {
      const pdfGroupBtn = document.createElement("button");
      pdfGroupBtn.type = "button";
      pdfGroupBtn.className = "secondary btn-sm";
      pdfGroupBtn.textContent = "📄 Report";
      pdfGroupBtn.title = `Download Assessment Report for ${group.rootDomain}`;
      pdfGroupBtn.onclick = () => downloadDomainGroupPdfReport(group.rootDomain, group.items, pdfGroupBtn);
      actionsWrap.appendChild(pdfGroupBtn);
    }
    if (validGroupItems.length > 0) {
      const dlGroupBtn = document.createElement("button");
      dlGroupBtn.type = "button";
      dlGroupBtn.className = "secondary btn-sm";
      dlGroupBtn.textContent = "⬇ CBOM";
      dlGroupBtn.title = `Download CBOM for ${group.rootDomain}`;
      dlGroupBtn.onclick = () => downloadGroupCboms(group.rootDomain, validGroupItems);
      actionsWrap.appendChild(dlGroupBtn);
    }

    const delGroupBtn = document.createElement("button");
    delGroupBtn.type = "button";
    delGroupBtn.className = "btn-danger-ghost btn-sm";
    delGroupBtn.textContent = "🗑";
    delGroupBtn.title = `Delete all endpoints in ${group.rootDomain}`;
    delGroupBtn.onclick = async () => {
      if (!confirm(`Delete all ${group.items.length} endpoints under ${group.rootDomain}?`)) return;
      for (const it of group.items) {
        try {
          await fetch(`/api/pqc/cbom/${it.id}`, { method: "DELETE" });
          cbomReportCache.delete(it.id);
          selectedItemIds.delete(Number(it.id));
        } catch (_) {}
      }
      loadCbomHistory();
    };
    actionsWrap.appendChild(delGroupBtn);

    tdAction.appendChild(actionsWrap);
    groupTr.appendChild(tdAction);
    tbody.appendChild(groupTr);

    // Build Level 2 Expandable Subdomain Detail Row if expanded
    let detailTr = null;
    if (isExpanded) {
      detailTr = document.createElement("tr");
      detailTr.className = "domain-detail-row";
      const detailTd = document.createElement("td");
      detailTd.colSpan = 6;
      detailTd.className = "domain-detail-cell";

      const container = document.createElement("div");
      container.className = "domain-detail-container";

      const header = document.createElement("div");
      header.className = "domain-detail-header";
      header.innerHTML = `
        <span>Subdomains &amp; Endpoints under <strong>${escapePqcHtml(group.rootDomain)}</strong> (${totalEndpoints})</span>
        <span style="font-weight:400; color:var(--text-tertiary);">Select individual endpoints or click CBOM to inspect JSON</span>
      `;
      container.appendChild(header);

      const subWrap = document.createElement("div");
      subWrap.className = "table-wrap";
      const subTable = document.createElement("table");
      subTable.className = "sub-inventory-table";
      subTable.innerHTML = `
        <thead>
          <tr>
            <th style="width: 40px;"></th>
            <th>Subdomain / Endpoint</th>
            <th>Port</th>
            <th>TLS Version</th>
            <th>PQC Status</th>
            <th style="text-align: right;">Actions</th>
          </tr>
        </thead>
      `;
      const subTbody = document.createElement("tbody");
      group.items.forEach(item => {
        const subRow = buildSubdomainRow(item, groupTr, groupCb, group.items);
        subTbody.appendChild(subRow);
      });
      subTable.appendChild(subTbody);
      subWrap.appendChild(subTable);
      container.appendChild(subWrap);
      detailTd.appendChild(container);
      detailTr.appendChild(detailTd);
      tbody.appendChild(detailTr);
    }

    // Group checkbox handler (syncs both state Set and any visible sub-rows)
    groupCb.onchange = () => {
      group.items.forEach(it => {
        const idNum = Number(it.id);
        if (groupCb.checked) selectedItemIds.add(idNum);
        else selectedItemIds.delete(idNum);
      });
      groupTr.classList.toggle("selected", groupCb.checked);
      if (detailTr) {
        detailTr.querySelectorAll(".history-row-check").forEach(subCb => {
          subCb.checked = groupCb.checked;
          const r = subCb.closest("tr");
          if (r) r.classList.toggle("selected", groupCb.checked);
        });
      }
      updateDeleteSelectedState();
    };
  });

  updateDeleteSelectedState();
}

async function loadCbomHistory() {
  const tbody = document.getElementById("history-body");
  if (!tbody) return;

  if (queuePollTimer) {
    clearTimeout(queuePollTimer);
    queuePollTimer = null;
  }

  try {
    const res = await fetch("/api/pqc/cbom?limit=5000");
    if (!res.ok) return;
    const data = await res.json();
    allHistoryItems = data.cboms || [];
    latestQueueSummary = data.queue || null;

    // Prune deleted IDs from selection set
    const validIds = new Set(allHistoryItems.map(it => Number(it.id)));
    for (const id of Array.from(selectedItemIds)) {
      if (!validIds.has(id)) selectedItemIds.delete(id);
    }

    renderInventoryQueueBanner(latestQueueSummary);
    updateSidebarCounts();
    renderFilteredInventoryTable();

    const missingSummaries = allHistoryItems.filter(
      item => item.outcome === "success" && item.has_report && !getItemSummary(item)
    );
    if (missingSummaries.length > 0) {
      await Promise.all(missingSummaries.map(item => fetchReportForItem(item)));
      renderInventoryQueueBanner(latestQueueSummary);
      updateSidebarCounts();
      renderFilteredInventoryTable();
    }

    const moreBtn = document.getElementById("history-more");
    if (moreBtn) moreBtn.classList.add("hidden");

    const hasPending = (latestQueueSummary && latestQueueSummary.active)
      || allHistoryItems.some(it => it.outcome === "running" || it.outcome === "queued");
    if (hasPending) {
      queuePollTimer = setTimeout(() => {
        loadCbomHistory();
      }, 2500);
    }
  } catch (err) {
    console.error("Failed to load history", err);
  }
}

async function toggleJsonView(id, hostname, parentTr) {
  if (parentTr.nextSibling && parentTr.nextSibling.className === "json-view-row") {
    parentTr.nextSibling.remove();
    return;
  }

  const tr = document.createElement("tr");
  tr.className = "json-view-row";
  const td = document.createElement("td");
  td.colSpan = 6;

  td.innerHTML = `
    <div class="cbom-inspector">
      <div class="cbom-inspector-bar">
        <div style="display:flex; align-items:center; gap:10px;">
          <div class="mac-dots"><span></span><span></span><span></span></div>
          <span>cbom-${escapePqcHtml(hostname || id)}.json · CycloneDX 1.6</span>
        </div>
        <button type="button" class="secondary btn-sm inspector-dl-btn" style="background:rgba(255,255,255,0.14) !important; color:#fff !important;">
          ⬇ Download JSON
        </button>
      </div>
      <pre>Loading CBOM JSON...</pre>
    </div>
  `;

  tr.appendChild(td);
  parentTr.parentNode.insertBefore(tr, parentTr.nextSibling);
  requestAnimationFrame(() => {
    tr.scrollIntoView({ behavior: "smooth", block: "center" });
  });

  const pre = td.querySelector("pre");
  const dlBtn = td.querySelector(".inspector-dl-btn");
  if (dlBtn) {
    dlBtn.onclick = () => downloadCbom(id, hostname);
  }

  try {
    let report = cbomReportCache.get(id);
    if (!report) {
      const res = await fetch(`/api/pqc/cbom/${id}`);
      const data = await res.json();
      if (!res.ok) throw new Error(data.error);
      report = data.report;
      cbomReportCache.set(id, report);
    }
    pre.textContent = JSON.stringify(report.cbom, null, 2);
  } catch (err) {
    pre.textContent = "Failed to load JSON: " + err.message;
  }
}

function triggerJsonDownload(obj, filename) {
  const blob = new Blob([JSON.stringify(obj, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

async function parseJsonResponse(res, fallbackMsg) {
  const text = await res.text();
  try {
    return JSON.parse(text);
  } catch (_) {
    throw new Error(fallbackMsg || `Server returned HTTP ${res.status}`);
  }
}

async function fetchCbomReportsForItems(items) {
  const missingIds = [];
  for (const it of items) {
    const idNum = Number(it.id);
    if (!cbomReportCache.has(idNum)) {
      missingIds.push(idNum);
    }
  }

  if (missingIds.length > 0) {
    // Fetch in bulk chunks of 100 IDs per request to avoid HTTP connection floods
    const chunkSize = 100;
    for (let i = 0; i < missingIds.length; i += chunkSize) {
      const chunk = missingIds.slice(i, i + chunkSize);
      let bulkSuccess = false;
      try {
        const res = await fetch("/api/pqc/cbom/bulk-reports", {
          method: "POST",
          headers: { "Content-Type": "application/json", "Accept": "application/json" },
          body: JSON.stringify({ ids: chunk })
        });
        if (res.ok) {
          const data = await parseJsonResponse(res, "Failed to parse bulk CBOM response");
          if (data && data.reports && typeof data.reports === "object") {
            for (const [k, rep] of Object.entries(data.reports)) {
              if (rep) cbomReportCache.set(Number(k), rep);
            }
            bulkSuccess = true;
          }
        }
      } catch (_) {}

      if (!bulkSuccess) {
        // Fallback: fetch sequentially in small concurrency batches of 4
        const concurrency = 4;
        for (let j = 0; j < chunk.length; j += concurrency) {
          const batch = chunk.slice(j, j + concurrency);
          await Promise.all(
            batch.map(async (idNum) => {
              if (cbomReportCache.has(idNum)) return;
              const res = await fetch(`/api/pqc/cbom/${idNum}`);
              const data = await parseJsonResponse(res, `Failed to load CBOM #${idNum} (HTTP ${res.status})`);
              if (res.ok && data && data.report) {
                cbomReportCache.set(idNum, data.report);
              }
            })
          );
        }
      }
    }
  }

  const results = [];
  for (const it of items) {
    const rep = cbomReportCache.get(Number(it.id));
    if (rep) results.push(rep);
  }
  return results;
}

function normalizeCbomComponentProps(comp) {
  const clonedComp = JSON.parse(JSON.stringify(comp));
  const algProps = clonedComp.cryptoProperties?.algorithmProperties;
  if (algProps) {
    if (clonedComp.name?.startsWith("Key Exchange:")) {
      const isPqcComp = algProps.primitive === "kem"
        || clonedComp.properties?.some(p => p.name === "pqc:supported" && p.value === "true");
      algProps.primitive = isPqcComp ? "kem" : "key-agree";
      if (!algProps.cryptoFunctions) {
        algProps.cryptoFunctions = isPqcComp ? ["keygen", "encapsulate", "decapsulate"] : ["keygen", "keyderive"];
      }
    } else if (clonedComp.name?.startsWith("Encryption:")) {
      if (!algProps.cryptoFunctions) {
        algProps.cryptoFunctions = ["encrypt", "decrypt"];
      }
    } else if (clonedComp.name?.startsWith("Certificate Signature:")) {
      if (!algProps.cryptoFunctions) {
        algProps.cryptoFunctions = ["sign", "verify"];
      }
    }
  }
  return clonedComp;
}

function normalizeSingleCbom(cbom) {
  if (!cbom || typeof cbom !== "object") return cbom;
  const copy = JSON.parse(JSON.stringify(cbom));
  if (Array.isArray(copy.components)) {
    copy.components = copy.components.map(normalizeCbomComponentProps);
  }
  return copy;
}

async function downloadCbom(id, hostname) {
  try {
    const idNum = Number(id);
    let report = cbomReportCache.get(idNum);
    if (!report) {
      const res = await fetch(`/api/pqc/cbom/${idNum}`);
      const data = await parseJsonResponse(res, `Failed to load CBOM #${idNum}`);
      if (!res.ok || !data.report) throw new Error(data.error || `Failed to load CBOM #${idNum}`);
      report = data.report;
      cbomReportCache.set(idNum, report);
    }
    triggerJsonDownload(normalizeSingleCbom(report.cbom), `cbom-${hostname}.json`);
  } catch (err) {
    alert("Download failed: " + err.message);
  }
}

async function downloadGroupCboms(rootDomain, groupItems) {
  try {
    const results = await fetchCbomReportsForItems(groupItems);
    if (results.length === 0) {
      throw new Error("No CBOM reports available to download.");
    }
    if (results.length === 1) {
      const rep = results[0];
      triggerJsonDownload(normalizeSingleCbom(rep.cbom), `cbom-${rep.hostname || rootDomain}.json`);
    } else {
      const combined = buildCombinedCycloneDxCbom(results);
      const dateStr = new Date().toISOString().slice(0, 10);
      triggerJsonDownload(combined, `cbom-${rootDomain}-${results.length}-endpoints-${dateStr}.json`);
    }
  } catch (err) {
    alert("Download failed: " + err.message);
  }
}

function buildCombinedCycloneDxCbom(reports) {
  const nowIso = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
  const rootRef = "pkg:generic/inventory/multi-endpoint@latest";
  const combined = {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: "urn:uuid:" + (crypto.randomUUID ? crypto.randomUUID() : "00000000-0000-4000-8000-" + String(Date.now()).padStart(12, "0").slice(-12)),
    version: 1,
    metadata: {
      timestamp: nowIso,
      tools: {
        components: [
          {
            type: "application",
            name: "CBOM Generator",
            version: "1.0.0"
          }
        ]
      },
      component: {
        type: "application",
        name: `Multi-Domain HTTPS Cryptographic Inventory (${reports.length} endpoints)`,
        "bom-ref": rootRef
      }
    },
    components: [],
    dependencies: [
      {
        ref: rootRef,
        dependsOn: []
      }
    ]
  };

  const seenRefs = new Set();
  for (const rep of reports) {
    const host = rep.hostname || "unknown";
    const cbom = rep.cbom || {};
    const epRef = cbom.metadata?.component?.["bom-ref"] || `pkg:generic/endpoint/${host}@latest`;

    if (!seenRefs.has(epRef)) {
      seenRefs.add(epRef);
      combined.components.push({
        type: "application",
        name: cbom.metadata?.component?.name || `HTTPS Endpoint: ${host}`,
        "bom-ref": epRef,
        properties: [
          { name: "endpoint:hostname", value: host },
          { name: "cbom:scan_depth", value: String(rep.scan_depth || "fast") },
          { name: "tls:version", value: String(rep.tls_version || "Unknown") },
          { name: "tls:cipher", value: String(rep.cipher || "Unknown") },
          { name: "pqc:supported", value: String(Boolean(rep.pqc?.pqc_supported)) },
          { name: "pqc:group", value: String(rep.pqc?.group_name || "Classical") },
          { name: "pqc:policy", value: String(rep.pqc?.policy || (rep.pqc?.pqc_supported ? "PQC Supported" : "Classical Only")) }
        ]
      });
      combined.dependencies[0].dependsOn.push(epRef);
    }

    const localRefs = new Set((cbom.components || []).map(c => c["bom-ref"]).filter(Boolean));
    const scopeInternalRef = (r) => (r && localRefs.has(r) ? `${r}#${host}` : r);

    const epDepends = [];
    for (const comp of (cbom.components || [])) {
      const scopedRef = `${comp["bom-ref"]}#${host}`;
      epDepends.push(scopedRef);
      if (!seenRefs.has(scopedRef)) {
        seenRefs.add(scopedRef);
        const clonedComp = JSON.parse(JSON.stringify(comp));
        clonedComp["bom-ref"] = scopedRef;
        // Rewrite internal CycloneDX 1.6 cross-references to match scoped bom-refs
        const cp = clonedComp.cryptoProperties;
        if (cp) {
          if (cp.certificateProperties) {
            if (cp.certificateProperties.signatureAlgorithmRef) {
              cp.certificateProperties.signatureAlgorithmRef = scopeInternalRef(cp.certificateProperties.signatureAlgorithmRef);
            }
            if (cp.certificateProperties.subjectPublicKeyRef) {
              cp.certificateProperties.subjectPublicKeyRef = scopeInternalRef(cp.certificateProperties.subjectPublicKeyRef);
            }
          }
          if (cp.relatedCryptoMaterialProperties && cp.relatedCryptoMaterialProperties.algorithmRef) {
            cp.relatedCryptoMaterialProperties.algorithmRef = scopeInternalRef(cp.relatedCryptoMaterialProperties.algorithmRef);
          }
          if (cp.protocolProperties && Array.isArray(cp.protocolProperties.cipherSuites)) {
            cp.protocolProperties.cipherSuites = cp.protocolProperties.cipherSuites.map(cs => ({
              ...cs,
              algorithms: Array.isArray(cs.algorithms) ? cs.algorithms.map(scopeInternalRef) : cs.algorithms
            }));
          }
        }
        // Enrich cryptoFunctions & primitive for older cached reports
        const algProps = clonedComp.cryptoProperties?.algorithmProperties;
        if (algProps) {
          if (clonedComp.name?.startsWith("Key Exchange:")) {
            const isPqcComp = clonedComp.properties?.some(p => p.name === "pqc:supported" && p.value === "true");
            algProps.primitive = isPqcComp ? "kem" : "key-agree";
            if (!algProps.cryptoFunctions) {
              algProps.cryptoFunctions = isPqcComp ? ["keygen", "encapsulate", "decapsulate"] : ["keygen", "keyderive"];
            }
          } else if (clonedComp.name?.startsWith("Encryption:")) {
            if (!algProps.cryptoFunctions) {
              algProps.cryptoFunctions = ["encrypt", "decrypt"];
            }
          } else if (clonedComp.name?.startsWith("Certificate Signature:")) {
            if (!algProps.cryptoFunctions) {
              algProps.cryptoFunctions = ["sign", "verify"];
            }
          }
        }
        combined.components.push(clonedComp);
      }
    }
    combined.dependencies.push({
      ref: epRef,
      dependsOn: epDepends
    });
  }

  return combined;
}

function formatPdfPolicyLabel(code) {
  if (code === "pq_only") {
    return {
      short: "PQ-only",
      sub: "Strict Pure ML-KEM Enforcement",
      cls: "pdf-badge-pq-only"
    };
  }
  if (code === "hybrid_only" || code === "pqc_only") {
    return {
      short: "Hybrid-only",
      sub: "Strict Hybrid PQC Enforcement",
      cls: "pdf-badge-enforced"
    };
  }
  if (code === "server_preference") {
    return {
      short: "Hybrid-preferred",
      sub: "Server Priority via HRR (Fallback OK)",
      cls: "pdf-badge-preferred"
    };
  }
  if (code === "client_preference") {
    return {
      short: "Client-driven",
      sub: "Follows Client Key Share Order",
      cls: "pdf-badge-client"
    };
  }
  return {
    short: "Classical Only",
    sub: "Legacy Key Exchange Only",
    cls: "pdf-badge-classical"
  };
}

function formatPdfNegotiationNote(rep, policyInfo, item) {
  if (!item || item.outcome === "running" || item.outcome === "queued") {
    return "Currently queued for TLS 1.3 & PQC assessment (In Scan Queue)";
  }
  const epPort = extractEndpointPort(item, rep);
  if (item.outcome !== "success" || !item.has_report || !rep) {
    return `Unable to establish TLS connection on port ${epPort} during assessment (Connection / Handshake Failed)`;
  }
  const groupName = rep.pqc?.group_name || (rep.pqc?.pqc_supported ? "ML-KEM" : "Classical");
  if (rep.pqc && rep.pqc.pqc_supported) {
    if (policyInfo.code === "pq_only") {
      return `PQ-only: Server strictly enforces pure Post-Quantum key exchange (${groupName}) and rejects both hybrid and classical-only handshakes.`;
    }
    if (policyInfo.code === "hybrid_only") {
      return `Hybrid-only: Server strictly enforces Hybrid PQC key exchange (${groupName}) and rejects classical-only handshakes.`;
    }
    if (policyInfo.code === "server_preference") {
      return `Hybrid-preferred: Server prioritizes ${groupName} via HelloRetryRequest (HRR) while allowing classical fallback for legacy clients.`;
    }
    return `Client-driven: Server supports ${groupName} but follows client order (negotiates classical if offered first by the client).`;
  }
  return "Does not support Post-Quantum key exchange (ML-KEM) — negotiates classical key exchange (ECDHE / RSA) only.";
}

async function generateAndPrintPqcPdfReport({ domainLabel, scopeSubtitle, items, triggerBtn }) {
  if (!items || items.length === 0) return;
  const printContainer = document.getElementById("pqc-domain-pdf-report");
  if (!printContainer) return;

  const origLabel = triggerBtn ? triggerBtn.textContent : "";
  if (triggerBtn) {
    triggerBtn.disabled = true;
    triggerBtn.textContent = "Generating Report...";
  }

  try {
    const validItems = items.filter(it => it.outcome === "success" && it.has_report);
    await fetchCbomReportsForItems(validItems);

    const totalEndpoints = items.length;
    let assessedCount = 0;
    let pqcReadyCount = 0;
    let pqOnlyCount = 0;
    let hybridOnlyCount = 0;
    let preferredCount = 0;
    let clientPrefCount = 0;
    let classicalCount = 0;
    let failedOrPendingCount = 0;

    let deprecatedTlsEndpoints = 0;
    let deepScannedCount = 0;
    let deepWeakEndpoints = 0;
    let deepDualCertCount = 0;
    const deepGroupsSet = new Set();

    const tlsCounts = new Map();
    const kexCounts = new Map();
    const cipherCounts = new Map();
    const nistCounts = new Map();
    const sigAlgSet = new Set();

    const sortedItems = [...items].sort((a, b) =>
      String(a.hostname || "").localeCompare(String(b.hostname || ""))
    );

    const rowModels = sortedItems.map((item, idx) => {
      const rep = getItemSummary(item);
      if (item.outcome === "success" && item.has_report && rep) {
        assessedCount++;
        const policyInfo = formatPqcPolicyInfo(rep.pqc);
        const isPqc = Boolean(rep.pqc && rep.pqc.pqc_supported);
        const groupName = rep.pqc?.group_name || (isPqc ? "ML-KEM" : "ECDHE / Classical");
        const tlsVer = rep.tls_version || "Unknown";
        const tlsVersionsList = getSupportedTlsVersions(rep);
        const hasDeprecated = tlsVersionsList.some(v => v === "1.0" || v === "1.1");
        if (hasDeprecated) deprecatedTlsEndpoints++;
        const cipher = rep.cipher || "Unknown";

        if (tlsVersionsList.length > 0) {
          tlsVersionsList.forEach(v => {
            const label = `TLSv${v}`;
            tlsCounts.set(label, (tlsCounts.get(label) || 0) + 1);
          });
        } else {
          tlsCounts.set(tlsVer, (tlsCounts.get(tlsVer) || 0) + 1);
        }
        kexCounts.set(groupName, (kexCounts.get(groupName) || 0) + 1);
        cipherCounts.set(cipher, (cipherCounts.get(cipher) || 0) + 1);

        const fullRep = cbomReportCache.get(Number(item.id));
        const qInfo = getEndpointNistQuantumInfo(rep, fullRep);
        const nistLabel = qInfo ? `Level ${qInfo.level}` : "Level 0";
        nistCounts.set(nistLabel, (nistCounts.get(nistLabel) || 0) + 1);
        if (fullRep && fullRep.cbom && Array.isArray(fullRep.cbom.components)) {
          fullRep.cbom.components.forEach(comp => {
            if (comp.name && comp.name.startsWith("Certificate Signature:")) {
              sigAlgSet.add(comp.name.replace("Certificate Signature:", "").trim());
            }
          });
        }

        if (isPqc) {
          pqcReadyCount++;
          if (policyInfo.code === "pq_only") pqOnlyCount++;
          else if (policyInfo.code === "hybrid_only") hybridOnlyCount++;
          else if (policyInfo.code === "server_preference") preferredCount++;
          else clientPrefCount++;
        } else {
          classicalCount++;
        }

        const da = (fullRep && fullRep.deep_audit) || rep.deep_audit || null;
        let deepNoteSuffix = "";
        if (da && typeof da === "object") {
          deepScannedCount++;
          if (da.weak_ciphers > 0) deepWeakEndpoints++;
          if (da.dual_cert) deepDualCertCount++;
          (da.supported_groups || []).forEach(g => {
            if (g && g.name) deepGroupsSet.add(g.name);
          });
          const grpNames = (da.supported_groups || []).map(g => g.name).filter(Boolean).join(", ");
          const deepParts = [];
          if (da.total_ciphers > 0) deepParts.push(`${da.total_ciphers} ciphers (${da.weak_ciphers || 0} weak)`);
          if (grpNames) deepParts.push(`Groups: ${grpNames}`);
          if (da.dual_cert) deepParts.push(`Dual-Cert (${(da.leaf_key_types || []).join("+")})`);
          else if (da.cert_count > 0) deepParts.push(`${da.cert_count} cert chain`);
          if (deepParts.length > 0) {
            deepNoteSuffix = ` [CBOM Audit: ${deepParts.join(" · ")}]`;
          }
        }

        return {
          index: idx + 1,
          hostname: item.hostname,
          port: extractEndpointPort(item, rep),
          tlsVer,
          tlsVersionsList,
          hasDeprecated,
          cipher,
          groupName,
          qInfo,
          isPqc,
          policyCode: policyInfo.code,
          pdfPolicy: formatPdfPolicyLabel(policyInfo.code),
          note: formatPdfNegotiationNote(rep, policyInfo, item)
            + (hasDeprecated ? " Warning: Deprecated TLS 1.0/1.1 is enabled (RFC 8996)." : "")
            + deepNoteSuffix,
          scannedAt: formatPqcDateTime(rep.timestamp || item.finished_at || item.requested_at)
        };
      } else {
        failedOrPendingCount++;
        const isQueued = item.outcome === "running" || item.outcome === "queued";
        const epPort = extractEndpointPort(item, null);
        return {
          index: idx + 1,
          hostname: item.hostname,
          port: epPort,
          tlsVer: isQueued ? "In Queue" : "Unreachable",
          tlsVersionsList: [],
          hasDeprecated: false,
          cipher: "—",
          groupName: "—",
          qInfo: null,
          isPqc: false,
          policyCode: "failed",
          pdfPolicy: {
            short: isQueued ? "In Queue" : "Failed / Unreachable",
            sub: isQueued ? "Pending Assessment" : `Port ${epPort} Connection Failed`,
            cls: "pdf-badge-failed"
          },
          note: formatPdfNegotiationNote(null, null, item),
          scannedAt: formatPqcDateTime(item.finished_at || item.requested_at)
        };
      }
    });

    const pqcReadyPct = assessedCount > 0 ? ((pqcReadyCount / assessedCount) * 100).toFixed(1) : "0.0";
    const strongPqcCount = pqOnlyCount + hybridOnlyCount + preferredCount;

    let verdictTitle = "";
    let verdictToneClass = "";
    let verdictDesc = "";

    if (assessedCount === 0) {
      verdictTitle = "No Reachable HTTPS Endpoints Assessed";
      verdictToneClass = "verdict-warn";
      verdictDesc = "None of the selected endpoints completed a TLS handshake during this assessment. Please verify network reachability, target ports, DNS resolution, or firewall rules.";
    } else if (pqcReadyCount === assessedCount && strongPqcCount === assessedCount) {
      verdictTitle = "Full Post-Quantum Readiness — PQ-only / Hybrid-only / Hybrid-preferred";
      verdictToneClass = "verdict-good";
      verdictDesc = `All assessed endpoints (${pqcReadyCount}/${assessedCount}, ${pqcReadyPct}%) support Post-Quantum Cryptography key exchange (ML-KEM) under PQ-only, Hybrid-only, or Hybrid-preferred policies, providing strong protection against Harvest Now, Decrypt Later (HNDL) threats.`;
    } else if (pqcReadyCount === assessedCount) {
      verdictTitle = "PQC Supported Across All Endpoints — Hybrid-preferred Recommended";
      verdictToneClass = "verdict-info";
      verdictDesc = `All ${pqcReadyCount}/${assessedCount} assessed endpoints (${pqcReadyPct}%) support PQC key exchange (ML-KEM). However, ${clientPrefCount} endpoint(s) operate in Client-driven mode; upgrading to Hybrid-preferred is recommended so the server actively prioritizes ML-KEM via HelloRetryRequest.`;
    } else if (pqcReadyCount > 0) {
      verdictTitle = `Partial Post-Quantum Readiness (${pqcReadyCount} of ${assessedCount} Endpoints · ${pqcReadyPct}%)`;
      verdictToneClass = "verdict-warn";
      verdictDesc = `${pqcReadyCount} endpoint(s) support PQC Hybrid key exchange (ML-KEM), while ${classicalCount} endpoint(s) still rely exclusively on classical key exchange (ECDHE/RSA) and remain exposed to Harvest Now, Decrypt Later (HNDL) interception risks.`;
    } else {
      verdictTitle = "Classical Cryptography Only — Not PQC Ready";
      verdictToneClass = "verdict-bad";
      verdictDesc = `Across ${assessedCount} reachable endpoint(s), none negotiated Post-Quantum key exchange (ML-KEM) over TLS 1.3. All sessions rely on classical key exchange (ECDHE/RSA), leaving encrypted traffic vulnerable to Harvest Now, Decrypt Later (HNDL) attacks.`;
    }

    const formatMapSummary = (m, fallback = "N/A") => {
      if (!m || m.size === 0) return fallback;
      return Array.from(m.entries())
        .sort((a, b) => b[1] - a[1])
        .map(([k, v]) => `${escapePqcHtml(k)} (${v})`)
        .join(" · ");
    };

    const sigSummary = sigAlgSet.size > 0
      ? Array.from(sigAlgSet).map(s => escapePqcHtml(s)).join(" · ")
      : "RSA / ECDSA (per server X.509 certificate)";

    const nowStr = formatPqcDateTime(new Date().toISOString());
    const dateFileStr = new Date().toISOString().slice(0, 10);

    const pctOfAssessed = (n) => assessedCount > 0 ? `${((n / assessedCount) * 100).toFixed(1)}%` : "0.0%";

    const tableRowsHtml = rowModels.map(r => `
      <tr>
        <td style="text-align:center; font-weight:600; color:#475569;">${r.index}</td>
        <td>
          <div style="font-weight:700; color:#0f172a; font-family:var(--font-mono); font-size:9pt;">${escapePqcHtml(r.hostname)}</div>
          <div style="font-size:7.5pt; color:#64748b;">HTTPS Port ${escapePqcHtml(String(r.port))} · Assessed ${escapePqcHtml(r.scannedAt)}</div>
        </td>
        <td>
          <div>${r.tlsVersionsList && r.tlsVersionsList.length > 0
            ? r.tlsVersionsList.map(v => `<span class="pdf-tls-chip${(v === "1.0" || v === "1.1") ? " deprecated" : ""}">TLS ${escapePqcHtml(v)}${(v === "1.0" || v === "1.1") ? " ⚠" : ""}</span>`).join("")
            : `<span style="font-weight:600; color:#0f172a;">${escapePqcHtml(r.tlsVer)}</span>`}</div>
          <div style="font-family:var(--font-mono); font-size:7.5pt; color:#475569; word-break:break-all; margin-top:2px;">${escapePqcHtml(r.cipher)}</div>
        </td>
        <td>
          <span class="pdf-mono-pill ${r.isPqc ? "pqc" : "classic"}">${escapePqcHtml(r.groupName)}</span>
        </td>
        <td>
          <span class="pdf-policy-badge ${r.pdfPolicy.cls}">${escapePqcHtml(r.pdfPolicy.short)}</span>
          <div style="font-size:7.5pt; color:#475569; margin-top:2px;">${escapePqcHtml(r.pdfPolicy.sub)}</div>
        </td>
        <td style="font-size:8pt; color:#334155; line-height:1.4;">
          ${escapePqcHtml(r.note)}
        </td>
      </tr>
    `).join("");

    printContainer.innerHTML = `
      <div class="pdf-report-sheet">
        <!-- HEADER BANNER -->
        <header class="pdf-header">
          <div class="pdf-header-top">
            <div class="pdf-kicker">POST-QUANTUM CRYPTOGRAPHY (PQC) &amp; CYCLONEDX v1.6 CBOM REPORT</div>
            <div class="pdf-doc-meta">Generated: ${escapePqcHtml(nowStr)}</div>
          </div>
          <h1 class="pdf-title">Post-Quantum Cryptography (PQC) Readiness &amp; Cryptographic Bill of Materials (CBOM) Assessment Report</h1>
          <div class="pdf-target-bar">
            <div>
              <span class="pdf-target-label">Target Domain Scope:</span>
              <strong class="pdf-target-domain">${escapePqcHtml(domainLabel)}</strong>
              ${scopeSubtitle ? `<span class="pdf-target-sub">(${escapePqcHtml(scopeSubtitle)})</span>` : ""}
            </div>
            <div class="pdf-standard-tag">Standards: NIST FIPS 203 (ML-KEM) · OWASP CycloneDX v1.6 CBOM · NCSA PQC Guidelines</div>
          </div>
        </header>

        <!-- EXECUTIVE VERDICT -->
        <section class="pdf-verdict-box ${verdictToneClass}">
          <div class="pdf-verdict-kicker">EXECUTIVE SUMMARY &amp; OVERALL READINESS VERDICT</div>
          <div class="pdf-verdict-headline">${escapePqcHtml(verdictTitle)}</div>
          <p class="pdf-verdict-desc">${escapePqcHtml(verdictDesc)}</p>
        </section>

        <!-- KEY METRICS -->
        <section class="pdf-metrics-grid">
          <div class="pdf-metric-card">
            <span class="pdf-metric-label">Total Endpoints</span>
            <strong class="pdf-metric-val">${totalEndpoints}</strong>
            <span class="pdf-metric-sub">${assessedCount} assessed${failedOrPendingCount > 0 ? ` · ${failedOrPendingCount} unreachable/queued` : ""}</span>
          </div>
          <div class="pdf-metric-card highlight-green">
            <span class="pdf-metric-label">PQC Hybrid Ready (ML-KEM)</span>
            <strong class="pdf-metric-val">${pqcReadyCount} <small>/ ${assessedCount}</small></strong>
            <span class="pdf-metric-sub">${pqcReadyPct}% of reachable endpoints</span>
          </div>
          <div class="pdf-metric-card highlight-blue">
            <span class="pdf-metric-label">Server-Enforced / Preferred</span>
            <strong class="pdf-metric-val">${strongPqcCount}</strong>
            <span class="pdf-metric-sub">${pqOnlyCount} PQ-only · ${hybridOnlyCount} Hybrid-only · ${preferredCount} Hybrid-preferred</span>
          </div>
          <div class="pdf-metric-card highlight-amber">
            <span class="pdf-metric-label">Client-driven</span>
            <strong class="pdf-metric-val">${clientPrefCount}</strong>
            <span class="pdf-metric-sub">Negotiates PQC when offered first by client</span>
          </div>
          <div class="pdf-metric-card highlight-neutral">
            <span class="pdf-metric-label">Classical Only (No PQC)</span>
            <strong class="pdf-metric-val">${classicalCount}</strong>
            <span class="pdf-metric-sub">Exposed to HNDL risk (${pctOfAssessed(classicalCount)})</span>
          </div>
        </section>

        <!-- SECTION 1: POLICY BREAKDOWN & CBOM CRYPTO PROFILE -->
        <section class="pdf-section">
          <h2 class="pdf-section-title">Section 1: Server PQC Policy Breakdown &amp; CycloneDX v1.6 CBOM Cryptographic Profile</h2>
          <div class="pdf-two-col">
            <div class="pdf-card-box">
              <h3>1.1 Server PQC Policy Distribution</h3>
              <table class="pdf-mini-table">
                <thead>
                  <tr>
                    <th>Policy Level</th>
                    <th style="text-align:right;">Endpoints</th>
                    <th style="text-align:right;">Share</th>
                    <th>Technical Meaning</th>
                  </tr>
                </thead>
                <tbody>
                  <tr>
                    <td><strong>PQ-only</strong></td>
                    <td style="text-align:right; font-weight:700;">${pqOnlyCount}</td>
                    <td style="text-align:right;">${pctOfAssessed(pqOnlyCount)}</td>
                    <td>Strictly enforces pure ML-KEM; rejects both hybrid and classical</td>
                  </tr>
                  <tr>
                    <td><strong>Hybrid-only</strong></td>
                    <td style="text-align:right; font-weight:700;">${hybridOnlyCount}</td>
                    <td style="text-align:right;">${pctOfAssessed(hybridOnlyCount)}</td>
                    <td>Strictly enforces Hybrid PQC (ML-KEM + ECC); rejects classical</td>
                  </tr>
                  <tr>
                    <td><strong>Hybrid-preferred</strong></td>
                    <td style="text-align:right; font-weight:700;">${preferredCount}</td>
                    <td style="text-align:right;">${pctOfAssessed(preferredCount)}</td>
                    <td>Server prioritizes Hybrid PQC via HelloRetryRequest while keeping legacy fallback</td>
                  </tr>
                  <tr>
                    <td><strong>Client-driven</strong></td>
                    <td style="text-align:right; font-weight:700;">${clientPrefCount}</td>
                    <td style="text-align:right;">${pctOfAssessed(clientPrefCount)}</td>
                    <td>Supports PQC/Hybrid but follows client key share ordering</td>
                  </tr>
                  <tr>
                    <td><strong>Classical Only</strong></td>
                    <td style="text-align:right; font-weight:700;">${classicalCount}</td>
                    <td style="text-align:right;">${pctOfAssessed(classicalCount)}</td>
                    <td>Legacy ECDHE/RSA only; vulnerable to Harvest Now, Decrypt Later</td>
                  </tr>
                </tbody>
              </table>
            </div>

            <div class="pdf-card-box">
              <h3>1.2 CycloneDX v1.6 CBOM Cryptographic Profile</h3>
              <div class="pdf-kv-list">
                <div class="pdf-kv-row">
                  <span>Supported TLS Versions (1.0–1.3):</span>
                  <strong>${formatMapSummary(tlsCounts)}</strong>
                </div>
                <div class="pdf-kv-row">
                  <span>Deprecated TLS (1.0 / 1.1) Exposure:</span>
                  <strong style="color:${deprecatedTlsEndpoints > 0 ? "#b91c1c" : "#15803d"};">${deprecatedTlsEndpoints > 0 ? `${deprecatedTlsEndpoints} endpoint(s) accept deprecated TLS 1.0/1.1 — disable per RFC 8996` : "None — All assessed endpoints enforce TLS 1.2+"}</strong>
                </div>
                <div class="pdf-kv-row">
                  <span>Key Exchange / KEM Groups:</span>
                  <strong>${formatMapSummary(kexCounts)}</strong>
                </div>
                <div class="pdf-kv-row">
                  <span>NIST Quantum Security Levels (KEX):</span>
                  <strong>${formatMapSummary(nistCounts)}</strong>
                </div>
                <div class="pdf-kv-row">
                  <span>Negotiated Cipher Suites:</span>
                  <strong>${formatMapSummary(cipherCounts)}</strong>
                </div>
                <div class="pdf-kv-row">
                  <span>Certificate Signature Algorithms:</span>
                  <strong>${sigSummary}</strong>
                </div>
                ${deepScannedCount > 0 ? `
                <div class="pdf-kv-row">
                  <span>Full CBOM Cryptographic Audit (${deepScannedCount} endpoint${deepScannedCount > 1 ? "s" : ""}):</span>
                  <strong>${deepWeakEndpoints > 0 ? `<span style="color:#b91c1c;">${deepWeakEndpoints} endpoint(s) accept weak ciphers</span>` : `<span style="color:#15803d;">0 weak ciphers detected</span>`} · ${deepDualCertCount} Dual-Cert (ECDSA+RSA)${deepGroupsSet.size > 0 ? ` · Groups: ${escapePqcHtml(Array.from(deepGroupsSet).join(", "))}` : ""}</strong>
                </div>` : ""}
                <div class="pdf-kv-row">
                  <span>Harvest Now, Decrypt Later (HNDL) Exposure:</span>
                  <strong>${classicalCount > 0 ? `${classicalCount} endpoint(s) use classical key exchange — upgrade to TLS 1.3 Hybrid ML-KEM recommended` : "Low — All assessed endpoints support PQC Hybrid key exchange (ML-KEM)"}</strong>
                </div>
              </div>
            </div>
          </div>
        </section>

        <!-- SECTION 2: DETAILED SUBDOMAIN INVENTORY TABLE -->
        <section class="pdf-section">
          <h2 class="pdf-section-title">Section 2: Detailed Subdomain &amp; Endpoint Assessment Inventory (${totalEndpoints} ${totalEndpoints === 1 ? "Endpoint" : "Endpoints"})</h2>
          <table class="pdf-inventory-table">
            <thead>
              <tr>
                <th style="width:32px; text-align:center;">#</th>
                <th style="width:24%;">Subdomain / Endpoint</th>
                <th style="width:20%;">TLS &amp; Cipher Suite</th>
                <th style="width:14%;">Key Exchange</th>
                <th style="width:16%;">Server PQC Policy</th>
                <th>Technical Assessment Details</th>
              </tr>
            </thead>
            <tbody>
              ${tableRowsHtml}
            </tbody>
          </table>
        </section>

        <!-- SECTION 3: TECHNICAL RECOMMENDATIONS & NCSA ROADMAP -->
        <section class="pdf-section pdf-keep-together">
          <h2 class="pdf-section-title">Section 3: Technical Recommendations &amp; Post-Quantum Migration Roadmap</h2>
          <div class="pdf-two-col">
            <div class="pdf-card-box">
              <h3>3.1 TLS 1.3 PQC Hybrid Configuration (NIST FIPS 203 ML-KEM)</h3>
              <ul class="pdf-rec-list">
                <li><strong>1. Enable TLS 1.3 &amp; Hybrid Key Exchange:</strong> Configure web servers, reverse proxies, load balancers, or ADCs/WAFs (e.g., F5 BIG-IP / Distributed Cloud, NGINX, OpenSSL 3.2+ with <code>oqs-provider</code>, or BoringSSL/AWS-LC) to support <code>X25519MLKEM768</code> and <code>SecP256r1MLKEM768</code> (NIST FIPS 203) alongside classical groups for backward compatibility.</li>
                <li><strong>2. Enable Hybrid-preferred:</strong> For endpoints currently operating in <em>Client-driven</em> mode, enable <code>ServerPreference</code> so the server actively selects <code>X25519MLKEM768</code> via <code>HelloRetryRequest</code> whenever a client advertises PQC support while preserving classical fallback for legacy clients.</li>
                <li><strong>3. Reference Configuration (NGINX / OpenSSL 3.2+):</strong>
                  <pre class="pdf-code-block">ssl_protocols TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:SecP256r1MLKEM768:X25519:prime256v1;
ssl_conf_command Options ServerPreference;</pre>
                </li>
              </ul>
            </div>

            <div class="pdf-card-box">
              <h3>3.2 Organizational Post-Quantum Readiness Roadmap</h3>
              <ul class="pdf-rec-list">
                <li><strong>Maintain a Cryptographic Bill of Materials (CBOM):</strong> Continuously inventory external-facing endpoints using OWASP CycloneDX v1.6 CBOM to track legacy RSA/ECDHE dependencies across all domains and subdomains.</li>
                <li><strong>Mitigate Harvest Now, Decrypt Later (HNDL) Risks:</strong> Prioritize PQC hybrid migration (<code>X25519MLKEM768</code>) for authentication portals, APIs, VPN gateways, and systems handling sensitive or long-lived confidential data.</li>
                <li><strong>PQC-Ready Procurement &amp; Architecture:</strong> Require NIST PQC standards compliance (FIPS 203 ML-KEM for key establishment and FIPS 204 ML-DSA for digital signatures) across all network security appliances and cloud edge services.</li>
                <li><strong>Continuous Verification:</strong> Re-assess endpoints after configuration changes to verify that PQC Hybrid key exchange and Server Preference remain active across all production subdomains.</li>
              </ul>
            </div>
          </div>
          <div class="pdf-footer-note">
            Note: This report was generated via non-intrusive TLS 1.3 / PQC handshake inspection on the configured target TCP port(s) (Safe Mode · Read-Only) in accordance with the OWASP CycloneDX v1.6 Cryptographic Bill of Materials (CBOM) specification.
          </div>
        </section>
      </div>
    `;

    printContainer.hidden = false;
    const originalTitle = document.title;
    const safeDomain = String(domainLabel || "domain").replace(/[^a-zA-Z0-9._-]+/g, "-");
    document.title = `PQC-CBOM-Report-${safeDomain}-${dateFileStr}`;
    document.body.classList.add("printing-pqc-domain");

    setTimeout(() => {
      window.print();
      setTimeout(() => {
        document.body.classList.remove("printing-pqc-domain");
        document.title = originalTitle;
        printContainer.hidden = true;
      }, 800);
    }, 120);
  } catch (err) {
    alert("Failed to generate PDF report: " + (err.message || err));
  } finally {
    if (triggerBtn) {
      triggerBtn.disabled = false;
      triggerBtn.textContent = origLabel;
    }
  }
}

async function downloadDomainGroupPdfReport(rootDomain, groupItems, triggerBtn) {
  await generateAndPrintPqcPdfReport({
    domainLabel: rootDomain,
    scopeSubtitle: `All ${groupItems.length} assessed ${groupItems.length === 1 ? "subdomain" : "subdomains"} under ${rootDomain}`,
    items: groupItems,
    triggerBtn
  });
}

async function downloadEndpointPdfReport(item, triggerBtn) {
  const rootDom = getRootDomain(item.hostname);
  await generateAndPrintPqcPdfReport({
    domainLabel: item.hostname,
    scopeSubtitle: `Endpoint under root domain ${rootDom}`,
    items: [item],
    triggerBtn
  });
}

async function downloadSelectedPdfReport(triggerBtn) {
  const selectedItems = allHistoryItems.filter(it => selectedItemIds.has(Number(it.id)));
  if (selectedItems.length === 0) return;
  const rootDomains = Array.from(new Set(selectedItems.map(it => getRootDomain(it.hostname))));
  const domainLabel = rootDomains.length === 1
    ? rootDomains[0]
    : `Multi-Domain (${rootDomains.length} Domains)`;
  const scopeSubtitle = rootDomains.length === 1
    ? `${selectedItems.length} selected ${selectedItems.length === 1 ? "endpoint" : "endpoints"} under ${rootDomains[0]}`
    : `Includes ${rootDomains.join(", ")} (${selectedItems.length} ${selectedItems.length === 1 ? "endpoint" : "endpoints"})`;
  await generateAndPrintPqcPdfReport({
    domainLabel,
    scopeSubtitle,
    items: selectedItems,
    triggerBtn
  });
}

async function downloadSelectedCboms() {
  const selectedValidItems = allHistoryItems.filter(
    it => selectedItemIds.has(Number(it.id)) && it.outcome === "success" && it.has_report
  );
  if (selectedValidItems.length === 0) return;

  const dlBtn = document.getElementById("history-download-selected");
  const origText = dlBtn ? dlBtn.textContent : "⬇ Download Selected CBOM";
  if (dlBtn) {
    dlBtn.disabled = true;
    dlBtn.textContent = "Preparing CBOM...";
  }

  try {
    const results = await fetchCbomReportsForItems(selectedValidItems);
    if (results.length === 0) {
      throw new Error("No CBOM reports available for the selected endpoints.");
    }

    if (results.length === 1) {
      const rep = results[0];
      triggerJsonDownload(normalizeSingleCbom(rep.cbom), `cbom-${rep.hostname || "endpoint"}.json`);
    } else {
      const combined = buildCombinedCycloneDxCbom(results);
      const dateStr = new Date().toISOString().slice(0, 10);
      triggerJsonDownload(combined, `cbom-bundle-${results.length}-domains-${dateStr}.json`);
    }
  } catch (err) {
    alert("Download failed: " + err.message);
  } finally {
    if (dlBtn) {
      dlBtn.textContent = origText;
      updateDeleteSelectedState();
    }
  }
}

function updateDeleteSelectedState() {
  const filtered = allHistoryItems.filter(itemMatchesFilter);
  const filteredIds = filtered.map(it => Number(it.id));
  const selectedInFiltered = filteredIds.filter(id => selectedItemIds.has(id));

  const totalSelectedItems = allHistoryItems.filter(it => selectedItemIds.has(Number(it.id)));
  const selectedWithReport = totalSelectedItems.filter(it => it.outcome === "success" && it.has_report);

  const selectAll = document.getElementById("history-select-all");
  const delBtn = document.getElementById("history-delete-selected");
  const dlBtn = document.getElementById("history-download-selected");
  const pdfSelectedBtn = document.getElementById("history-download-pdf-selected");
  const dock = document.getElementById("floating-dock");
  const dockCount = document.getElementById("dock-count-text");
  const dockPdfBtn = document.getElementById("dock-pdf-btn");
  const historyPanel = document.getElementById("history-card");
  const isHistoryVisible = historyPanel && !historyPanel.hidden;

  if (selectAll) {
    selectAll.checked = filteredIds.length > 0 && selectedInFiltered.length === filteredIds.length;
    selectAll.indeterminate = selectedInFiltered.length > 0 && selectedInFiltered.length < filteredIds.length;
  }

  if (delBtn) {
    delBtn.disabled = totalSelectedItems.length === 0;
  }

  if (pdfSelectedBtn) {
    pdfSelectedBtn.disabled = totalSelectedItems.length === 0;
    pdfSelectedBtn.textContent = totalSelectedItems.length > 0
      ? `📄 Download Selected Report (${totalSelectedItems.length})`
      : "📄 Download Selected Report";
  }

  if (dockPdfBtn) {
    dockPdfBtn.disabled = totalSelectedItems.length === 0;
    dockPdfBtn.textContent = totalSelectedItems.length > 0
      ? `📄 Download Selected Report (${totalSelectedItems.length})`
      : "📄 Download Selected Report";
  }

  if (dlBtn) {
    dlBtn.disabled = selectedWithReport.length === 0;
    dlBtn.textContent = selectedWithReport.length > 0
      ? `⬇ Download Selected CBOM (${selectedWithReport.length})`
      : "⬇ Download Selected CBOM";
  }

  if (dock && dockCount) {
    if (totalSelectedItems.length > 0 && isHistoryVisible) {
      dock.classList.add("visible");
      dockCount.textContent = `${totalSelectedItems.length} ${totalSelectedItems.length === 1 ? "endpoint" : "endpoints"} selected`;
    } else {
      dock.classList.remove("visible");
    }
  }
}

function setPolicyFilter(filterValue) {
  activePolicyFilter = filterValue;
  document.querySelectorAll(".filter-pill[data-filter]").forEach(btn => {
    btn.classList.toggle("active", btn.dataset.filter === filterValue);
  });
  document.querySelectorAll(".sidebar-filter[data-filter]").forEach(btn => {
    btn.classList.toggle("active", btn.dataset.filter === filterValue);
  });
  if (window.navigateToPanel) {
    window.navigateToPanel("history");
  }
  renderFilteredInventoryTable();
}

async function submitDirectFqdnScan(rawText, { inputEl, portsText = "443", buttonEl, messageEl }) {
  const built = buildScanTargetList(rawText, portsText);
  if (built.error) {
    if (messageEl) {
      messageEl.textContent = built.error;
      messageEl.className = "recon-warning";
    }
    return;
  }
  const fqdns = built.targets;
  if (fqdns.length === 0) {
    if (messageEl) {
      messageEl.textContent = "Please enter at least one valid FQDN or IP address (e.g., www.example.go.th or 10.1.10.105:8443).";
      messageEl.className = "recon-warning";
    }
    return;
  }

  const origLabel = buttonEl ? buttonEl.textContent : "";
  if (buttonEl) {
    buttonEl.disabled = true;
    buttonEl.textContent = fqdns.length === 1
      ? `Generating CBOM for ${fqdns[0]}...`
      : `Queueing ${fqdns.length} targets...`;
  }
  if (messageEl) {
    messageEl.className = "";
    messageEl.textContent = fqdns.length === 1
      ? `Running full TLS & PQC CBOM audit (all ciphers, Named Groups & cert chains) for ${fqdns[0]}...`
      : `Submitting ${fqdns.length} targets to the Asset Inventory CBOM queue...`;
  }

  expandRootDomainsForUris(fqdns);
  const uris = fqdns.map(h => `https://${h}`);

  try {
    if (fqdns.length === 1) {
      const res = await fetch("/api/pqc/cbom", {
        method: "POST",
        headers: { "Content-Type": "application/json", "Accept": "application/json" },
        body: JSON.stringify({ uri: uris[0] })
      });
      if (res.status === 429) {
        // Fallback to background batch queue if synchronous slot is busy
        const bRes = await fetch("/api/pqc/cbom/batch", {
          method: "POST",
          headers: { "Content-Type": "application/json", "Accept": "application/json" },
          body: JSON.stringify({ uris })
        });
        const bData = await bRes.json().catch(() => ({}));
        if (!bRes.ok) throw new Error(bData.error || `HTTP ${bRes.status}`);
      } else {
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
        if (data && data.cbom_id) {
          cbomReportCache.set(Number(data.cbom_id), data);
        }
      }
    } else {
      const bRes = await fetch("/api/pqc/cbom/batch", {
        method: "POST",
        headers: { "Content-Type": "application/json", "Accept": "application/json" },
        body: JSON.stringify({ uris })
      });
      const bData = await bRes.json().catch(() => ({}));
      if (!bRes.ok) throw new Error(bData.error || `HTTP ${bRes.status}`);
    }

    if (inputEl) inputEl.value = "";
    if (messageEl) messageEl.textContent = "";
    if (window.navigateToPanel) {
      window.navigateToPanel("history");
    }
    await loadCbomHistory();
  } catch (err) {
    if (messageEl) {
      messageEl.textContent = err.message || "Failed to scan FQDN.";
      messageEl.className = "recon-warning";
    } else {
      alert("Scan error: " + (err.message || "Failed to scan FQDN"));
    }
  } finally {
    if (buttonEl) {
      buttonEl.disabled = false;
      buttonEl.textContent = origLabel;
    }
  }
}

document.addEventListener("DOMContentLoaded", () => {
  if (window.WSSI18n) window.WSSI18n.apply("en", false);

  const form = document.getElementById("cbom-form");
  if (form) form.addEventListener("submit", generateCbom);

  // Mode switcher inside Generate CBOM (Direct FQDN / IP | XC Recon)
  const scanModeTabs = document.querySelectorAll(".scan-mode-tab[data-scan-mode]");
  const scanSubviews = document.querySelectorAll(".scan-subview[data-scan-subview]");
  function setScanMode(mode) {
    const targetMode = mode === "recon" ? "recon" : "direct";
    scanModeTabs.forEach(tab => {
      const on = tab.dataset.scanMode === targetMode;
      tab.classList.toggle("active", on);
      tab.setAttribute("aria-selected", on ? "true" : "false");
    });
    scanSubviews.forEach(sv => {
      sv.hidden = sv.dataset.scanSubview !== targetMode;
    });
    try {
      sessionStorage.setItem("pqc_scan_submode", targetMode);
    } catch (_) {}
  }
  scanModeTabs.forEach(tab => {
    tab.addEventListener("click", () => setScanMode(tab.dataset.scanMode));
  });
  try {
    const savedSub = sessionStorage.getItem("pqc_scan_submode");
    if (savedSub === "recon") setScanMode("recon");
  } catch (_) {}

  const directFqdnForm = document.getElementById("direct-fqdn-form");
  if (directFqdnForm) {
    directFqdnForm.addEventListener("submit", (e) => {
      e.preventDefault();
      const inputEl = document.getElementById("direct-fqdn-input");
      const portsEl = document.getElementById("direct-fqdn-ports");
      const buttonEl = document.getElementById("direct-fqdn-submit");
      const messageEl = document.getElementById("direct-fqdn-message");
      submitDirectFqdnScan(inputEl ? inputEl.value : "", {
        inputEl,
        portsText: portsEl ? portsEl.value : "443",
        buttonEl,
        messageEl
      });
    });
  }

  const quickScanForm = document.getElementById("inventory-quick-scan-form");
  if (quickScanForm) {
    quickScanForm.addEventListener("submit", (e) => {
      e.preventDefault();
      const inputEl = document.getElementById("inventory-quick-fqdn");
      const buttonEl = document.getElementById("inventory-quick-submit");
      const messageEl = document.getElementById("history-error");
      if (messageEl) messageEl.classList.add("hidden");
      submitDirectFqdnScan(inputEl ? inputEl.value : "", {
        inputEl,
        buttonEl,
        messageEl: {
          set textContent(v) {
            if (!messageEl) return;
            messageEl.textContent = v || "";
            messageEl.classList.toggle("hidden", !v);
          },
          set className(_) {}
        }
      });
    });
  }

  const refreshBtn = document.getElementById("history-refresh");
  if (refreshBtn) refreshBtn.addEventListener("click", loadCbomHistory);

  const searchInput = document.getElementById("history-search-input");
  if (searchInput) {
    searchInput.addEventListener("input", (e) => {
      historySearchQuery = e.target.value.trim();
      renderFilteredInventoryTable();
    });
  }

  document.querySelectorAll(".filter-pill[data-filter]").forEach(pill => {
    pill.addEventListener("click", () => setPolicyFilter(pill.dataset.filter));
  });

  document.querySelectorAll(".sidebar-filter[data-filter]").forEach(btn => {
    btn.addEventListener("click", () => setPolicyFilter(btn.dataset.filter));
  });

  const selectAll = document.getElementById("history-select-all");
  const delSelectedBtn = document.getElementById("history-delete-selected");
  const dlSelectedBtn = document.getElementById("history-download-selected");
  const pdfSelectedBtn = document.getElementById("history-download-pdf-selected");
  const dockDlBtn = document.getElementById("dock-download-btn");
  const dockPdfBtn = document.getElementById("dock-pdf-btn");
  const dockClearBtn = document.getElementById("dock-clear-btn");

  if (selectAll) {
    selectAll.addEventListener("change", (e) => {
      const filtered = allHistoryItems.filter(itemMatchesFilter);
      filtered.forEach(it => {
        const idNum = Number(it.id);
        if (e.target.checked) selectedItemIds.add(idNum);
        else selectedItemIds.delete(idNum);
      });
      renderFilteredInventoryTable();
    });
  }

  if (dlSelectedBtn) {
    dlSelectedBtn.addEventListener("click", downloadSelectedCboms);
  }
  if (pdfSelectedBtn) {
    pdfSelectedBtn.addEventListener("click", () => downloadSelectedPdfReport(pdfSelectedBtn));
  }
  if (dockDlBtn) {
    dockDlBtn.addEventListener("click", downloadSelectedCboms);
  }
  if (dockPdfBtn) {
    dockPdfBtn.addEventListener("click", () => downloadSelectedPdfReport(dockPdfBtn));
  }
  if (dockClearBtn) {
    dockClearBtn.addEventListener("click", () => {
      selectedItemIds.clear();
      renderFilteredInventoryTable();
    });
  }

  if (delSelectedBtn) {
    delSelectedBtn.addEventListener("click", async () => {
      const toDelete = allHistoryItems.filter(it => selectedItemIds.has(Number(it.id)));
      if (toDelete.length === 0) return;
      if (!confirm(`Are you sure you want to delete ${toDelete.length} selected endpoints?`)) return;

      delSelectedBtn.disabled = true;
      let errCount = 0;
      for (const it of toDelete) {
        try {
          await fetch(`/api/pqc/cbom/${it.id}`, { method: "DELETE" });
          cbomReportCache.delete(Number(it.id));
          selectedItemIds.delete(Number(it.id));
        } catch (_) {
          errCount++;
        }
      }

      if (errCount > 0) alert(`Failed to delete ${errCount} items.`);
      loadCbomHistory();
    });
  }

  document.addEventListener("wss:navchange", () => {
    updateDeleteSelectedState();
  });

  // Wait for SSO check to finish
  setTimeout(loadCbomHistory, 600);
});
