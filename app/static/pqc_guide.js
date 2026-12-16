/* ==========================================================================
   How It Works — Flowscape-Inspired Interactive Presentation Engine
   4 Scenarios:
     1. workflow  — End-to-End PQC & CBOM Workflow (5-step walkthrough)
     2. probing   — 3-Level PQC Policy Probing (live target simulator)
     3. discovery — Subdomain Discovery (Built-in Fast Recon vs XC Recon BYOK)
     4. nist      — NIST Quantum Security Levels (CycloneDX v1.6 nistQuantumSecurityLevel)
   ========================================================================== */
(function () {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";

  const COLORS = {
    blue: "#0071E3",
    green: "#16A34A",
    yellow: "#CA8A04",
    orange: "#EA580C",
    amber: "#D97706",
    red: "#E4002B",
    purple: "#7C3AED",
    teal: "#0D9488",
    slate: "#64748B"
  };

  /* ------------------------------------------------------------------------
     Scenario Data & Storytelling Definitions (English Only)
     ------------------------------------------------------------------------ */
  const WORKFLOW_STEPS = [
    {
      id: "input",
      shortLabel: "1. Input & Discovery",
      kicker: "STEP 1 OF 5 · ASSET ENTRY",
      title: "Direct FQDN / IP (+ Custom Ports) or Discovery",
      accent: "blue",
      nodes: ["wf-direct", "wf-recon"],
      flows: ["wf-f1", "wf-f2"],
      paragraphs: [
        "Start inside <code>Generate CBOM</code> by entering one or more <strong>FQDNs or IP addresses</strong> with custom TLS port(s) (default <code>443</code>, or any port such as <code>8443</code>; IP literals use RFC 6066 <code>-noservername</code>), or switch to <strong>Discovery</strong> to enumerate subdomains automatically.",
        "Every <strong>Generate CBOM</strong> run automatically performs a complete SSL Labs-grade Level-3 audit: 5-tier PQC policy classification, all TLS 1.0–1.3 cipher suites with <code>WEAK</code> flags, 15 Named Groups, Hash OIDs, and Dual-Cert ECDSA/RSA chains."
      ],
      calloutLabel: "FULL LEVEL-3 BY DEFAULT",
      callout: "No extra toggles needed — every single or batch scan (up to 5,000 endpoints) delivers complete CycloneDX v1.6 CBOM data."
    },
    {
      id: "probe",
      shortLabel: "2. Active TLS & CBOM Audit",
      kicker: "STEP 2 OF 5 · ACTIVE HANDSHAKE",
      title: "ML-KEM Hybrid, TLS 1.0–1.3 & Full Enumeration",
      accent: "green",
      nodes: ["wf-queue", "wf-engine", "wf-target"],
      flows: ["wf-f3", "wf-f4"],
      paragraphs: [
        "Submitted targets enter an async parallel queue (<strong>4 concurrent workers</strong>) so hundreds of endpoints and custom ports complete rapidly without blocking the workspace.",
        "Powered by <strong>OpenSSL 3.5.7 + liboqs / oqsprovider</strong>, the engine transmits genuine ML-KEM hybrid key shares (<code>X25519MLKEM768</code>, <code>SecP256r1MLKEM768</code>, <code>SecP384r1MLKEM1024</code>), enumerates every accepted cipher suite across <strong>TLS 1.0–1.3</strong> (flagging <code>WEAK</code> / No-FS), probes all <strong>15 Named Groups</strong>, and fetches full <strong>Dual-Cert (ECDSA + RSA)</strong> X.509 chains."
      ],
      calloutLabel: "SSL LABS-GRADE VERIFICATION",
      callout: "Real active TLS handshakes — no passive guessing — capturing exact cipher preference order, weak suites, and full cert chains."
    },
    {
      id: "policy",
      shortLabel: "3. Policy Classification",
      kicker: "STEP 3 OF 5 · 5-TIER DETECTION",
      title: "Distinguishing 5 Real PQC Server Policies",
      accent: "yellow",
      nodes: ["wf-engine", "wf-target", "wf-policy"],
      flows: ["wf-f5", "wf-f6"],
      paragraphs: [
        "A server that accepts PQC may still default to classical ECDHE for typical browsers, or enforce Hybrid vs. Pure ML-KEM. Our engine executes up to <strong>4 targeted TLS probes</strong> to detect the server's exact enforcement policy.",
        "Each endpoint is classified into one of five levels: <strong>PQ-only</strong> (Purple), <strong>Hybrid-only</strong> (Green), <strong>Hybrid-preferred</strong> (Yellow), <strong>Client-driven</strong> (Orange), or <strong>Classical Only</strong> (Red)."
      ],
      calloutLabel: "WHY THIS MATTERS",
      callout: "Detects HelloRetryRequest (HRR) priority and separates Hybrid-only from pure PQ-only — switch to Tab 2 to simulate all 5 policies live."
    },
    {
      id: "inventory",
      shortLabel: "4. Asset Inventory",
      kicker: "STEP 4 OF 5 · CRYPTOGRAPHIC INVENTORY",
      title: "Root-Domain Grouping, Audit Drawer & Filters",
      accent: "blue",
      nodes: ["wf-engine", "wf-inventory"],
      flows: ["wf-f7"],
      paragraphs: [
        "Every completed assessment is grouped by <strong>Root Domain</strong> inside <code>Asset Inventory</code> — showing per-port <strong>TLS 1.0–1.3 chips</strong> (red warnings on deprecated TLS 1.0/1.1), PQC policy badges, cipher/group/Dual-Cert summaries, and an interactive <strong>Show detail</strong> drawer listing all Named Groups, Cipher Suites (with <code>WEAK</code> tags), and X.509 Certificate Chains.",
        "Use the Quick Generate CBOM bar to scan new targets inline, or click the left sidebar <strong>Inventory Filter</strong> to isolate <code>PQ-only</code>, <code>Hybrid-only</code>, <code>Hybrid-preferred</code>, <code>Client-driven</code>, or <code>Classical Only</code> endpoints in one click."
      ],
      calloutLabel: "ENTERPRISE VISIBILITY",
      callout: "Search by domain, cipher, weak suites, Dual-Cert, or Named Group — and switch to Tab 4 for the NIST Quantum Levels (0–5) reference."
    },
    {
      id: "deliverables",
      shortLabel: "5. CBOM 1.6 & Report",
      kicker: "STEP 5 OF 5 · AUDIT-READY OUTPUT",
      title: "Level-3 CycloneDX 1.6 CBOM & Report",
      accent: "purple",
      nodes: ["wf-inventory", "wf-cbom", "wf-pdf"],
      flows: ["wf-f8", "wf-f9"],
      paragraphs: [
        "Export schema-validated <strong>Level-3 CycloneDX v1.6 CBOM JSON</strong> covering all <strong>4 official asset types</strong>: <code>protocol</code> (TLS 1.0–1.3 + full enumerated <code>cipherSuites</code>), <code>algorithm</code> (KEM, ECDHE/DH/RSA, AEAD/CBC/3DES, Hash digests with official <strong>OIDs</strong>, <code>classicalSecurityLevel</code>, and <code>nistQuantumSecurityLevel</code>), X.509 <code>certificate</code> (full dual ECDSA/RSA chains), and <code>related-crypto-material</code> (subject public keys).",
        "Click <strong>Download Report</strong> to generate presentation-ready English A4 PDF reports with PQC readiness, NIST Quantum Levels, deprecated TLS 1.0/1.1 exposure, and full weak-cipher / Dual-Cert summaries."
      ],
      calloutLabel: "ECOSYSTEM INTEROPERABILITY",
      callout: "Zero-warning CycloneDX 1.6 compliance — ready for sbomify, OWASP CycloneDX Sunshine, CBOMkit, and GRC pipelines."
    }
  ];

  const PROBE_PROFILES = {
    none: {
      id: "none",
      label: "Classical Only",
      tone: "red",
      accent: "red",
      kicker: "SIMULATOR · POLICY: CLASSICAL ONLY",
      title: "Classical Only (Quantum-Vulnerable)",
      serverName: "legacy-web.example.com:443",
      serverConfig: ["TLS 1.2 / 1.3 · No ML-KEM", "Groups: X25519 : P-256 : P-384"],
      verdictId: "pv-none",
      p1: { active: true,  status: "fail", label: "✕ Handshake Failed", detail: "No shared PQC group", color: COLORS.red },
      p2: { active: false, status: "skip", label: "— Skipped", detail: "Early exit after Probe 1", color: COLORS.slate },
      p3: { active: false, status: "skip", label: "— Skipped", detail: "Classical confirmed via fallback", color: COLORS.slate },
      p4: { active: false, status: "skip", label: "— Skipped", detail: "Not required", color: COLORS.slate },
      outColor: COLORS.red,
      outLabel: "Classical Only",
      paragraphs: [
        "<strong>Probe 1 (PQC-Only Offer)</strong> sends a TLS 1.3 ClientHello containing <strong>11 NIST FIPS 203 ML-KEM groups</strong> (both Hybrid and Pure: <code>X25519MLKEM768</code>, <code>SecP256r1MLKEM768</code>, <code>SecP384r1MLKEM1024</code>, <code>MLKEM512/768/1024</code>, etc.). Experimental non-FIPS algorithms (FrodoKEM, BIKE, HQC) are excluded to avoid oversized ClientHello drops.",
        "When the server rejects all 11 ML-KEM groups, the engine runs a <strong>Classical confirmation probe</strong> across 5 groups (<code>X25519 : P-256 : P-384 : P-521 : ffdhe2048</code>) alongside parallel <strong>TLS 1.0–1.3</strong> checks to record the exact classical group &amp; OID, and classifies the endpoint as <strong>Classical Only</strong>."
      ],
      calloutLabel: "SECURITY POSTURE · NIST QUANTUM LEVEL 0",
      callout: "nistQuantumSecurityLevel = 0 (Quantum-Vulnerable). Exposed to Harvest-Now, Decrypt-Later (HNDL) attacks — upgrade TLS stack or ADC to ML-KEM (Level 3+)."
    },
    client_preference: {
      id: "client_preference",
      label: "Client-driven",
      tone: "orange",
      accent: "orange",
      kicker: "SIMULATOR · POLICY: CLIENT-DRIVEN",
      title: "Client-driven (Client Group Order)",
      serverName: "pqc-compat.example.com:443",
      serverConfig: ["TLS 1.3 · Client-driven", "X25519MLKEM768 : X25519 : P-256"],
      verdictId: "pv-client",
      p1: { active: true,  status: "ok",   label: "✓ X25519MLKEM768", detail: "PQC handshake succeeded", color: COLORS.green },
      p2: { active: true,  status: "warn", label: "↳ Selected X25519", detail: "Followed client order", color: COLORS.orange },
      p3: { active: false, status: "skip", label: "— Skipped", detail: "Already confirmed client-driven", color: COLORS.slate },
      p4: { active: false, status: "skip", label: "— Skipped", detail: "Not required", color: COLORS.slate },
      outColor: COLORS.orange,
      outLabel: "Client-driven",
      paragraphs: [
        "<strong>Probe 1 succeeds</strong> — confirming the server supports ML-KEM hybrid key exchange when explicitly requested.",
        "Next, <strong>Probe 2</strong> offers classical groups (<code>X25519:P-256:P-384</code>) <em>before</em> PQC groups. Because the server honors client order and negotiates <code>X25519</code> instead of pushing PQC, it is classified as <strong>Client-driven</strong>."
      ],
      calloutLabel: "OPERATIONAL INSIGHT",
      callout: "Modern PQC-first browsers get ML-KEM protection, but clients advertising classical groups first fall back to classical ECDHE."
    },
    server_preference: {
      id: "server_preference",
      label: "Hybrid-preferred",
      tone: "yellow",
      accent: "yellow",
      kicker: "SIMULATOR · POLICY: HYBRID-PREFERRED",
      title: "Hybrid-preferred (Server Priority + Fallback)",
      serverName: "hybrid-pref.example.com:443",
      serverConfig: ["TLS 1.3 · Hybrid First via HRR", "X25519MLKEM768 : P-256 : P-384"],
      verdictId: "pv-server",
      p1: { active: true,  status: "ok",   label: "✓ X25519MLKEM768", detail: "Hybrid handshake succeeded", color: COLORS.green },
      p2: { active: true,  status: "hrr",  label: "↻ HRR → ML-KEM", detail: "Server forced Hybrid via HRR", color: COLORS.yellow },
      p3: { active: true,  status: "ok",   label: "✓ X25519 Fallback", detail: "Legacy clients still served", color: COLORS.yellow },
      p4: { active: false, status: "skip", label: "— Skipped", detail: "Classical fallback confirmed", color: COLORS.slate },
      outColor: COLORS.yellow,
      outLabel: "Hybrid-preferred",
      paragraphs: [
        "<strong>Probe 1 succeeds</strong> with Hybrid ML-KEM. In <strong>Probe 2</strong> (classical listed first), the server overrides the client's classical key share by issuing a <strong>HelloRetryRequest (HRR)</strong> forcing <code>X25519MLKEM768</code>.",
        "Finally, <strong>Probe 3</strong> offers <em>only</em> classical groups to simulate a legacy client. The server gracefully allows fallback, earning the recommended migration classification: <strong>Hybrid-preferred</strong>."
      ],
      calloutLabel: "RECOMMENDED MIGRATION TARGET · NIST LEVEL 3",
      callout: "Maximizes Post-Quantum protection (X25519MLKEM768 = nistQuantumSecurityLevel 3) via HRR without breaking legacy integrations."
    },
    hybrid_only: {
      id: "hybrid_only",
      label: "Hybrid-only",
      tone: "green",
      accent: "green",
      kicker: "SIMULATOR · POLICY: HYBRID-ONLY",
      title: "Hybrid-only (Strict Hybrid Enforcement)",
      serverName: "hybrid-only.example.com:443",
      serverConfig: ["TLS 1.3 Only · Strict Hybrid", "X25519MLKEM768 : SecP256r1MLKEM768"],
      verdictId: "pv-hybrid",
      p1: { active: true,  status: "ok",   label: "✓ X25519MLKEM768", detail: "Hybrid KEM negotiated", color: COLORS.green },
      p2: { active: true,  status: "hrr",  label: "↻ HRR → Hybrid", detail: "Server forced Hybrid via HRR", color: COLORS.green },
      p3: { active: true,  status: "fail", label: "✕ Classical Rejected", detail: "TLS alert · no fallback", color: COLORS.red },
      p4: { active: false, status: "skip", label: "✓ Hybrid Proven", detail: "Already confirmed in Probe 1", color: COLORS.green },
      outColor: COLORS.green,
      outLabel: "Hybrid-only",
      paragraphs: [
        "<strong>Probe 1 succeeds</strong> with a Hybrid KEM (<code>X25519MLKEM768</code>) and <strong>Probe 2 triggers HelloRetryRequest (HRR)</strong> forcing Hybrid over classical.",
        "In <strong>Probe 3 (Classical-Only Offer)</strong>, the server refuses the connection completely with a TLS alert. Because Hybrid KEM is accepted and classical-only downgrade is blocked, it is classified as <strong>Hybrid-only</strong>."
      ],
      calloutLabel: "STRICT HYBRID ASSURANCE · NIST LEVEL 3 / 5",
      callout: "Zero classical-only downgrade surface — combines classical ECDH + NIST FIPS 203 ML-KEM on every TLS 1.3 session."
    },
    pq_only: {
      id: "pq_only",
      label: "PQ-only",
      tone: "purple",
      accent: "purple",
      kicker: "SIMULATOR · POLICY: PQ-ONLY",
      title: "PQ-only (Pure ML-KEM Enforcement)",
      serverName: "pq-only.example.com:443",
      serverConfig: ["TLS 1.3 Only · Pure Post-Quantum", "MLKEM768 : MLKEM1024 (No ECC Hybrid)"],
      verdictId: "pv-pq",
      p1: { active: true, status: "ok",   label: "✓ MLKEM768 (Pure)", detail: "Pure PQ negotiated", color: COLORS.purple },
      p2: { active: true, status: "hrr",  label: "↻ HRR → MLKEM768", detail: "Server forced Pure PQ", color: COLORS.purple },
      p3: { active: true, status: "fail", label: "✕ Classical Rejected", detail: "No classical fallback", color: COLORS.red },
      p4: { active: true, status: "fail", label: "✕ Hybrid Rejected", detail: "Rejects Hybrid ECC+PQ too", color: COLORS.purple },
      outColor: COLORS.purple,
      outLabel: "PQ-only",
      paragraphs: [
        "<strong>Probe 1 negotiates pure ML-KEM</strong> (<code>MLKEM768</code> / <code>MLKEM1024</code>) with no classical ECC component, and <strong>Probe 3 rejects classical-only</strong> clients.",
        "Finally, <strong>Probe 4 (Hybrid-Only Offer)</strong> sends only Hybrid groups (<code>X25519MLKEM768</code>, <code>SecP256r1MLKEM768</code>, <code>SecP384r1MLKEM1024</code>). Because the server rejects Hybrid as well, it achieves strict <strong>PQ-only</strong> classification."
      ],
      calloutLabel: "END-STATE PURE PQC · CNSA 2.0 / NIST LEVEL 3–5",
      callout: "Zero classical ECC dependency — strictly enforces pure FIPS 203 ML-KEM key establishment on every connection."
    }
  };

  const PROBE_ORDER = ["none", "client_preference", "server_preference", "hybrid_only", "pq_only"];

  const DISCOVERY_STEPS = [
    {
      id: "auth",
      shortLabel: "1. Domain Scope",
      mode: "both",
      kicker: "STEP 1 OF 4 · AUTHORIZED TARGET",
      title: "Subdomain Discovery Inside Generate CBOM",
      accent: "blue",
      nodes: ["d3-input"],
      flows: ["d3-f-in-nat", "d3-f-in-hh"],
      paragraphs: [
        "Switch to the <strong>Subdomain Discovery</strong> tab inside <code>Generate CBOM</code>, enter an authorized root domain (for example, <code>example.go.th</code>), and optionally set custom <strong>Target Port(s)</strong> (default <code>443</code>, or multiple ports such as <code>443, 8443</code>).",
        "Choose between <strong>Built-in Fast Recon</strong> (zero API key required, finishes in ~15–25 seconds) or <strong>XC Recon (BYOK)</strong> for external deep EASM enumeration."
      ],
      calloutLabel: "DUAL-ENGINE FLEXIBILITY",
      callout: "Start scanning subdomains immediately with Built-in Fast Recon, or connect your personal XC Recon API key for deep external EASM."
    },
    {
      id: "native",
      shortLabel: "2. Built-in Fast Recon",
      mode: "native",
      kicker: "STEP 2 OF 4 · ZERO-KEY LOCAL PIPELINE",
      title: "Built-in Fast Recon (4-Stage Parallel Engine)",
      accent: "green",
      nodes: ["d3-input", "d3-s1", "d3-s2", "d3-s3", "d3-s4", "d3-nat-out"],
      flows: ["d3-f-in-nat", "d3-f-n1", "d3-f-n2", "d3-f-n3", "d3-f-n4", "d3-f-nat-sel"],
      paragraphs: [
        "<strong>Built-in Fast Recon</strong> runs directly inside the platform with <strong>zero external API keys</strong> — ideal for instant cloud and self-hosted assessments.",
        "It combines 4 parallel stages: <strong>CT Logs &amp; OSINT</strong>, <strong>Wildcard-aware Smart DNS</strong>, <strong>Concurrent TLS Port Probing</strong> (port 443 and custom ports), and <strong>TLS Certificate SAN Mining</strong> to uncover active HTTPS endpoints in ~15–25 seconds."
      ],
      calloutLabel: "ZERO CREDENTIALS NEEDED",
      callout: "Works out of the box in both Cloud SSO and Self-Hosted Docker editions with full custom port support."
    },
    {
      id: "heyhack",
      shortLabel: "3. XC Recon (BYOK)",
      mode: "heyhack",
      kicker: "STEP 3 OF 4 · PER-USER ENCRYPTED BYOK",
      title: "XC Recon Deep EASM with Per-User Vault",
      accent: "purple",
      nodes: ["d3-input", "d3-vault", "d3-hh-api"],
      flows: ["d3-f-in-hh", "d3-f-hh1", "d3-f-hh-sel"],
      paragraphs: [
        "Analysts who need deeper external attack-surface discovery can configure their personal <strong>XC Recon API Key</strong> in the BYOK panel. No shared default key is ever exposed to other accounts.",
        "Each key is encrypted at rest with <strong>AES-128-CBC + HMAC-SHA256</strong> with a 30-day automatic expiry, unlocking external EASM deep enumeration, instant import of prior scans, and scoped cleanup (local-only or remote deletion)."
      ],
      calloutLabel: "STRICT KEY ISOLATION",
      callout: "Every BYOK key is bound strictly to the authenticated user account and can be tested or revoked anytime."
    },
    {
      id: "handoff",
      shortLabel: "4. Batch CBOM Handoff",
      mode: "both",
      kicker: "STEP 4 OF 4 · SCALE EXECUTION",
      title: "Select & Batch-Assess Discovered Endpoints",
      accent: "amber",
      nodes: ["d3-select", "d3-batch"],
      flows: ["d3-f-nat-sel", "d3-f-hh-sel", "d3-f-sel-batch"],
      paragraphs: [
        "Discovered subdomains and custom TLS ports from either <strong>Built-in Fast Recon</strong> or <strong>XC Recon</strong> appear directly in your discovery job table, ready for individual or bulk selection without losing your picks during live updates.",
        "Click <strong>Generate CBOM for Selected</strong> to launch full Level-3 CBOM assessments (all ciphers, 15 Named Groups &amp; Dual-Cert chains) across up to <strong>5,000 targets</strong> in parallel and track progress live in <code>Asset Inventory</code>."
      ],
      calloutLabel: "BUILT FOR LARGE ESTATES",
      callout: "Proven on live enterprise domains with 100+ active subdomains running full Level-3 CBOM audits in parallel."
    }
  ];

  const DISCOVERY_STEPS_SELFHOST = [
    {
      id: "auth",
      shortLabel: "1. Domain Scope",
      mode: "heyhack",
      kicker: "STEP 1 OF 3 · AUTHORIZED TARGET",
      title: "XC Recon Inside Generate CBOM",
      accent: "blue",
      nodes: ["d3-input"],
      flows: ["d3-f-in-hh"],
      paragraphs: [
        "Switch to the <strong>XC Recon</strong> tab inside <code>Generate CBOM</code>, enter an authorized root domain (for example, <code>example.go.th</code>), and optionally set custom <strong>Target Port(s)</strong> (default <code>443</code>, or multiple ports such as <code>443, 8443</code>).",
        "Confirm authorization to launch external subdomain discovery or import previously completed scans directly into your workspace."
      ],
      calloutLabel: "UNIFIED WORKFLOW",
      callout: "Direct FQDN/IP scanning and XC Recon subdomain discovery with custom ports live together inside Generate CBOM."
    },
    {
      id: "heyhack",
      shortLabel: "2. XC Recon (BYOK)",
      mode: "heyhack",
      kicker: "STEP 2 OF 3 · PER-USER ENCRYPTED BYOK",
      title: "XC Recon Deep EASM with Per-User Vault",
      accent: "purple",
      nodes: ["d3-input", "d3-vault", "d3-hh-api"],
      flows: ["d3-f-in-hh", "d3-f-hh1", "d3-f-hh-sel"],
      paragraphs: [
        "Configure your personal <strong>XC Recon API Key</strong> in the BYOK panel. No shared default key is ever embedded in the container.",
        "Each key is encrypted at rest with <strong>AES-128-CBC + HMAC-SHA256</strong> with a 30-day automatic expiry, unlocking external EASM deep enumeration, instant import of prior scans, and scoped cleanup (local-only or remote deletion)."
      ],
      calloutLabel: "STRICT KEY ISOLATION",
      callout: "Your BYOK key is encrypted at rest inside /data and can be tested or revoked anytime."
    },
    {
      id: "handoff",
      shortLabel: "3. Batch CBOM Handoff",
      mode: "heyhack",
      kicker: "STEP 3 OF 3 · SCALE EXECUTION",
      title: "Select & Batch-Assess Discovered Endpoints",
      accent: "amber",
      nodes: ["d3-select", "d3-batch"],
      flows: ["d3-f-hh-sel", "d3-f-sel-batch"],
      paragraphs: [
        "Discovered subdomains and custom TLS ports from <strong>XC Recon</strong> appear directly in your discovery job table, ready for individual or bulk selection without losing your picks during live status updates.",
        "Click <strong>Generate CBOM for Selected</strong> to launch full Level-3 CBOM assessments (all ciphers, 15 Named Groups &amp; Dual-Cert chains) across up to <strong>5,000 targets</strong> in parallel and stream live results into <code>Asset Inventory</code>."
      ],
      calloutLabel: "BUILT FOR LARGE ESTATES",
      callout: "Proven on live enterprise domains with 100+ active subdomains running full Level-3 CBOM audits in parallel."
    }
  ];

  function isSelfHostMode() {
    return document.body.classList.contains("standalone-mode");
  }

  function getActiveDiscoverySteps() {
    return isSelfHostMode() ? DISCOVERY_STEPS_SELFHOST : DISCOVERY_STEPS;
  }

  const NIST_LEVEL_ROWS = [
    {
      level: 0,
      badgeCls: "l0",
      benchmark: "Quantum-Vulnerable (Broken by Shor's algorithm or legacy weak)",
      algs: ["RSA", "ECDSA", "X25519", "P-256 / P-384", "3DES", "RC4", "SHA-1 / MD5"],
      tlsStatus: "Yes · Classical & Weak",
      tlsCls: "warn",
      tlsNote: "All classical key exchanges, current X.509 cert signatures, and legacy SHA-1/MD5/3DES/RC4"
    },
    {
      level: 1,
      badgeCls: "l1",
      benchmark: "Hardness ≥ exhaustive key search on AES-128",
      algs: ["ML-KEM-512 (FIPS 203)", "AES-128-GCM / CBC", "CAMELLIA-128", "SLH-DSA-128"],
      tlsStatus: "Yes · KEX & Cipher",
      tlsCls: "yes",
      tlsNote: "Baseline quantum safety (Grover halves AES-128 to ~64 quantum bits)"
    },
    {
      level: 2,
      badgeCls: "l2",
      benchmark: "Hardness ≥ collision search on SHA-256 / SHA3-256",
      algs: ["SHA-256", "ML-DSA-44 (FIPS 204)"],
      tlsStatus: "Yes · Hash Digest",
      tlsCls: "yes",
      tlsNote: "Emitted for SHA-256 cipher digests in CBOM JSON; also used by future ML-DSA-44 certs"
    },
    {
      level: 3,
      badgeCls: "l3",
      recommended: true,
      benchmark: "Hardness ≥ exhaustive key search on AES-192",
      algs: ["ML-KEM-768", "X25519MLKEM768", "ML-DSA-65", "AES-192"],
      tlsStatus: "Yes · Recommended Default",
      tlsCls: "yes",
      tlsNote: "Global TLS 1.3 PQC standard (Chrome, Cloudflare, Google, F5 BIG-IP)"
    },
    {
      level: 4,
      badgeCls: "l4",
      benchmark: "Hardness ≥ collision search on SHA-384 / SHA3-384",
      algs: ["SHA-384"],
      algNote: "No NIST FIPS 203 / 204 / 205 PQC KEX or Signature is defined at Category 4",
      tlsStatus: "Yes · Hash Digest",
      tlsCls: "yes",
      tlsNote: "Emitted for SHA-384 cipher digests in CBOM JSON; PQC KEX jumps from Level 3 to Level 5"
    },
    {
      level: 5,
      badgeCls: "l5",
      benchmark: "Hardness ≥ exhaustive key search on AES-256",
      algs: ["ML-KEM-1024", "SecP384r1MLKEM1024", "ML-DSA-87", "AES-256-GCM", "ChaCha20-Poly1305", "SHA-512"],
      tlsStatus: "Yes · Highest Assurance",
      tlsCls: "yes",
      tlsNote: "Maximum quantum resistance (~128 quantum bits against Grover)"
    }
  ];

  /* ------------------------------------------------------------------------
     State
     ------------------------------------------------------------------------ */
  const state = {
    scenario: "workflow",       // "workflow" | "probing" | "discovery" | "nist"
    playing: true,
    narrativeCollapsed: false,
    legendOpen: true,
    presenting: false,

    // Scenario 1 state
    wfWalkthrough: false,
    wfStep: 0,                  // 0..4
    mockTarget: "www.example.go.th",
    mockTargetCustomized: false,
    mockRoot: "example.go.th",
    mockSource: "direct",       // "direct" | "recon"

    // Scenario 2 state
    probeWalkthrough: false,
    probeProfile: "server_preference", // default highlight: Hybrid-preferred

    // Scenario 3 state
    discWalkthrough: false,
    discStep: 0,                // 0..3
    discMode: "native"          // "native" (default zero-key) | "heyhack" (BYOK) | "both"
  };

  function isIpLiteral(value) {
    const v = String(value || "").trim().replace(/^https?:\/\//i, "").split("/")[0].replace(/^\[|\]$/g, "");
    const host = v.indexOf(":") > -1 && v.indexOf("::") === -1 && (v.match(/:/g) || []).length === 1
      ? v.split(":")[0]
      : v;
    if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(host)) return true;
    if (/^[0-9a-f:]+$/i.test(host) && host.indexOf(":") !== -1) return true;
    return false;
  }

  function cleanHostDisplay(value, fallback) {
    const raw = String(value || "").trim().replace(/^https?:\/\//i, "").split("/")[0];
    const clean = raw || fallback || "www.example.go.th";
    return clean.length > 22 ? clean.slice(0, 21) + "…" : clean;
  }

  function appendMockInput(parent, cfg) {
    const fo = svgEl("foreignObject", {
      x: cfg.x,
      y: cfg.y,
      width: cfg.w,
      height: cfg.h
    });

    const wrap = document.createElementNS("http://www.w3.org/1999/xhtml", "div");
    wrap.className = "fs-mock-wrap";

    const input = document.createElementNS("http://www.w3.org/1999/xhtml", "input");
    input.type = "text";
    input.className = "fs-mock-input";
    input.value = cfg.value || "";
    input.placeholder = cfg.placeholder || "domain or IP";
    input.setAttribute("aria-label", cfg.ariaLabel || "Mockup target input");
    input.setAttribute("autocomplete", "off");
    input.setAttribute("spellcheck", "false");

    const btn = document.createElementNS("http://www.w3.org/1999/xhtml", "button");
    btn.type = "button";
    btn.className = "fs-mock-btn" + (cfg.btnClass ? " " + cfg.btnClass : "");
    btn.textContent = cfg.btnText || "Scan";

    const stop = (ev) => ev.stopPropagation();
    wrap.addEventListener("click", stop);
    wrap.addEventListener("mousedown", stop);
    input.addEventListener("click", stop);
    input.addEventListener("mousedown", stop);

    input.addEventListener("input", (ev) => {
      if (typeof cfg.onLiveInput === "function") {
        cfg.onLiveInput(ev.target.value);
      }
    });

    input.addEventListener("keydown", (ev) => {
      ev.stopPropagation();
      if (ev.key === "Enter") {
        ev.preventDefault();
        if (typeof cfg.onSubmit === "function") {
          cfg.onSubmit(input.value);
        }
      }
    });

    btn.addEventListener("click", (ev) => {
      ev.stopPropagation();
      if (typeof cfg.onSubmit === "function") {
        cfg.onSubmit(input.value);
      }
    });

    wrap.appendChild(input);
    wrap.appendChild(btn);
    fo.appendChild(wrap);
    parent.appendChild(fo);
    return { fo: fo, input: input, btn: btn };
  }

  /* ------------------------------------------------------------------------
     DOM Helpers
     ------------------------------------------------------------------------ */
  function el(tag, attrs, text) {
    const node = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach((k) => {
        if (k === "className") node.className = attrs[k];
        else if (k === "dataset") Object.assign(node.dataset, attrs[k]);
        else node.setAttribute(k, attrs[k]);
      });
    }
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function svgEl(tag, attrs, text) {
    const node = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      Object.keys(attrs).forEach((k) => {
        node.setAttribute(k, String(attrs[k]));
      });
    }
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function addWrappedText(parent, x, y, lines, className, lineHeight) {
    const lh = lineHeight || 13.5;
    lines.forEach((line, idx) => {
      const t = svgEl("text", { x: x, y: y + idx * lh, class: className }, line);
      parent.appendChild(t);
    });
  }

  function drawZone(parent, cfg) {
    const g = svgEl("g", { class: "fs-zone" });
    const rect = svgEl("rect", {
      x: cfg.x, y: cfg.y, width: cfg.w, height: cfg.h,
      class: "fs-zone-rect",
      fill: cfg.fill,
      stroke: cfg.stroke,
      "stroke-dasharray": cfg.dashed ? "6 4" : "none"
    });
    g.appendChild(rect);

    const pillW = Math.min(cfg.w - 20, cfg.label.length * 6.8 + 18);
    const pill = svgEl("rect", {
      x: cfg.x + 12, y: cfg.y + 10, width: pillW, height: 21,
      rx: 6, ry: 6,
      fill: cfg.labelBg || cfg.stroke,
      opacity: cfg.labelBg ? "1" : "0.14"
    });
    g.appendChild(pill);

    const lbl = svgEl("text", {
      x: cfg.x + 21, y: cfg.y + 24,
      class: "fs-zone-label",
      fill: cfg.labelColor || cfg.stroke
    }, cfg.label);
    g.appendChild(lbl);

    parent.appendChild(g);
    return g;
  }

  function drawNodeCard(parent, cfg) {
    const g = svgEl("g", {
      class: "fs-node" + (cfg.highlighted ? " is-highlighted" : "") + (cfg.dimmed ? " is-dimmed" : ""),
      "data-node-id": cfg.id
    });

    const card = svgEl("rect", {
      x: cfg.x, y: cfg.y, width: cfg.w, height: cfg.h,
      class: "fs-node-card"
    });
    if (cfg.accentStroke) {
      card.setAttribute("stroke", cfg.accentStroke);
      if (cfg.highlighted) card.setAttribute("stroke-width", "2.4");
    }
    g.appendChild(card);

    // Top accent stripe or icon dot
    const stripe = svgEl("rect", {
      x: cfg.x + 1, y: cfg.y + 1, width: cfg.w - 2, height: 4,
      rx: 2, ry: 2,
      fill: cfg.accentStroke || COLORS.blue,
      opacity: cfg.dimmed ? "0.4" : "0.92"
    });
    g.appendChild(stripe);

    // Title
    const titleY = cfg.y + 24;
    const titleEl = svgEl("text", {
      x: cfg.x + 12, y: titleY,
      class: "fs-node-title"
    }, cfg.title);
    g.appendChild(titleEl);

    // Subtitle lines
    if (cfg.lines && cfg.lines.length) {
      addWrappedText(g, cfg.x + 12, titleY + 16, cfg.lines, "fs-node-sub", 13.5);
    }

    // Optional bottom status pill
    if (cfg.badge) {
      const bw = Math.min(cfg.w - 24, cfg.badge.length * 6.1 + 16);
      const bx = cfg.x + 12;
      const by = cfg.y + cfg.h - 24;
      const bg = svgEl("rect", {
        x: bx, y: by, width: bw, height: 17, rx: 8.5, ry: 8.5,
        fill: cfg.badgeColor || COLORS.blue,
        opacity: "0.14"
      });
      const txt = svgEl("text", {
        x: bx + 8, y: by + 11.8,
        class: "fs-pill-text",
        fill: cfg.badgeColor || COLORS.blue
      }, cfg.badge);
      g.appendChild(bg);
      g.appendChild(txt);
    }

    if (typeof cfg.onClick === "function") {
      g.addEventListener("click", cfg.onClick);
    }

    parent.appendChild(g);
    return g;
  }

  function drawFlowPath(layerPaths, layerLabels, cfg) {
    const path = svgEl("path", {
      d: cfg.d,
      class: "fs-flow-path" + (cfg.dashed ? " dashed" : "") + (cfg.active ? " is-active" : " is-dimmed"),
      stroke: cfg.color,
      "marker-end": "url(#arrow-" + (cfg.arrowKey || "blue") + ")",
      "data-flow-id": cfg.id,
      "data-active": cfg.active ? "true" : "false",
      "data-color": cfg.color,
      "data-speed": String(cfg.speed || 95),
      "data-packets": String(cfg.packets || 2)
    });
    layerPaths.appendChild(path);

    if (cfg.label && cfg.labelPos) {
      const lw = cfg.label.length * 5.8 + 12;
      const lx = cfg.labelPos[0] - lw / 2;
      const ly = cfg.labelPos[1] - 10;
      const g = svgEl("g", { opacity: cfg.active ? "1" : "0.28" });
      g.appendChild(svgEl("rect", {
        x: lx, y: ly, width: lw, height: 18,
        class: "fs-flow-label-bg",
        stroke: cfg.active ? cfg.color : "rgba(100,116,139,0.25)"
      }));
      g.appendChild(svgEl("text", {
        x: cfg.labelPos[0], y: ly + 12.2,
        "text-anchor": "middle",
        class: "fs-flow-label"
      }, cfg.label));
      layerLabels.appendChild(g);
    }
    return path;
  }

  function buildArrowDefs(svg) {
    const defs = svgEl("defs");
    Object.keys(COLORS).forEach((key) => {
      const m = svgEl("marker", {
        id: "arrow-" + key,
        viewBox: "0 0 10 10",
        refX: "8.2",
        refY: "5",
        markerWidth: "6",
        markerHeight: "6",
        orient: "auto-start-reverse"
      });
      m.appendChild(svgEl("path", {
        d: "M 0 1.5 L 9 5 L 0 8.5 z",
        fill: COLORS[key]
      }));
      defs.appendChild(m);
    });
    svg.appendChild(defs);
  }

  /* ------------------------------------------------------------------------
     SVG Renderer 1: End-to-End Workflow
     ------------------------------------------------------------------------ */
  function renderWorkflowSvg(svg) {
    svg.innerHTML = "";
    svg.setAttribute("viewBox", "0 0 950 470");
    buildArrowDefs(svg);

    const activeStep = state.wfWalkthrough ? WORKFLOW_STEPS[state.wfStep] : null;
    const isNodeOn = (id) => !activeStep || activeStep.nodes.indexOf(id) !== -1;
    const isFlowOn = (id) => !activeStep || activeStep.flows.indexOf(id) !== -1;
    const isDark = document.documentElement.getAttribute("data-theme") !== "light";

    const layerZones = svgEl("g");
    const layerPaths = svgEl("g");
    const layerNodes = svgEl("g");
    const layerLabels = svgEl("g");
    const layerPackets = svgEl("g", { class: "fs-packet-layer" });
    svg.appendChild(layerZones);
    svg.appendChild(layerPaths);
    svg.appendChild(layerNodes);
    svg.appendChild(layerLabels);
    svg.appendChild(layerPackets);

    // Zones (shifted +26px right of Zone 1 to give mockup inputs comfortable width)
    drawZone(layerZones, {
      x: 16, y: 20, w: 212, h: 430,
      label: "1. Input & Discovery",
      fill: isDark ? "rgba(217,119,6,0.08)" : "rgba(255,247,237,0.75)",
      stroke: "#D97706"
    });
    drawZone(layerZones, {
      x: 254, y: 20, w: 254, h: 430,
      label: "2. PQC CBOM Platform",
      fill: isDark ? "rgba(0,113,227,0.09)" : "rgba(239,246,255,0.75)",
      stroke: "#0071E3"
    });
    drawZone(layerZones, {
      x: 534, y: 20, w: 188, h: 214,
      label: "3. Target Endpoints",
      fill: isDark ? "rgba(100,116,139,0.1)" : "rgba(248,250,252,0.85)",
      stroke: "#64748B",
      dashed: true
    });
    drawZone(layerZones, {
      x: 742, y: 20, w: 192, h: 214,
      label: "4. Policy Verdict",
      fill: isDark ? "rgba(124,58,237,0.09)" : "rgba(245,243,255,0.72)",
      stroke: "#7C3AED"
    });
    drawZone(layerZones, {
      x: 534, y: 256, w: 400, h: 194,
      label: "5. Audit-Ready Deliverables",
      fill: isDark ? "rgba(22,163,74,0.08)" : "rgba(240,253,244,0.75)",
      stroke: "#16A34A"
    });

    const directIsIp = isIpLiteral(state.mockTarget);
    const activeTargetDisplay = state.mockSource === "recon"
      ? "*." + cleanHostDisplay(state.mockRoot, "example.go.th")
      : cleanHostDisplay(state.mockTarget, "www.example.go.th");

    // Node 1A: Direct FQDN / IP with live interactive mockup input
    const directCard = drawNodeCard(layerNodes, {
      id: "wf-direct", x: 28, y: 62, w: 188, h: 148,
      title: "Direct FQDN / IP",
      lines: ["Domain or IP + custom ports"],
      badge: directIsIp ? "IP · -noservername" : "FQDN · Custom Port(s)",
      badgeColor: directIsIp ? COLORS.teal : COLORS.amber,
      accentStroke: COLORS.amber,
      highlighted: activeStep && isNodeOn("wf-direct"),
      dimmed: !isNodeOn("wf-direct"),
      onClick: () => jumpWorkflowStep(0)
    });

    const directHintEl = svgEl("text", {
      x: 40, y: 164, class: "fs-node-sub"
    }, directIsIp ? "RFC 6066 IP literal probe" : "Single or batch (max 5,000)");
    directCard.appendChild(directHintEl);

    // Grab badge elements inside directCard for live in-place updates
    const directBadgeText = directCard.querySelector(".fs-pill-text");
    const directBadgeRects = directCard.querySelectorAll("rect");
    const directBadgeBg = directBadgeRects[directBadgeRects.length - 1];

    // Node 1B: Subdomain Discovery (Cloud: Fast Recon + XC Recon | Self-Host: XC Recon BYOK)
    const selfHost = isSelfHostMode();
    const reconCard = drawNodeCard(layerNodes, {
      id: "wf-recon", x: 28, y: 238, w: 188, h: 152,
      title: selfHost ? "XC Recon" : "Subdomain Discovery",
      lines: [selfHost ? "Per-User BYOK Discovery" : "Fast Recon + XC Recon"],
      badge: selfHost ? "Custom Ports · BYOK" : "Zero Key or BYOK",
      badgeColor: COLORS.teal,
      accentStroke: COLORS.teal,
      highlighted: activeStep && isNodeOn("wf-recon"),
      dimmed: !isNodeOn("wf-recon"),
      onClick: () => jumpWorkflowStep(0)
    });

    const reconHintEl = svgEl("text", {
      x: 40, y: 344, class: "fs-node-sub"
    }, "Subdomains + custom ports");
    reconCard.appendChild(reconHintEl);

    drawNodeCard(layerNodes, {
      id: "wf-queue", x: 272, y: 66, w: 218, h: 86,
      title: "Parallel Scan Queue",
      lines: ["4 concurrent TLS workers", "Batch up to 5,000 endpoints"],
      badge: "Async Background Queue",
      badgeColor: COLORS.blue,
      accentStroke: COLORS.blue,
      highlighted: activeStep && isNodeOn("wf-queue"),
      dimmed: !isNodeOn("wf-queue"),
      onClick: () => jumpWorkflowStep(1)
    });

    drawNodeCard(layerNodes, {
      id: "wf-engine", x: 272, y: 184, w: 218, h: 106,
      title: "OpenSSL 3.5.7 + oqsprovider",
      lines: ["ML-KEM + 15 Named Groups", "TLS 1.0–1.3 + All Ciphers", "Dual-Cert X.509 & Hash OIDs"],
      badge: "Full TLS & PQC Audit",
      badgeColor: COLORS.green,
      accentStroke: COLORS.green,
      highlighted: activeStep && isNodeOn("wf-engine"),
      dimmed: !isNodeOn("wf-engine"),
      onClick: () => jumpWorkflowStep(1)
    });

    drawNodeCard(layerNodes, {
      id: "wf-inventory", x: 272, y: 326, w: 218, h: 98,
      title: "Asset Inventory",
      lines: ["Grouped by Root Domain", "TLS chips + Full Audit drawer", "Hierarchical policy filter"],
      badge: "Multi-Domain View",
      badgeColor: COLORS.blue,
      accentStroke: COLORS.blue,
      highlighted: activeStep && isNodeOn("wf-inventory"),
      dimmed: !isNodeOn("wf-inventory"),
      onClick: () => jumpWorkflowStep(3)
    });

    const targetCard = drawNodeCard(layerNodes, {
      id: "wf-target", x: 548, y: 74, w: 160, h: 128,
      title: "TLS Endpoints",
      lines: [
        activeTargetDisplay,
        state.mockSource === "recon" ? "Discovered TLS hosts" : (directIsIp ? "IP · -noservername" : "FQDN · SNI / Port"),
        "Public Web / BIG-IP VIP"
      ],
      badge: "Active TLS Ports",
      badgeColor: COLORS.slate,
      accentStroke: COLORS.slate,
      highlighted: activeStep && isNodeOn("wf-target"),
      dimmed: !isNodeOn("wf-target"),
      onClick: () => jumpWorkflowStep(2)
    });

    const targetSubTexts = targetCard.querySelectorAll(".fs-node-sub");
    const targetHostEl = targetSubTexts[0];
    const targetModeEl = targetSubTexts[1];
    if (targetHostEl) {
      targetHostEl.setAttribute("font-weight", "700");
      targetHostEl.setAttribute("fill", COLORS.blue);
    }

    // Wire live mockup inputs AFTER target elements exist so live typing updates them in-place!
    appendMockInput(directCard, {
      x: 40, y: 116, w: 164, h: 30,
      value: state.mockTarget,
      placeholder: "domain or IP...",
      ariaLabel: "Mockup domain or IP address",
      btnText: "Scan",
      onLiveInput: (val) => {
        state.mockTarget = val;
        state.mockTargetCustomized = Boolean(String(val || "").trim());
        state.mockSource = "direct";
        const isIp = isIpLiteral(val);
        const display = cleanHostDisplay(val, "www.example.go.th");
        if (directHintEl) directHintEl.textContent = isIp ? "RFC 6066 IP literal probe" : "Single or batch (max 5,000)";
        if (directBadgeText) {
          directBadgeText.textContent = isIp ? "IP · -noservername" : "FQDN · Custom Port(s)";
          directBadgeText.setAttribute("fill", isIp ? COLORS.teal : COLORS.amber);
        }
        if (directBadgeBg) {
          directBadgeBg.setAttribute("fill", isIp ? COLORS.teal : COLORS.amber);
        }
        if (targetHostEl) targetHostEl.textContent = display;
        if (targetModeEl) targetModeEl.textContent = isIp ? "IP · -noservername" : "FQDN · SNI / Port";
      },
      onSubmit: (val) => {
        state.mockTarget = String(val || "").trim() || "www.example.go.th";
        state.mockTargetCustomized = true;
        state.mockSource = "direct";
        state.playing = true;
        state.wfWalkthrough = false;
        renderAll();
      }
    });

    appendMockInput(reconCard, {
      x: 40, y: 294, w: 164, h: 30,
      value: state.mockRoot,
      placeholder: "example.go.th",
      ariaLabel: "Mockup root domain for discovery",
      btnText: "Find",
      btnClass: "teal",
      onLiveInput: (val) => {
        state.mockRoot = val;
        state.mockSource = "recon";
        const display = "*." + cleanHostDisplay(val, "example.go.th");
        if (targetHostEl) targetHostEl.textContent = display;
        if (targetModeEl) targetModeEl.textContent = "Discovered TLS hosts";
      },
      onSubmit: (val) => {
        state.mockRoot = String(val || "").trim() || "example.go.th";
        state.mockSource = "recon";
        state.playing = true;
        state.wfWalkthrough = false;
        renderAll();
      }
    });

    // Policy Verdict composite card (5 policy pills inside)
    const policyOn = isNodeOn("wf-policy");
    const pg = svgEl("g", {
      class: "fs-node" + (activeStep && policyOn ? " is-highlighted" : "") + (!policyOn ? " is-dimmed" : ""),
      "data-node-id": "wf-policy"
    });
    pg.appendChild(svgEl("rect", {
      x: 754, y: 60, width: 168, height: 164,
      class: "fs-node-card",
      stroke: COLORS.purple
    }));
    pg.appendChild(svgEl("rect", {
      x: 755, y: 61, width: 166, height: 4, rx: 2, fill: COLORS.purple
    }));
    pg.appendChild(svgEl("text", { x: 766, y: 82, class: "fs-node-title" }, "5 Policy Levels"));
    const levels = [
      { label: "● PQ-only", color: COLORS.purple },
      { label: "● Hybrid-only", color: COLORS.green },
      { label: "● Hybrid-preferred", color: COLORS.yellow },
      { label: "● Client-driven", color: COLORS.orange },
      { label: "● Classical Only", color: COLORS.red }
    ];
    levels.forEach((lv, i) => {
      const py = 93 + i * 24;
      pg.appendChild(svgEl("rect", {
        x: 764, y: py, width: 148, height: 19, rx: 6,
        fill: lv.color, opacity: "0.12"
      }));
      pg.appendChild(svgEl("text", {
        x: 772, y: py + 13,
        class: "fs-pill-text",
        fill: lv.color
      }, lv.label));
    });
    pg.addEventListener("click", () => jumpWorkflowStep(2));
    layerNodes.appendChild(pg);

    drawNodeCard(layerNodes, {
      id: "wf-cbom", x: 550, y: 310, w: 176, h: 118,
      title: "CycloneDX 1.6 CBOM",
      lines: ["4 asset types + OIDs", "nistQuantumSecurityLevel", "All Ciphers · Hash · Chains", "sbomify & CBOMkit ready"],
      badge: "Level-3 CBOM JSON",
      badgeColor: COLORS.green,
      accentStroke: COLORS.green,
      highlighted: activeStep && isNodeOn("wf-cbom"),
      dimmed: !isNodeOn("wf-cbom"),
      onClick: () => jumpWorkflowStep(4)
    });

    drawNodeCard(layerNodes, {
      id: "wf-pdf", x: 742, y: 310, w: 176, h: 118,
      title: "Assessment Report",
      lines: ["English A4 PDF report", "PQC, TLS & Weak Ciphers", "Domain, host or selection", "Executive & audit ready"],
      badge: "Download Report",
      badgeColor: COLORS.purple,
      accentStroke: COLORS.purple,
      highlighted: activeStep && isNodeOn("wf-pdf"),
      dimmed: !isNodeOn("wf-pdf"),
      onClick: () => jumpWorkflowStep(4)
    });

    // Flow Paths
    drawFlowPath(layerPaths, layerLabels, {
      id: "wf-f1", d: "M 216 112 L 268 112",
      color: COLORS.amber, arrowKey: "amber", active: isFlowOn("wf-f1"),
      speed: 85, packets: 1
    });
    drawFlowPath(layerPaths, layerLabels, {
      id: "wf-f2", d: "M 216 306 C 244 306, 240 130, 268 130",
      color: COLORS.teal, arrowKey: "teal", active: isFlowOn("wf-f2"),
      speed: 95, packets: 2
    });
    drawFlowPath(layerPaths, layerLabels, {
      id: "wf-f3", d: "M 381 152 L 381 180",
      color: COLORS.blue, arrowKey: "blue", active: isFlowOn("wf-f3"),
      speed: 75, packets: 1
    });
    drawFlowPath(layerPaths, layerLabels, {
      id: "wf-f4", d: "M 490 218 C 518 218, 518 122, 544 122",
      color: COLORS.green, arrowKey: "green", active: isFlowOn("wf-f4"),
      speed: 105, packets: 2,
      label: "ML-KEM Probes", labelPos: [518, 110]
    });
    drawFlowPath(layerPaths, layerLabels, {
      id: "wf-f5", d: "M 548 162 C 518 162, 518 252, 494 252",
      color: COLORS.amber, arrowKey: "amber", dashed: true, active: isFlowOn("wf-f5"),
      speed: 95, packets: 2,
      label: "HRR / Certs", labelPos: [518, 244]
    });
    drawFlowPath(layerPaths, layerLabels, {
      id: "wf-f6", d: "M 708 138 L 750 138",
      color: COLORS.purple, arrowKey: "purple", active: isFlowOn("wf-f6"),
      speed: 80, packets: 1
    });
    drawFlowPath(layerPaths, layerLabels, {
      id: "wf-f7", d: "M 381 290 L 381 322",
      color: COLORS.blue, arrowKey: "blue", active: isFlowOn("wf-f7"),
      speed: 75, packets: 1
    });
    drawFlowPath(layerPaths, layerLabels, {
      id: "wf-f8", d: "M 490 366 L 546 366",
      color: COLORS.green, arrowKey: "green", active: isFlowOn("wf-f8"),
      speed: 90, packets: 2
    });
    drawFlowPath(layerPaths, layerLabels, {
      id: "wf-f9", d: "M 490 394 C 566 394, 616 444, 830 444 L 830 432",
      color: COLORS.purple, arrowKey: "purple", active: isFlowOn("wf-f9"),
      speed: 120, packets: 2
    });
  }

  /* ------------------------------------------------------------------------
     SVG Renderer 2: 3-Level PQC Policy Probing (Live Target Simulator)
     ------------------------------------------------------------------------ */
  function renderProbingSvg(svg) {
    svg.innerHTML = "";
    svg.setAttribute("viewBox", "0 0 920 470");
    buildArrowDefs(svg);

    const prof = PROBE_PROFILES[state.probeProfile];
    const isDark = document.documentElement.getAttribute("data-theme") !== "light";

    const layerZones = svgEl("g");
    const layerPaths = svgEl("g");
    const layerNodes = svgEl("g");
    const layerLabels = svgEl("g");
    const layerPackets = svgEl("g", { class: "fs-packet-layer" });
    svg.appendChild(layerZones);
    svg.appendChild(layerPaths);
    svg.appendChild(layerNodes);
    svg.appendChild(layerLabels);
    svg.appendChild(layerPackets);

    // Zones
    drawZone(layerZones, {
      x: 16, y: 20, w: 224, h: 430,
      label: "OpenSSL 3.5.7 Probe Engine",
      fill: isDark ? "rgba(0,113,227,0.09)" : "rgba(239,246,255,0.75)",
      stroke: "#0071E3"
    });

    const targetStroke = COLORS[prof.tone] || COLORS.blue;
    const targetFillLight = {
      red: "rgba(254,242,242,0.85)",
      orange: "rgba(255,247,237,0.85)",
      yellow: "rgba(254,252,232,0.88)",
      amber: "rgba(255,251,235,0.85)",
      blue: "rgba(239,246,255,0.85)",
      green: "rgba(240,253,244,0.85)",
      purple: "rgba(245,243,255,0.88)"
    }[prof.tone];
    const targetFillDark = {
      red: "rgba(228,0,43,0.1)",
      orange: "rgba(234,88,12,0.11)",
      yellow: "rgba(202,138,4,0.12)",
      amber: "rgba(217,119,6,0.1)",
      blue: "rgba(0,113,227,0.11)",
      green: "rgba(22,163,74,0.1)",
      purple: "rgba(124,58,237,0.13)"
    }[prof.tone];

    drawZone(layerZones, {
      x: 324, y: 46, w: 264, h: 378,
      label: "Simulated Target Server (:443)",
      fill: isDark ? targetFillDark : targetFillLight,
      stroke: targetStroke,
      dashed: true
    });

    drawZone(layerZones, {
      x: 668, y: 20, w: 236, h: 430,
      label: "Classified Policy Verdict",
      fill: isDark ? "rgba(100,116,139,0.09)" : "rgba(248,250,252,0.85)",
      stroke: "#64748B"
    });

    // Left: 4 Probes
    drawNodeCard(layerNodes, {
      id: "p2-p1", x: 30, y: 56, w: 196, h: 88,
      title: "Probe 1 · PQC-Only Offer",
      lines: ["11 FIPS 203 ML-KEM groups", "Hybrid + Pure MLKEM 512–1024"],
      badge: prof.p1.label,
      badgeColor: prof.p1.color,
      accentStroke: prof.p1.color,
      highlighted: prof.p1.active,
      dimmed: !prof.p1.active
    });

    drawNodeCard(layerNodes, {
      id: "p2-p2", x: 30, y: 154, w: 196, h: 88,
      title: "Probe 2 · Classical First",
      lines: ["X25519:P-256:P-384 BEFORE", "PQC to test Server HRR priority"],
      badge: prof.p2.label,
      badgeColor: prof.p2.color,
      accentStroke: prof.p2.active ? prof.p2.color : COLORS.slate,
      highlighted: prof.p2.active,
      dimmed: !prof.p2.active
    });

    drawNodeCard(layerNodes, {
      id: "p2-p3", x: 30, y: 252, w: 196, h: 88,
      title: "Probe 3 · Classical-Only",
      lines: ["X25519 · P-256 · P-384", "P-521 · ffdhe2048 fallback"],
      badge: prof.p3.label,
      badgeColor: prof.p3.color,
      accentStroke: prof.p3.active ? prof.p3.color : COLORS.slate,
      highlighted: prof.p3.active,
      dimmed: !prof.p3.active
    });

    drawNodeCard(layerNodes, {
      id: "p2-p4", x: 30, y: 350, w: 196, h: 88,
      title: "Probe 4 · Hybrid-Only",
      lines: ["Separates PQ-only vs Hybrid-only", "(runs only if Probe 3 rejected)"],
      badge: prof.p4.label,
      badgeColor: prof.p4.color,
      accentStroke: prof.p4.active ? prof.p4.color : COLORS.slate,
      highlighted: prof.p4.active,
      dimmed: !prof.p4.active
    });

    // Center: Target TLS Server Detail Card
    const tg = svgEl("g", { class: "fs-node is-highlighted", "data-node-id": "p2-target" });
    tg.appendChild(svgEl("rect", {
      x: 340, y: 66, width: 232, height: 356,
      class: "fs-node-card",
      stroke: targetStroke,
      "stroke-width": "2.2"
    }));
    tg.appendChild(svgEl("rect", {
      x: 341, y: 67, width: 230, height: 5, rx: 2, fill: targetStroke
    }));
    const displayedServerName = state.mockTargetCustomized
      ? cleanHostDisplay(state.mockTarget, prof.serverName) + ":443"
      : prof.serverName;
    tg.appendChild(svgEl("text", { x: 356, y: 92, class: "fs-node-title" }, displayedServerName));
    addWrappedText(tg, 356, 108, prof.serverConfig, "fs-node-sub", 13.5);

    // Inside target card: 4 probe reaction rows
    const reactions = [
      { title: "On Probe 1 (PQC-Only):", data: prof.p1, y: 142 },
      { title: "On Probe 2 (Classical First):", data: prof.p2, y: 208 },
      { title: "On Probe 3 (Classical-Only):", data: prof.p3, y: 274 },
      { title: "On Probe 4 (Hybrid-Only):", data: prof.p4, y: 340 }
    ];
    reactions.forEach((r) => {
      const box = svgEl("rect", {
        x: 354, y: r.y, width: 204, height: 58, rx: 9,
        fill: r.data.active ? r.data.color : COLORS.slate,
        opacity: r.data.active ? "0.11" : "0.06",
        stroke: r.data.active ? r.data.color : "rgba(100,116,139,0.22)",
        "stroke-width": r.data.active ? "1.3" : "1"
      });
      tg.appendChild(box);
      tg.appendChild(svgEl("text", {
        x: 364, y: r.y + 17,
        class: "fs-node-sub",
        "font-weight": "600"
      }, r.title));
      tg.appendChild(svgEl("text", {
        x: 364, y: r.y + 34,
        class: "fs-pill-text",
        fill: r.data.active ? r.data.color : COLORS.slate,
        "font-size": "11"
      }, r.data.label));
      tg.appendChild(svgEl("text", {
        x: 364, y: r.y + 48,
        class: "fs-node-sub",
        "font-size": "9.6"
      }, r.data.detail));
    });
    layerNodes.appendChild(tg);

    // Right: 5 Clickable Policy Verdict Cards
    const verdicts = [
      { id: "pv-none",   key: "none",              y: 56,  title: "Classical Only",   sub: "No PQC · Legacy TLS only",         color: COLORS.red },
      { id: "pv-client", key: "client_preference", y: 134, title: "Client-driven",    sub: "Follows client group order",       color: COLORS.orange },
      { id: "pv-server", key: "server_preference", y: 212, title: "Hybrid-preferred", sub: "Server HRR · Legacy fallback OK",  color: COLORS.yellow },
      { id: "pv-hybrid", key: "hybrid_only",       y: 290, title: "Hybrid-only",      sub: "Strict Hybrid · Rejects legacy",   color: COLORS.green },
      { id: "pv-pq",     key: "pq_only",           y: 368, title: "PQ-only",          sub: "Pure ML-KEM · Rejects Hybrid/ECC", color: COLORS.purple }
    ];

    let activeVerdictY = 247;
    verdicts.forEach((v) => {
      const winner = v.key === prof.id;
      if (winner) activeVerdictY = v.y + 35;
      drawNodeCard(layerNodes, {
        id: v.id, x: 682, y: v.y, w: 208, h: 70,
        title: (winner ? "✓ " : "") + v.title,
        lines: [v.sub],
        badge: winner ? "ACTIVE VERDICT" : "Click to simulate",
        badgeColor: winner ? v.color : COLORS.slate,
        accentStroke: v.color,
        highlighted: winner,
        dimmed: !winner,
        onClick: () => selectProbeProfile(v.key, false)
      });
    });

    // Animated Paths: Probes -> Target
    const colorKeyFor = (hex) => {
      return Object.keys(COLORS).find((k) => COLORS[k] === hex) || "blue";
    };

    drawFlowPath(layerPaths, layerLabels, {
      id: "p2-f1", d: "M 226 100 C 282 100, 286 170, 336 170",
      color: prof.p1.color, arrowKey: colorKeyFor(prof.p1.color),
      active: prof.p1.active, speed: 95, packets: 2,
      label: "Probe 1", labelPos: [280, 124]
    });
    drawFlowPath(layerPaths, layerLabels, {
      id: "p2-f2", d: "M 226 198 C 282 198, 286 236, 336 236",
      color: prof.p2.active ? prof.p2.color : COLORS.slate,
      arrowKey: colorKeyFor(prof.p2.active ? prof.p2.color : COLORS.slate),
      dashed: prof.p2.status === "hrr",
      active: prof.p2.active, speed: 95, packets: 2,
      label: prof.p2.status === "hrr" ? "Probe 2 · HRR" : "Probe 2",
      labelPos: [280, 206]
    });
    drawFlowPath(layerPaths, layerLabels, {
      id: "p2-f3", d: "M 226 296 C 282 296, 286 302, 336 302",
      color: prof.p3.active ? prof.p3.color : COLORS.slate,
      arrowKey: colorKeyFor(prof.p3.active ? prof.p3.color : COLORS.slate),
      active: prof.p3.active, speed: 95, packets: 2,
      label: "Probe 3", labelPos: [280, 288]
    });
    drawFlowPath(layerPaths, layerLabels, {
      id: "p2-f4", d: "M 226 394 C 282 394, 286 368, 336 368",
      color: prof.p4.active ? prof.p4.color : COLORS.slate,
      arrowKey: colorKeyFor(prof.p4.active ? prof.p4.color : COLORS.slate),
      active: prof.p4.active, speed: 95, packets: 2,
      label: "Probe 4", labelPos: [280, 386]
    });

    // Animated Path: Target -> Winning Verdict
    drawFlowPath(layerPaths, layerLabels, {
      id: "p2-fout", d: "M 572 244 C 626 244, 626 " + activeVerdictY + ", 678 " + activeVerdictY,
      color: prof.outColor, arrowKey: colorKeyFor(prof.outColor),
      active: true, speed: 110, packets: 3,
      label: prof.outLabel, labelPos: [626, Math.round((244 + activeVerdictY) / 2) - 14]
    });
  }

  /* ------------------------------------------------------------------------
     SVG Renderer 3: Subdomain Discovery (Cloud: Dual Engine | Self-Host: XC Recon)
     ------------------------------------------------------------------------ */
  function renderDiscoverySvg(svg) {
    svg.innerHTML = "";
    svg.setAttribute("viewBox", "0 0 920 470");
    buildArrowDefs(svg);

    const selfHost = isSelfHostMode();
    const discSteps = getActiveDiscoverySteps();
    const clampedStep = Math.max(0, Math.min(discSteps.length - 1, state.discStep));
    const activeStep = state.discWalkthrough ? discSteps[clampedStep] : null;
    const mode = selfHost ? "heyhack" : (activeStep ? activeStep.mode : state.discMode);
    const isDark = document.documentElement.getAttribute("data-theme") !== "light";

    const isNodeOn = (id) => {
      if (activeStep) return activeStep.nodes.indexOf(id) !== -1;
      if (selfHost || mode === "both") return true;
      if (id === "d3-input" || id === "d3-select" || id === "d3-batch") return true;
      if (mode === "native") return id.indexOf("d3-s") === 0 || id === "d3-nat-out";
      if (mode === "heyhack") return id === "d3-vault" || id === "d3-hh-api";
      return true;
    };

    const isFlowOn = (id) => {
      if (activeStep) return activeStep.flows.indexOf(id) !== -1;
      if (selfHost || mode === "both") return true;
      if (id === "d3-f-sel-batch") return true;
      if (mode === "native") return id === "d3-f-in-nat" || id.indexOf("d3-f-n") === 0 || id === "d3-f-nat-sel";
      if (mode === "heyhack") return id === "d3-f-in-hh" || id === "d3-f-hh1" || id === "d3-f-hh-sel";
      return true;
    };

    const layerZones = svgEl("g");
    const layerPaths = svgEl("g");
    const layerNodes = svgEl("g");
    const layerLabels = svgEl("g");
    const layerPackets = svgEl("g", { class: "fs-packet-layer" });
    svg.appendChild(layerZones);
    svg.appendChild(layerPaths);
    svg.appendChild(layerNodes);
    svg.appendChild(layerLabels);
    svg.appendChild(layerPackets);

    if (selfHost) {
      // Self-Hosted Edition: Clean centered 3-zone XC Recon (BYOK) diagram
      drawZone(layerZones, {
        x: 16, y: 112, w: 168, h: 246,
        label: "1. Root Domain",
        fill: isDark ? "rgba(0,113,227,0.09)" : "rgba(239,246,255,0.75)",
        stroke: "#0071E3"
      });
      drawZone(layerZones, {
        x: 208, y: 112, w: 488, h: 246,
        label: "2. XC Recon External EASM (Per-User BYOK)",
        fill: isDark ? "rgba(124,58,237,0.09)" : "rgba(245,243,255,0.76)",
        stroke: "#7C3AED"
      });
      drawZone(layerZones, {
        x: 720, y: 84, w: 184, h: 302,
        label: "3. Batch CBOM Handoff",
        fill: isDark ? "rgba(217,119,6,0.09)" : "rgba(255,247,237,0.78)",
        stroke: "#D97706"
      });

      const shInputCard = drawNodeCard(layerNodes, {
        id: "d3-input", x: 24, y: 164, w: 152, h: 158,
        title: "Authorized Root",
        lines: ["Enter root domain:"],
        badge: "Custom Port(s)",
        badgeColor: COLORS.blue,
        accentStroke: COLORS.blue,
        highlighted: activeStep && isNodeOn("d3-input"),
        dimmed: !isNodeOn("d3-input"),
        onClick: () => jumpDiscoveryStep(0)
      });
      shInputCard.appendChild(svgEl("text", { x: 36, y: 266, class: "fs-node-sub" }, "Ports: 443, 8443, etc."));
      shInputCard.appendChild(svgEl("text", { x: 36, y: 280, class: "fs-node-sub" }, "Scoped authorization"));
      appendMockInput(shInputCard, {
        x: 34, y: 214, w: 132, h: 28,
        value: state.mockRoot,
        placeholder: "example.go.th",
        ariaLabel: "Mockup root domain",
        btnText: "Go",
        btnClass: "blue",
        onLiveInput: (val) => { state.mockRoot = val; },
        onSubmit: (val) => {
          state.mockRoot = String(val || "").trim() || "example.go.th";
          state.playing = true;
          renderAll();
        }
      });

      drawNodeCard(layerNodes, {
        id: "d3-vault", x: 226, y: 176, w: 204, h: 134,
        title: "Per-User BYOK Vault",
        lines: ["AES-128-CBC + HMAC-SHA256", "30-day automatic key expiry", "Encrypted at rest in /data", "Test or revoke key anytime"],
        badge: "Encrypted Vault",
        badgeColor: COLORS.purple,
        accentStroke: COLORS.purple,
        highlighted: activeStep && isNodeOn("d3-vault"),
        dimmed: !isNodeOn("d3-vault"),
        onClick: () => jumpDiscoveryStep(1)
      });

      drawNodeCard(layerNodes, {
        id: "d3-hh-api", x: 462, y: 176, w: 218, h: 134,
        title: "XC Recon Cloud API",
        lines: ["Deep EASM subdomain scan", "Import previous scan history", "Custom TLS port support", "Choose local or remote delete"],
        badge: "External EASM",
        badgeColor: COLORS.purple,
        accentStroke: COLORS.purple,
        highlighted: activeStep && isNodeOn("d3-hh-api"),
        dimmed: !isNodeOn("d3-hh-api"),
        onClick: () => jumpDiscoveryStep(1)
      });

      drawNodeCard(layerNodes, {
        id: "d3-select", x: 734, y: 132, w: 156, h: 106,
        title: "Select Endpoints",
        lines: ["Individual or Select All", "Per-port endpoint rows", "Live selection preserved"],
        badge: "Select All / Custom",
        badgeColor: COLORS.amber,
        accentStroke: COLORS.amber,
        highlighted: activeStep && isNodeOn("d3-select"),
        dimmed: !isNodeOn("d3-select"),
        onClick: () => jumpDiscoveryStep(2)
      });

      drawNodeCard(layerNodes, {
        id: "d3-batch", x: 734, y: 262, w: 156, h: 106,
        title: "Batch CBOM Queue",
        lines: ["Up to 5,000 endpoints", "4 parallel TLS workers", "Streams to Inventory"],
        badge: "Generate CBOM",
        badgeColor: COLORS.blue,
        accentStroke: COLORS.blue,
        highlighted: activeStep && isNodeOn("d3-batch"),
        dimmed: !isNodeOn("d3-batch"),
        onClick: () => jumpDiscoveryStep(2)
      });

      drawFlowPath(layerPaths, layerLabels, {
        id: "d3-f-in-hh", d: "M 176 243 L 222 243",
        color: COLORS.purple, arrowKey: "purple", active: isFlowOn("d3-f-in-hh"),
        speed: 85, packets: 2
      });
      drawFlowPath(layerPaths, layerLabels, {
        id: "d3-f-hh1", d: "M 430 243 L 458 243",
        color: COLORS.purple, arrowKey: "purple", dashed: true, active: isFlowOn("d3-f-hh1"),
        speed: 85, packets: 1,
        label: "Encrypted Key", labelPos: [444, 224]
      });
      drawFlowPath(layerPaths, layerLabels, {
        id: "d3-f-hh-sel", d: "M 680 243 C 708 243, 708 186, 730 186",
        color: COLORS.purple, arrowKey: "purple", active: isFlowOn("d3-f-hh-sel"),
        speed: 95, packets: 2
      });
      drawFlowPath(layerPaths, layerLabels, {
        id: "d3-f-sel-batch", d: "M 812 238 L 812 258",
        color: COLORS.amber, arrowKey: "amber", active: isFlowOn("d3-f-sel-batch"),
        speed: 75, packets: 1
      });
      return;
    }

    // Zones
    drawZone(layerZones, {
      x: 16, y: 120, w: 168, h: 226,
      label: "Root Domain",
      fill: isDark ? "rgba(0,113,227,0.09)" : "rgba(239,246,255,0.75)",
      stroke: "#0071E3"
    });
    drawZone(layerZones, {
      x: 208, y: 20, w: 488, h: 228,
      label: "Built-in Fast Recon (Active · Zero API Key)",
      fill: isDark ? "rgba(22,163,74,0.09)" : "rgba(240,253,244,0.82)",
      stroke: "#16A34A"
    });
    drawZone(layerZones, {
      x: 208, y: 268, w: 488, h: 182,
      label: "XC Recon External EASM (Active · Per-User BYOK)",
      fill: isDark ? "rgba(124,58,237,0.09)" : "rgba(245,243,255,0.76)",
      stroke: "#7C3AED"
    });
    drawZone(layerZones, {
      x: 720, y: 92, w: 184, h: 286,
      label: "Batch CBOM Handoff",
      fill: isDark ? "rgba(217,119,6,0.09)" : "rgba(255,247,237,0.78)",
      stroke: "#D97706"
    });

    // Left Input with live mockup root-domain input
    const d3InputCard = drawNodeCard(layerNodes, {
      id: "d3-input", x: 24, y: 164, w: 152, h: 158,
      title: "Authorized Root",
      lines: ["Enter root domain:"],
      badge: "Custom Port(s)",
      badgeColor: COLORS.blue,
      accentStroke: COLORS.blue,
      highlighted: isNodeOn("d3-input"),
      dimmed: !isNodeOn("d3-input"),
      onClick: () => jumpDiscoveryStep(0)
    });
    d3InputCard.appendChild(svgEl("text", { x: 36, y: 266, class: "fs-node-sub" }, "Ports: 443, 8443, etc."));
    d3InputCard.appendChild(svgEl("text", { x: 36, y: 280, class: "fs-node-sub" }, "Fast Recon or BYOK"));
    appendMockInput(d3InputCard, {
      x: 34, y: 214, w: 132, h: 28,
      value: state.mockRoot,
      placeholder: "example.go.th",
      ariaLabel: "Mockup root domain",
      btnText: "Go",
      btnClass: "blue",
      onLiveInput: (val) => {
        state.mockRoot = val;
      },
      onSubmit: (val) => {
        state.mockRoot = String(val || "").trim() || "example.go.th";
        state.playing = true;
        renderAll();
      }
    });

    // Built-in Fast Recon 4-Stage Pipeline
    drawNodeCard(layerNodes, {
      id: "d3-s1", x: 224, y: 64, w: 144, h: 78,
      title: "1. CT Logs & OSINT",
      lines: ["crt.sh · CertSpotter", "HackerTarget · RapidDNS"],
      badge: "4 Parallel Sources",
      badgeColor: COLORS.green,
      accentStroke: COLORS.green,
      highlighted: isNodeOn("d3-s1"),
      dimmed: !isNodeOn("d3-s1"),
      onClick: () => jumpDiscoveryStep(1)
    });

    drawNodeCard(layerNodes, {
      id: "d3-s2", x: 384, y: 64, w: 144, h: 78,
      title: "2. Smart DNS Brute",
      lines: ["Wildcard DNS check", "190+ corp/gov wordlist"],
      badge: "Zero Noise",
      badgeColor: COLORS.green,
      accentStroke: COLORS.green,
      highlighted: isNodeOn("d3-s2"),
      dimmed: !isNodeOn("d3-s2"),
      onClick: () => jumpDiscoveryStep(1)
    });

    drawNodeCard(layerNodes, {
      id: "d3-s3", x: 224, y: 156, w: 144, h: 78,
      title: "3. TLS Port Probe",
      lines: ["Concurrent TCP/TLS", "443 & custom ports"],
      badge: "Live HTTPS Only",
      badgeColor: COLORS.teal,
      accentStroke: COLORS.teal,
      highlighted: isNodeOn("d3-s3"),
      dimmed: !isNodeOn("d3-s3"),
      onClick: () => jumpDiscoveryStep(1)
    });

    drawNodeCard(layerNodes, {
      id: "d3-s4", x: 384, y: 156, w: 144, h: 78,
      title: "4. TLS SAN Mining",
      lines: ["Extracts extra FQDNs", "from cert SAN fields"],
      badge: "Auto-Expansion",
      badgeColor: COLORS.teal,
      accentStroke: COLORS.teal,
      highlighted: isNodeOn("d3-s4"),
      dimmed: !isNodeOn("d3-s4"),
      onClick: () => jumpDiscoveryStep(1)
    });

    drawNodeCard(layerNodes, {
      id: "d3-nat-out", x: 544, y: 92, w: 138, h: 118,
      title: "Local Results",
      lines: ["Finishes in ~15–25s", "No API key needed", "Stored in local DB"],
      badge: "Zero External Keys",
      badgeColor: COLORS.green,
      accentStroke: COLORS.green,
      highlighted: isNodeOn("d3-nat-out"),
      dimmed: !isNodeOn("d3-nat-out"),
      onClick: () => jumpDiscoveryStep(1)
    });

    // XC Recon BYOK Pipeline
    drawNodeCard(layerNodes, {
      id: "d3-vault", x: 226, y: 314, w: 204, h: 116,
      title: "Per-User BYOK Vault",
      lines: ["AES-128-CBC + HMAC-SHA256", "30-day automatic key expiry", "Isolated per user account"],
      badge: "Encrypted Vault",
      badgeColor: COLORS.purple,
      accentStroke: COLORS.purple,
      highlighted: isNodeOn("d3-vault"),
      dimmed: !isNodeOn("d3-vault"),
      onClick: () => jumpDiscoveryStep(2)
    });

    drawNodeCard(layerNodes, {
      id: "d3-hh-api", x: 462, y: 314, w: 218, h: 116,
      title: "XC Recon Cloud API",
      lines: ["Deep EASM subdomain scan", "Import previous scan history", "Choose local or remote delete"],
      badge: "External EASM",
      badgeColor: COLORS.purple,
      accentStroke: COLORS.purple,
      highlighted: isNodeOn("d3-hh-api"),
      dimmed: !isNodeOn("d3-hh-api"),
      onClick: () => jumpDiscoveryStep(2)
    });

    // Right Handoff
    drawNodeCard(layerNodes, {
      id: "d3-select", x: 734, y: 136, w: 156, h: 102,
      title: "Select Endpoints",
      lines: ["Individual or Select All", "Per-port endpoint rows", "Live selection preserved"],
      badge: "Select All / Custom",
      badgeColor: COLORS.amber,
      accentStroke: COLORS.amber,
      highlighted: isNodeOn("d3-select"),
      dimmed: !isNodeOn("d3-select"),
      onClick: () => jumpDiscoveryStep(3)
    });

    drawNodeCard(layerNodes, {
      id: "d3-batch", x: 734, y: 260, w: 156, h: 102,
      title: "Batch CBOM Queue",
      lines: ["Up to 5,000 endpoints", "4 parallel TLS workers", "Streams to Inventory"],
      badge: "Generate CBOM",
      badgeColor: COLORS.blue,
      accentStroke: COLORS.blue,
      highlighted: isNodeOn("d3-batch"),
      dimmed: !isNodeOn("d3-batch"),
      onClick: () => jumpDiscoveryStep(3)
    });

    // Paths
    drawFlowPath(layerPaths, layerLabels, {
      id: "d3-f-in-nat", d: "M 176 210 C 198 210, 196 102, 220 102",
      color: COLORS.green, arrowKey: "green", active: isFlowOn("d3-f-in-nat"),
      speed: 95, packets: 2
    });
    drawFlowPath(layerPaths, layerLabels, {
      id: "d3-f-n1", d: "M 368 102 L 380 102",
      color: COLORS.green, arrowKey: "green", active: isFlowOn("d3-f-n1"),
      speed: 75, packets: 1
    });
    drawFlowPath(layerPaths, layerLabels, {
      id: "d3-f-n2", d: "M 296 142 L 296 152",
      color: COLORS.teal, arrowKey: "teal", active: isFlowOn("d3-f-n2"),
      speed: 75, packets: 1
    });
    drawFlowPath(layerPaths, layerLabels, {
      id: "d3-f-n3", d: "M 368 195 L 380 195",
      color: COLORS.teal, arrowKey: "teal", active: isFlowOn("d3-f-n3"),
      speed: 75, packets: 1
    });
    drawFlowPath(layerPaths, layerLabels, {
      id: "d3-f-n4", d: "M 528 150 L 540 150",
      color: COLORS.green, arrowKey: "green", active: isFlowOn("d3-f-n4"),
      speed: 75, packets: 1
    });
    drawFlowPath(layerPaths, layerLabels, {
      id: "d3-f-nat-sel", d: "M 682 150 C 708 150, 708 182, 730 182",
      color: COLORS.green, arrowKey: "green", active: isFlowOn("d3-f-nat-sel"),
      speed: 95, packets: 2
    });

    drawFlowPath(layerPaths, layerLabels, {
      id: "d3-f-in-hh", d: "M 176 274 C 198 274, 198 372, 222 372",
      color: COLORS.purple, arrowKey: "purple", active: isFlowOn("d3-f-in-hh"),
      speed: 95, packets: 2
    });
    drawFlowPath(layerPaths, layerLabels, {
      id: "d3-f-hh1", d: "M 430 372 L 458 372",
      color: COLORS.purple, arrowKey: "purple", dashed: true, active: isFlowOn("d3-f-hh1"),
      speed: 85, packets: 1,
      label: "Encrypted Key", labelPos: [444, 355]
    });
    drawFlowPath(layerPaths, layerLabels, {
      id: "d3-f-hh-sel", d: "M 680 372 C 708 372, 708 206, 730 206",
      color: COLORS.purple, arrowKey: "purple", active: isFlowOn("d3-f-hh-sel"),
      speed: 105, packets: 2
    });
    drawFlowPath(layerPaths, layerLabels, {
      id: "d3-f-sel-batch", d: "M 812 238 L 812 256",
      color: COLORS.amber, arrowKey: "amber", active: isFlowOn("d3-f-sel-batch"),
      speed: 75, packets: 1
    });
  }

  /* ------------------------------------------------------------------------
     Tab 4 Renderer: NIST Quantum Security Levels Reference Table (0–5)
     ------------------------------------------------------------------------ */
  function renderNistReferenceView(container) {
    container.innerHTML = "";

    const tableCard = el("div", { className: "fs-nist-table-card" });
    const wrap = el("div", { className: "fs-nist-table-wrap" });
    const table = el("table", { className: "fs-nist-table" });

    const thead = el("thead");
    const headTr = el("tr");
    ["NIST Level", "NIST Security Benchmark", "Standard Algorithms", "Seen in CBOM JSON?"].forEach((h) => {
      headTr.appendChild(el("th", null, h));
    });
    thead.appendChild(headTr);
    table.appendChild(thead);

    const tbody = el("tbody");
    NIST_LEVEL_ROWS.forEach((row) => {
      const tr = el("tr", row.recommended ? { className: "is-recommended" } : null);

      const tdLvl = el("td");
      tdLvl.appendChild(el("span", { className: "fs-nist-badge " + row.badgeCls }, "Level " + row.level));
      tr.appendChild(tdLvl);

      const tdBench = el("td");
      tdBench.appendChild(el("strong", null, row.benchmark));
      tr.appendChild(tdBench);

      const tdAlg = el("td");
      const chipsWrap = el("div", { className: "fs-nist-alg-chips" });
      row.algs.forEach((a) => chipsWrap.appendChild(el("span", { className: "fs-nist-alg-chip" }, a)));
      tdAlg.appendChild(chipsWrap);
      if (row.algNote) {
        const note = el("div", { className: "fs-nist-alg-note", style: "margin-top:4px;" }, row.algNote);
        tdAlg.appendChild(note);
      }
      tr.appendChild(tdAlg);

      const tdTls = el("td");
      tdTls.appendChild(el("span", { className: "fs-nist-tls-tag " + row.tlsCls }, row.tlsStatus));
      if (row.tlsNote) {
        tdTls.appendChild(el("div", { style: "font-size:11.5px; color:var(--text-tertiary); margin-top:4px;" }, row.tlsNote));
      }
      tr.appendChild(tdTls);

      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    wrap.appendChild(table);
    tableCard.appendChild(wrap);
    container.appendChild(tableCard);

    // Bottom 2-card summary strip (Odd vs Even + CycloneDX v1.6 JSON example)
    const grid = el("div", { className: "fs-nist-summary-grid" });

    const leftCard = el("div", { className: "fs-nist-info-card" });
    leftCard.appendChild(el("h4", { className: "fs-nist-info-title" }, "Key Takeaways: Odd vs. Even Levels in Level-3 CBOM"));
    const ul = el("ul", { className: "fs-nist-info-list" });
    const li1 = el("li");
    li1.innerHTML = "<strong>Odd levels (1, 3, 5)</strong> benchmark against <strong>AES-128 / 192 / 256</strong> key search — covering all <strong>ML-KEM (FIPS 203)</strong> key exchanges and TLS symmetric ciphers (<code>AES</code>, <code>ChaCha20</code>).";
    const li2 = el("li");
    li2.innerHTML = "<strong>Even levels (2, 4)</strong> benchmark against <strong>SHA-256 / SHA-384</strong> collision search — standalone Hash components in every CBOM emit <code>SHA-256 = Level 2</code> and <code>SHA-384 = Level 4</code> (while no NIST FIPS PQC KEX uses Level 4).";
    const li3 = el("li");
    li3.innerHTML = "<strong>Independent grading in CycloneDX v1.6:</strong> every <code>algorithm</code> component carries its own <code>nistQuantumSecurityLevel</code>, <code>classicalSecurityLevel</code>, and official <strong>OID</strong> — grading Key Exchange, Encryption, Hash Digests, and X.509 Signatures separately.";
    ul.appendChild(li1);
    ul.appendChild(li2);
    ul.appendChild(li3);
    leftCard.appendChild(ul);
    grid.appendChild(leftCard);

    const rightCard = el("div", { className: "fs-nist-info-card" });
    rightCard.appendChild(el("h4", { className: "fs-nist-info-title" }, "Example in CycloneDX v1.6 CBOM (ECMA-424)"));
    const pre = el("pre", { className: "fs-nist-json-pre" });
    pre.innerHTML =
      '"name": "Key Exchange: X25519MLKEM768",\n' +
      '"cryptoProperties": {\n' +
      '  "assetType": "algorithm",\n' +
      '  "oid": "2.16.840.1.101.3.4.4.2",\n' +
      '  "algorithmProperties": {\n' +
      '    "primitive": "kem",\n' +
      '    "parameterSetIdentifier": "768",\n' +
      '    "classicalSecurityLevel": 192,\n' +
      '    <span class="fs-nist-json-hl">"nistQuantumSecurityLevel": 3</span>\n' +
      '  }\n' +
      '}';
    rightCard.appendChild(pre);
    grid.appendChild(rightCard);

    container.appendChild(grid);

    // 3rd Full-Width Reference Card: Exact TLS Groups Tested by the Probe Engine
    const probeCard = el("div", { className: "fs-nist-table-card" });
    const probeWrap = el("div", { className: "fs-nist-table-wrap" });
    const probeTable = el("table", { className: "fs-nist-table" });

    const pHead = el("thead");
    const pHeadTr = el("tr");
    ["Probe Scope", "Exact Groups / Protocols Tested", "Purpose & Design Rationale"].forEach((h) => {
      pHeadTr.appendChild(el("th", null, h));
    });
    pHead.appendChild(pHeadTr);
    probeTable.appendChild(pHead);

    const pBody = el("tbody");
    const probeRows = [
      {
        badge: "PQC Probe (11 Groups)",
        badgeCls: "l3",
        chips: [
          "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "SecP256r1MLKEM512",
          "x25519_mlkem512", "p384_mlkem768", "p521_mlkem1024", "x448_mlkem768",
          "MLKEM768", "MLKEM1024", "MLKEM512"
        ],
        note: "Covers all IETF Hybrid, oqsprovider Hybrid, and Pure NIST FIPS 203 ML-KEM groups over TLS 1.3."
      },
      {
        badge: "Classical Confirmation (5 Groups)",
        badgeCls: "l0",
        chips: ["X25519", "P-256", "P-384", "P-521", "ffdhe2048", "TLS 1.0 / 1.1 / 1.2 / 1.3"],
        note: "Triggered when all 11 ML-KEM groups fail (or in Probe 3) to capture the exact classical group, OID, and legacy TLS exposure."
      },
      {
        badge: "Full CBOM Audit (Level-3)",
        badgeCls: "l5",
        chips: ["All TLS 1.0–1.3 Ciphers", "WEAK / No-FS Flags", "15 Named Groups (+X448, ffdhe3072)", "SHA-256/384/512/1 & MD5", "Dual-Cert ECDSA + RSA Chains"],
        note: "Included automatically in every Generate CBOM run: enumerates every accepted cipher suite in server-preference order, probes all 15 PQC + classical groups, emits Hash OIDs (Levels 0/2/4/5), and extracts complete Leaf → Intermediate → Root X.509 chains."
      },
      {
        badge: "Why ML-KEM Only?",
        badgeCls: "l4",
        chips: ["Excluded: FrodoKEM", "BIKE", "HQC", "KyberDraft00"],
        note: "Production TLS 1.3 PQC standardized on NIST FIPS 203 (ML-KEM). Excluding non-standard experimental KEMs keeps ClientHello compact so legacy firewalls do not drop the handshake."
      }
    ];

    probeRows.forEach((pr) => {
      const tr = el("tr");
      const td1 = el("td");
      td1.appendChild(el("span", { className: "fs-nist-badge " + pr.badgeCls }, pr.badge));
      tr.appendChild(td1);

      const td2 = el("td");
      const cw = el("div", { className: "fs-nist-alg-chips" });
      pr.chips.forEach((c) => cw.appendChild(el("span", { className: "fs-nist-alg-chip" }, c)));
      td2.appendChild(cw);
      tr.appendChild(td2);

      const td3 = el("td");
      td3.textContent = pr.note;
      tr.appendChild(td3);
      pBody.appendChild(tr);
    });

    probeTable.appendChild(pBody);
    probeWrap.appendChild(probeTable);
    probeCard.appendChild(probeWrap);
    container.appendChild(probeCard);
  }

  /* ------------------------------------------------------------------------
     Smooth 60fps Packet Animation Engine (SVG getPointAtLength)
     ------------------------------------------------------------------------ */
  let animFrameId = null;
  let lastTick = 0;
  let animPackets = [];

  function rebuildPackets(svg) {
    animPackets = [];
    const layer = svg.querySelector(".fs-packet-layer");
    if (!layer) return;
    layer.innerHTML = "";

    const paths = svg.querySelectorAll('.fs-flow-path[data-active="true"]');
    paths.forEach((p) => {
      let totalLen = 0;
      try {
        totalLen = p.getTotalLength();
      } catch (_) {
        return;
      }
      if (!totalLen || totalLen < 12) return;

      const count = Math.max(1, parseInt(p.getAttribute("data-packets") || "2", 10));
      const speed = parseFloat(p.getAttribute("data-speed") || "95");
      const color = p.getAttribute("data-color") || COLORS.blue;

      for (let i = 0; i < count; i++) {
        const g = svgEl("g");
        const halo = svgEl("circle", {
          r: "6.5",
          fill: color,
          opacity: "0.24"
        });
        const dot = svgEl("circle", {
          r: "3.6",
          fill: color,
          stroke: "#FFFFFF",
          "stroke-width": "1.2"
        });
        g.appendChild(halo);
        g.appendChild(dot);
        layer.appendChild(g);

        animPackets.push({
          path: p,
          node: g,
          totalLen: totalLen,
          speed: speed,
          offset: (totalLen / count) * i
        });
      }
    });

    positionPackets(0);
  }

  function positionPackets(dtSec) {
    for (let i = 0; i < animPackets.length; i++) {
      const pk = animPackets[i];
      pk.offset = (pk.offset + pk.speed * dtSec) % pk.totalLen;
      try {
        const pt = pk.path.getPointAtLength(pk.offset);
        pk.node.setAttribute("transform", "translate(" + pt.x.toFixed(1) + "," + pt.y.toFixed(1) + ")");
      } catch (_) {}
    }
  }

  function animLoop(ts) {
    const panel = document.querySelector('[data-panel="guide"]');
    const isVisible = panel && !panel.hidden;
    if (isVisible && state.playing && animPackets.length > 0) {
      if (!lastTick) lastTick = ts;
      const dt = Math.min(0.05, (ts - lastTick) / 1000);
      lastTick = ts;
      positionPackets(dt);
    } else {
      lastTick = 0;
    }
    animFrameId = window.requestAnimationFrame(animLoop);
  }

  /* ------------------------------------------------------------------------
     UI Update & Rendering
     ------------------------------------------------------------------------ */
  function getScenarioMeta() {
    if (state.scenario === "workflow") {
      if (state.wfWalkthrough) {
        const s = WORKFLOW_STEPS[state.wfStep];
        return {
          headline: "Harvest now, decrypt later. Which endpoints are ready?",
          subtitle: "Discover TLS assets across any port, run full ML-KEM & TLS 1.0–1.3 cipher/certificate audits, classify server policy, and export CycloneDX 1.6 CBOMs.",
          kicker: s.kicker,
          title: s.title,
          accent: s.accent,
          paragraphs: s.paragraphs,
          calloutLabel: s.calloutLabel,
          callout: s.callout,
          totalSteps: WORKFLOW_STEPS.length,
          currentStep: state.wfStep,
          inWalkthrough: true
        };
      }
      return {
        headline: "Harvest now, decrypt later. Which endpoints are ready?",
        subtitle: "Discover TLS assets across any port, run full ML-KEM & TLS 1.0–1.3 cipher/certificate audits, classify server policy, and export CycloneDX 1.6 CBOMs.",
        kicker: "END-TO-END PLATFORM",
        title: "PQC Readiness & CBOM Generator",
        accent: "red",
        paragraphs: [
          "<strong>Cryptographic Bill of Materials (CBOM) Generator</strong> actively assesses internet-facing and internal TLS endpoints across standard or custom ports for Post-Quantum Cryptography (NIST FIPS 203 ML-KEM) readiness and deprecated TLS 1.0/1.1 exposure.",
          "Every <strong>Generate CBOM</strong> run performs a full SSL Labs-grade Level-3 audit — enumerating all TLS 1.0–1.3 cipher suites with <code>WEAK</code> flags, 15 Named Groups, Hash OIDs, and Dual-Cert ECDSA+RSA chains — then exports <strong>CycloneDX v1.6 CBOM JSON</strong> and <strong>Executive A4 PDF reports</strong>."
        ],
        calloutLabel: "INTERACTIVE PRESENTATION TIP",
        callout: "Click any component in the diagram to inspect that stage, or launch the 5-step Guided Walkthrough below.",
        totalSteps: WORKFLOW_STEPS.length,
        currentStep: state.wfStep,
        inWalkthrough: false
      };
    }

    if (state.scenario === "probing") {
      const p = PROBE_PROFILES[state.probeProfile];
      const idx = PROBE_ORDER.indexOf(state.probeProfile);
      return {
        headline: 'Not all "PQC-enabled" servers behave the same.',
        subtitle: "Toggle a target server profile below to see how up to 4 active TLS 1.3 probes distinguish PQ-only, Hybrid-only, Hybrid-preferred, Client-driven, and Classical Only.",
        kicker: p.kicker,
        title: p.title,
        accent: p.accent,
        paragraphs: p.paragraphs,
        calloutLabel: p.calloutLabel,
        callout: p.callout,
        totalSteps: PROBE_ORDER.length,
        currentStep: idx,
        inWalkthrough: state.probeWalkthrough
      };
    }

    if (state.scenario === "nist") {
      return {
        headline: "What is nistQuantumSecurityLevel (0–5)?",
        subtitle: "Standardized CycloneDX v1.6 (ECMA-424) grading scale mapping every TLS algorithm to NIST Post-Quantum Cryptography security categories.",
        kicker: "CYCLONEDX v1.6 · REFERENCE GUIDE",
        title: "NIST Quantum Security Levels",
        accent: "green",
        paragraphs: [
          "<code>nistQuantumSecurityLevel</code> is a standardized integer (<strong>0–5</strong>) defined in <strong>OWASP CycloneDX v1.6 (ECMA-424)</strong> so automated security tools, GRC platforms, and auditors can immediately tell whether an algorithm is quantum-safe without guessing from algorithm names.",
          "<strong>Level 0</strong> flags quantum-vulnerable classical cryptography (RSA, ECDSA, X25519, ECDHE). <strong>Levels 1–5</strong> map directly to NIST PQC security strength categories, paired alongside <code>classicalSecurityLevel</code> (in bits per NIST SP 800-57)."
        ],
        calloutLabel: "PRESENTATION SUMMARY",
        callout: "TLS Key Exchange (ML-KEM) & symmetric ciphers use odd levels (1, 3, 5). Standalone Hash digests in CBOM JSON emit even levels (SHA-256 = Level 2, SHA-384 = Level 4)."
      };
    }

    // discovery
    const selfHost = isSelfHostMode();
    const discSteps = getActiveDiscoverySteps();
    const discStepIdx = Math.max(0, Math.min(discSteps.length - 1, state.discStep));
    if (state.discWalkthrough) {
      const s = discSteps[discStepIdx];
      return {
        headline: "You cannot migrate cryptography you have not discovered.",
        subtitle: selfHost
          ? "Use XC Recon (Per-User BYOK) inside Generate CBOM to map subdomains and custom TLS ports across your root domain."
          : "Choose Built-in Fast Recon (Zero API Key) or XC Recon (BYOK) inside Generate CBOM to map subdomains and custom TLS ports.",
        kicker: s.kicker,
        title: s.title,
        accent: s.accent,
        paragraphs: s.paragraphs,
        calloutLabel: s.calloutLabel,
        callout: s.callout,
        totalSteps: discSteps.length,
        currentStep: discStepIdx,
        inWalkthrough: true
      };
    }
    if (selfHost) {
      return {
        headline: "You cannot migrate cryptography you have not discovered.",
        subtitle: "Use XC Recon (Per-User BYOK) inside Generate CBOM to map subdomains and custom TLS ports across your root domain.",
        kicker: "SURFACE DISCOVERY",
        title: "XC Recon (Per-User Encrypted BYOK)",
        accent: "purple",
        paragraphs: [
          "<strong>XC Recon (BYOK)</strong> connects to external EASM deep discovery using your personal API key — never a shared embedded secret.",
          "Keys are encrypted at rest with <strong>AES-128-CBC + HMAC-SHA256</strong> with a 30-day automatic expiry, supporting custom TLS ports, prior scan imports, and 1-click batch handoff up to <strong>5,000 endpoints</strong>."
        ],
        calloutLabel: "SEAMLESS HANDOFF",
        callout: "Every discovered HTTPS endpoint can be batch-assessed for ML-KEM readiness in a single click.",
        totalSteps: discSteps.length,
        currentStep: discStepIdx,
        inWalkthrough: false
      };
    }
    const modeHeadline = state.discMode === "native"
      ? "Built-in Fast Recon (Zero Key · Active)"
      : state.discMode === "heyhack"
        ? "XC Recon (Per-User Encrypted BYOK)"
        : "Dual-Engine Subdomain Discovery";
    const modeParagraphs = state.discMode === "native"
      ? [
          "<strong>Built-in Fast Recon</strong> runs immediately with <strong>zero external API keys</strong> — combining 4 parallel CT Log &amp; OSINT feeds, wildcard-safe Smart DNS, custom TLS port probing, and TLS SAN mining in ~15–25 seconds.",
          "Ideal for instant discovery directly from the workspace."
        ]
      : state.discMode === "heyhack"
        ? [
            "<strong>XC Recon (BYOK)</strong> connects to external EASM deep discovery using each analyst's own API key — never a shared server secret.",
            "Keys are encrypted at rest with <strong>AES-128-CBC + HMAC-SHA256</strong> with a 30-day automatic expiry, supporting custom ports, prior scan imports, and scoped delete."
          ]
        : [
            "<strong>Subdomain Discovery</strong> lives directly inside <code>Generate CBOM</code> with both <strong>Built-in Fast Recon (Zero Key)</strong> and <strong>XC Recon (BYOK)</strong>.",
            "Selected endpoints stay preserved during live status updates and flow straight into the 5,000-target parallel CBOM assessment queue."
          ];
    return {
      headline: "You cannot migrate cryptography you have not discovered.",
      subtitle: "Choose Built-in Fast Recon (Zero API Key) or XC Recon (BYOK) inside Generate CBOM to map subdomains and custom TLS ports.",
      kicker: "SURFACE DISCOVERY",
      title: modeHeadline,
      accent: state.discMode === "heyhack" ? "purple" : "green",
      paragraphs: modeParagraphs,
      calloutLabel: "SEAMLESS HANDOFF",
      callout: "Every discovered HTTPS endpoint can be batch-assessed for ML-KEM readiness in a single click.",
      totalSteps: discSteps.length,
      currentStep: discStepIdx,
      inWalkthrough: false
    };
  }

  function renderLegend(container) {
    container.innerHTML = "";
    const addSection = (txt) => container.appendChild(el("div", { className: "fs-legend-section" }, txt));
    const addDotItem = (color, txt) => {
      const row = el("div", { className: "fs-legend-item" });
      const d = el("span", { className: "fs-legend-dot" });
      d.style.background = color;
      row.appendChild(d);
      row.appendChild(document.createTextNode(txt));
      container.appendChild(row);
    };
    const addLineItem = (color, txt, dashed) => {
      const row = el("div", { className: "fs-legend-item" });
      const l = el("span", { className: "fs-legend-line" + (dashed ? " dashed" : "") });
      l.style.color = color;
      row.appendChild(l);
      row.appendChild(document.createTextNode(txt));
      container.appendChild(row);
    };

    if (state.scenario === "workflow") {
      addSection("Zones");
      addDotItem(COLORS.amber, "Input & XC Recon");
      addDotItem(COLORS.blue, "PQC CBOM Engine");
      addDotItem(COLORS.slate, "Target TLS Ports");
      addDotItem(COLORS.green, "CBOM & Report Output");
      addSection("Flows");
      addLineItem(COLORS.green, "ML-KEM Hybrid Probe", false);
      addLineItem(COLORS.amber, "HRR / Cert Response", true);
      addLineItem(COLORS.purple, "Verdict & Reports", false);
    } else if (state.scenario === "probing") {
      addSection("Inventory Filter Levels");
      addDotItem(COLORS.purple, "PQ-only");
      addDotItem(COLORS.green, "Hybrid-only");
      addDotItem(COLORS.yellow, "Hybrid-preferred");
      addDotItem(COLORS.orange, "Client-driven");
      addDotItem(COLORS.red, "Classical Only");
      addSection("Tested Groups");
      addDotItem(COLORS.blue, "PQC (11): FIPS 203 ML-KEM");
      addDotItem(COLORS.slate, "Classical (5): X25519 / P-256..521 / ffdhe2048");
      addSection("Probe Signals");
      addLineItem(COLORS.green, "ML-KEM Accepted", false);
      addLineItem(COLORS.yellow, "HelloRetryRequest (HRR)", true);
      addLineItem(COLORS.red, "Handshake Rejected", false);
    } else if (state.scenario === "nist") {
      addSection("NIST Quantum Scale (0–5)");
      addDotItem(COLORS.red, "Level 0: Vulnerable (RSA/ECC)");
      addDotItem(COLORS.blue, "Level 1: ML-KEM-512 / AES-128");
      addDotItem(COLORS.green, "Level 3: ML-KEM-768 (Default)");
      addDotItem(COLORS.teal, "Level 5: ML-KEM-1024 / AES-256");
      addSection("Standards");
      addDotItem(COLORS.purple, "CycloneDX v1.6 (ECMA-424)");
      addDotItem(COLORS.slate, "NIST FIPS 203 & SP 800-57");
    } else if (isSelfHostMode()) {
      addSection("Discovery Pipeline");
      addDotItem(COLORS.blue, "Authorized Root & Ports");
      addDotItem(COLORS.purple, "XC Recon (Per-User BYOK)");
      addDotItem(COLORS.amber, "Batch Queue Handoff");
      addSection("Credentials");
      addLineItem(COLORS.purple, "AES+HMAC BYOK Key", true);
    } else {
      addSection("Discovery Engines");
      addDotItem(COLORS.green, "Built-in Fast Recon (Zero Key)");
      addDotItem(COLORS.purple, "XC Recon (Per-User BYOK)");
      addDotItem(COLORS.amber, "Batch Queue Handoff");
      addSection("Credentials");
      addLineItem(COLORS.purple, "AES+HMAC BYOK Key", true);
    }
  }

  function renderInteractiveBar(container) {
    container.innerHTML = "";
    if (state.scenario === "workflow") {
      container.appendChild(el("span", { className: "fs-interactive-label" }, "Inspect Stage:"));
      const allBtn = el("button", {
        type: "button",
        className: "fs-sim-btn" + (!state.wfWalkthrough ? " active" : ""),
        dataset: { tone: "blue" }
      }, "All Flows");
      allBtn.addEventListener("click", () => {
        state.wfWalkthrough = false;
        renderAll();
      });
      container.appendChild(allBtn);

      WORKFLOW_STEPS.forEach((step, idx) => {
        const isActive = state.wfWalkthrough && state.wfStep === idx;
        const btn = el("button", {
          type: "button",
          className: "fs-sim-btn" + (isActive ? " active" : ""),
          dataset: { tone: step.accent === "purple" ? "blue" : step.accent }
        }, step.shortLabel);
        btn.addEventListener("click", () => jumpWorkflowStep(idx));
        container.appendChild(btn);
      });
      return;
    }

    if (state.scenario === "probing") {
      container.appendChild(el("span", { className: "fs-interactive-label" }, "Simulate Target Server:"));
      PROBE_ORDER.forEach((key) => {
        const p = PROBE_PROFILES[key];
        const btn = el("button", {
          type: "button",
          className: "fs-sim-btn" + (state.probeProfile === key ? " active" : ""),
          dataset: { tone: p.tone }
        });
        const dot = el("span", { className: "fs-sim-dot" });
        dot.style.background = COLORS[p.tone];
        btn.appendChild(dot);
        btn.appendChild(document.createTextNode(p.label));
        btn.addEventListener("click", () => selectProbeProfile(key, false));
        container.appendChild(btn);
      });
      return;
    }

    if (state.scenario === "nist") {
      return;
    }

    // discovery
    if (isSelfHostMode()) {
      container.appendChild(el("span", { className: "fs-interactive-label" }, "Inspect Stage:"));
      const allDiscBtn = el("button", {
        type: "button",
        className: "fs-sim-btn" + (!state.discWalkthrough ? " active" : ""),
        dataset: { tone: "blue" }
      }, "All Flows");
      allDiscBtn.addEventListener("click", () => {
        state.discWalkthrough = false;
        renderAll();
      });
      container.appendChild(allDiscBtn);
      DISCOVERY_STEPS_SELFHOST.forEach((step, idx) => {
        const active = state.discWalkthrough && state.discStep === idx;
        const btn = el("button", {
          type: "button",
          className: "fs-sim-btn" + (active ? " active" : ""),
          dataset: { tone: step.accent === "purple" ? "blue" : step.accent }
        }, step.shortLabel);
        btn.addEventListener("click", () => jumpDiscoveryStep(idx));
        container.appendChild(btn);
      });
      return;
    }

    container.appendChild(el("span", { className: "fs-interactive-label" }, "Discovery Engine:"));
    const modes = [
      { key: "native",  label: "⚡ Built-in Fast Recon (Zero Key)", tone: "green" },
      { key: "heyhack", label: "🔑 XC Recon (BYOK)",                tone: "blue" },
      { key: "both",    label: "Compare Both Pipelines",            tone: "amber" }
    ];
    modes.forEach((m) => {
      const active = !state.discWalkthrough && state.discMode === m.key;
      const btn = el("button", {
        type: "button",
        className: "fs-sim-btn" + (active ? " active" : ""),
        dataset: { tone: m.tone }
      }, m.label);
      btn.addEventListener("click", () => {
        state.discWalkthrough = false;
        state.discMode = m.key;
        renderAll();
      });
      container.appendChild(btn);
    });
  }

  /* ------------------------------------------------------------------------
     State Actions
     ------------------------------------------------------------------------ */
  function jumpWorkflowStep(idx) {
    state.scenario = "workflow";
    state.wfWalkthrough = true;
    state.wfStep = Math.max(0, Math.min(WORKFLOW_STEPS.length - 1, idx));
    state.narrativeCollapsed = false;
    renderAll();
  }

  function selectProbeProfile(key, keepWalkthrough) {
    if (!PROBE_PROFILES[key]) return;
    state.scenario = "probing";
    state.probeProfile = key;
    if (!keepWalkthrough) state.probeWalkthrough = false;
    renderAll();
  }

  function jumpDiscoveryStep(idx) {
    const steps = getActiveDiscoverySteps();
    state.scenario = "discovery";
    state.discWalkthrough = true;
    state.discStep = Math.max(0, Math.min(steps.length - 1, idx));
    state.narrativeCollapsed = false;
    renderAll();
  }

  function startWalkthrough() {
    state.narrativeCollapsed = false;
    if (state.scenario === "workflow") {
      state.wfWalkthrough = true;
      state.wfStep = 0;
    } else if (state.scenario === "probing") {
      state.probeWalkthrough = true;
      state.probeProfile = PROBE_ORDER[0];
    } else if (state.scenario === "discovery") {
      state.discWalkthrough = true;
      state.discStep = 0;
    }
    renderAll();
  }

  function showFullDiagram() {
    if (state.scenario === "workflow") {
      state.wfWalkthrough = false;
    } else if (state.scenario === "probing") {
      state.probeWalkthrough = false;
    } else if (state.scenario === "discovery") {
      state.discWalkthrough = false;
      state.discMode = "both";
    }
    renderAll();
  }

  function stepDelta(delta) {
    if (state.scenario === "workflow") {
      state.wfWalkthrough = true;
      state.wfStep = Math.max(0, Math.min(WORKFLOW_STEPS.length - 1, state.wfStep + delta));
    } else if (state.scenario === "probing") {
      const idx = PROBE_ORDER.indexOf(state.probeProfile);
      const next = Math.max(0, Math.min(PROBE_ORDER.length - 1, idx + delta));
      state.probeProfile = PROBE_ORDER[next];
    } else if (state.scenario === "discovery") {
      const steps = getActiveDiscoverySteps();
      state.discWalkthrough = true;
      state.discStep = Math.max(0, Math.min(steps.length - 1, state.discStep + delta));
    }
    renderAll();
  }

  function resetScenario() {
    state.playing = true;
    state.narrativeCollapsed = false;
    if (state.scenario === "workflow") {
      state.wfWalkthrough = false;
      state.wfStep = 0;
      state.mockTarget = "www.example.go.th";
      state.mockTargetCustomized = false;
      state.mockRoot = "example.go.th";
      state.mockSource = "direct";
    } else if (state.scenario === "probing") {
      state.probeWalkthrough = false;
      state.probeProfile = "server_preference";
    } else if (state.scenario === "discovery") {
      state.discWalkthrough = false;
      state.discStep = 0;
      state.discMode = "native";
    }
    renderAll();
  }

  function setPresenting(on) {
    state.presenting = Boolean(on);
    document.body.classList.toggle("fs-presenting", state.presenting);
    const btn = document.getElementById("fs-present-btn");
    if (btn) {
      btn.textContent = state.presenting ? "✕ Exit Presentation" : "⛶ Present";
    }
  }

  /* ------------------------------------------------------------------------
     Master Render
     ------------------------------------------------------------------------ */
  function renderAll() {
    const root = document.getElementById("fs-guide-root");
    if (!root) return;

    // Scenario tabs (sync Tab 3 label with Cloud vs Self-Host mode)
    const selfHost = isSelfHostMode();
    root.querySelectorAll(".fs-scenario-tab").forEach((tab) => {
      const sc = tab.getAttribute("data-scenario");
      if (sc === "discovery") {
        tab.textContent = selfHost ? "3. XC Recon Discovery" : "3. Subdomain Discovery";
      }
      const on = sc === state.scenario;
      tab.classList.toggle("active", on);
      tab.setAttribute("aria-selected", on ? "true" : "false");
    });

    const isRefTable = state.scenario === "nist";

    // Play/Pause & Reset buttons (hidden on static Reference Table tab)
    const playBtn = document.getElementById("fs-play-btn");
    if (playBtn) {
      playBtn.hidden = isRefTable;
      playBtn.textContent = state.playing ? "⏸ Pause flow" : "▶ Play flow";
      playBtn.classList.toggle("paused", !state.playing);
    }
    const resetBtn = document.getElementById("fs-reset-btn");
    if (resetBtn) resetBtn.hidden = isRefTable;

    // Stage collapse state
    const stage = document.getElementById("fs-stage");
    const narrativeCard = document.getElementById("fs-narrative-card");
    const reopenBtn = document.getElementById("fs-reopen-narrative");
    if (stage && narrativeCard && reopenBtn) {
      stage.classList.toggle("narrative-collapsed", state.narrativeCollapsed);
      narrativeCard.hidden = state.narrativeCollapsed;
      reopenBtn.hidden = !state.narrativeCollapsed;
    }

    // Metadata & Narrative Card
    const meta = getScenarioMeta();
    const headlineEl = document.getElementById("fs-headline");
    const subtitleEl = document.getElementById("fs-subtitle");
    if (headlineEl) headlineEl.textContent = meta.headline;
    if (subtitleEl) subtitleEl.textContent = meta.subtitle;

    if (narrativeCard) {
      narrativeCard.setAttribute("data-accent", meta.accent);
    }
    const kickerEl = document.getElementById("fs-kicker");
    const titleEl = document.getElementById("fs-narrative-title");
    const bodyEl = document.getElementById("fs-narrative-body");
    if (kickerEl) kickerEl.textContent = meta.kicker;
    if (titleEl) titleEl.textContent = meta.title;
    if (bodyEl) {
      bodyEl.innerHTML = "";
      meta.paragraphs.forEach((html) => {
        const p = document.createElement("p");
        p.innerHTML = html;
        bodyEl.appendChild(p);
      });
      if (meta.callout) {
        const box = el("div", { className: "fs-callout-box" });
        box.appendChild(el("div", { className: "fs-callout-label" }, meta.calloutLabel || "KEY TAKEAWAY"));
        box.appendChild(document.createTextNode(meta.callout));
        bodyEl.appendChild(box);
      }
    }

    // Step bar inside Narrative Card
    const stepBar = document.getElementById("fs-step-bar");
    const stepDots = document.getElementById("fs-step-dots");
    const prevBtn = document.getElementById("fs-step-prev");
    const nextBtn = document.getElementById("fs-step-next");
    const narrativeFoot = document.getElementById("fs-narrative-foot");
    const showStepBar = !isRefTable && (meta.inWalkthrough || state.scenario === "probing");

    if (narrativeFoot) narrativeFoot.hidden = isRefTable;

    if (stepBar && stepDots && prevBtn && nextBtn) {
      stepBar.hidden = !showStepBar;
      if (showStepBar) {
        stepDots.innerHTML = "";
        for (let i = 0; i < meta.totalSteps; i++) {
          const dot = el("button", {
            type: "button",
            className: "fs-step-dot" + (i === meta.currentStep ? " active" : ""),
            "aria-label": "Go to step " + (i + 1)
          });
          dot.addEventListener("click", () => {
            if (state.scenario === "workflow") jumpWorkflowStep(i);
            else if (state.scenario === "probing") selectProbeProfile(PROBE_ORDER[i], state.probeWalkthrough);
            else jumpDiscoveryStep(i);
          });
          stepDots.appendChild(dot);
        }
        prevBtn.disabled = meta.currentStep <= 0;
        nextBtn.disabled = meta.currentStep >= meta.totalSteps - 1;
      }
    }

    // Walkthrough CTA button
    const wtBtn = document.getElementById("fs-walkthrough-btn");
    if (wtBtn && !isRefTable) {
      wtBtn.classList.toggle("active", meta.inWalkthrough);
      wtBtn.textContent = meta.inWalkthrough
        ? "↺ Restart walkthrough · " + meta.totalSteps + " steps"
        : "▶ Guided walkthrough · " + meta.totalSteps + " steps";
    }

    // Interactive Control Strip & Legend (diagram scenarios only)
    const bar = document.getElementById("fs-interactive-bar");
    if (bar) {
      bar.hidden = isRefTable;
      if (!isRefTable) renderInteractiveBar(bar);
    }

    const legendCard = document.getElementById("fs-legend-card");
    if (legendCard) legendCard.hidden = isRefTable;

    const legendBody = document.getElementById("fs-legend-body");
    if (legendBody && !isRefTable) {
      legendBody.hidden = !state.legendOpen;
      renderLegend(legendBody);
    }

    // Toggle between Animated SVG Diagram vs Structured Reference Table
    const svgFrame = document.getElementById("fs-svg-frame");
    const canvasHint = document.getElementById("fs-canvas-hint");
    const nistRef = document.getElementById("fs-nist-ref");
    if (svgFrame) svgFrame.hidden = isRefTable;
    if (canvasHint) canvasHint.hidden = isRefTable;
    if (nistRef) {
      nistRef.hidden = !isRefTable;
      if (isRefTable) renderNistReferenceView(nistRef);
    }

    // SVG Diagram
    const svg = document.getElementById("fs-diagram-svg");
    if (svg && !isRefTable) {
      if (state.scenario === "workflow") renderWorkflowSvg(svg);
      else if (state.scenario === "probing") renderProbingSvg(svg);
      else renderDiscoverySvg(svg);
      rebuildPackets(svg);
    } else if (isRefTable) {
      animPackets = [];
    }
  }

  /* ------------------------------------------------------------------------
     Initialization & Event Wiring
     ------------------------------------------------------------------------ */
  function initGuide() {
    const root = document.getElementById("fs-guide-root");
    if (!root) return;

    root.querySelectorAll(".fs-scenario-tab").forEach((tab) => {
      tab.addEventListener("click", () => {
        const sc = tab.getAttribute("data-scenario");
        if (!sc || sc === state.scenario) return;
        state.scenario = sc;
        renderAll();
      });
    });

    const playBtn = document.getElementById("fs-play-btn");
    if (playBtn) {
      playBtn.addEventListener("click", () => {
        state.playing = !state.playing;
        renderAll();
      });
    }

    const resetBtn = document.getElementById("fs-reset-btn");
    if (resetBtn) resetBtn.addEventListener("click", resetScenario);

    const presentBtn = document.getElementById("fs-present-btn");
    if (presentBtn) {
      presentBtn.addEventListener("click", () => setPresenting(!state.presenting));
    }

    const collapseBtn = document.getElementById("fs-collapse-narrative");
    if (collapseBtn) {
      collapseBtn.addEventListener("click", () => {
        state.narrativeCollapsed = true;
        renderAll();
      });
    }

    const reopenBtn = document.getElementById("fs-reopen-narrative");
    if (reopenBtn) {
      reopenBtn.addEventListener("click", () => {
        state.narrativeCollapsed = false;
        renderAll();
      });
    }

    const wtBtn = document.getElementById("fs-walkthrough-btn");
    if (wtBtn) wtBtn.addEventListener("click", startWalkthrough);

    const fullBtn = document.getElementById("fs-full-btn");
    if (fullBtn) fullBtn.addEventListener("click", showFullDiagram);

    const prevBtn = document.getElementById("fs-step-prev");
    if (prevBtn) prevBtn.addEventListener("click", () => stepDelta(-1));

    const nextBtn = document.getElementById("fs-step-next");
    if (nextBtn) nextBtn.addEventListener("click", () => stepDelta(1));

    const legendToggle = document.getElementById("fs-legend-toggle");
    if (legendToggle) {
      legendToggle.addEventListener("click", () => {
        state.legendOpen = !state.legendOpen;
        const chev = document.getElementById("fs-legend-chevron");
        if (chev) chev.textContent = state.legendOpen ? "▾" : "▸";
        renderAll();
      });
    }

    // Re-render when standalone-mode class or theme changes
    document.addEventListener("wss:modechange", () => renderAll());
    const themeObserver = new MutationObserver(() => renderAll());
    themeObserver.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ["data-theme"]
    });

    // Exit presentation mode if user navigates away from guide tab
    document.addEventListener("wss:navchange", (ev) => {
      const view = ev && ev.detail ? ev.detail.view : "";
      document.body.classList.toggle("fs-guide-active", view === "guide");
      if (view !== "guide" && state.presenting) {
        setPresenting(false);
      }
      if (view === "guide") {
        renderAll();
      }
    });

    const initialPanel = document.querySelector('[data-panel="guide"]');
    if (initialPanel && !initialPanel.hidden) {
      document.body.classList.add("fs-guide-active");
    }

    // Keyboard shortcuts when How It Works is active
    document.addEventListener("keydown", (ev) => {
      const panel = document.querySelector('[data-panel="guide"]');
      if (!panel || panel.hidden) return;
      const tag = (ev.target && ev.target.tagName) ? ev.target.tagName.toUpperCase() : "";
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;

      if (ev.key === "Escape" && state.presenting) {
        setPresenting(false);
      } else if (ev.key === "ArrowRight") {
        ev.preventDefault();
        stepDelta(1);
      } else if (ev.key === "ArrowLeft") {
        ev.preventDefault();
        stepDelta(-1);
      } else if (ev.key === " " && !ev.ctrlKey && !ev.metaKey) {
        ev.preventDefault();
        state.playing = !state.playing;
        renderAll();
      }
    });

    renderAll();
    if (!animFrameId) {
      animFrameId = window.requestAnimationFrame(animLoop);
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initGuide);
  } else {
    initGuide();
  }
})();
