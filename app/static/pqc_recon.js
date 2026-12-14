(function () {
  'use strict';
  const form = document.getElementById('recon-form');
  const button = document.getElementById('recon-submit');
  const importButton = document.getElementById('recon-import');
  const domain = document.getElementById('recon-domain');
  const portsInput = document.getElementById('recon-ports');
  const message = document.getElementById('recon-message');
  const container = document.getElementById('recon-jobs');
  const panel = document.getElementById('scan-subview-recon') || document.querySelector('[data-panel="recon"]');
  const outerScanPanel = document.querySelector('[data-panel="scan"]');

  // Delete Scope Modal elements
  const deleteModal = document.getElementById('recon-delete-modal');
  const deleteDomainEl = document.getElementById('recon-delete-domain');
  const deleteLocalBtn = document.getElementById('recon-delete-local-btn');
  const deleteBothBtn = document.getElementById('recon-delete-both-btn');
  const deleteCancelBtn = document.getElementById('recon-delete-cancel-btn');
  const deleteCloseBtn = document.getElementById('recon-delete-close');
  let pendingDeleteJob = null;

  function isReconVisible() {
    if (!panel || panel.hidden) return false;
    if (outerScanPanel && outerScanPanel.hidden) return false;
    return true;
  }

  // Mode radio controls & BYOK UI elements
  const modeNativeRadio = document.getElementById('recon-mode-native');
  const modeHeyhackRadio = document.getElementById('recon-mode-heyhack');
  const modeNativeLabel = document.getElementById('recon-mode-native-label');
  const modeHeyhackLabel = document.getElementById('recon-mode-heyhack-label');
  const modeHeyhackBadge = document.getElementById('recon-mode-heyhack-badge');

  const byokStatusPill = document.getElementById('byok-status-pill');
  const byokToggleBtn = document.getElementById('byok-toggle-btn');
  const byokPanel = document.getElementById('byok-config-panel');
  const byokInput = document.getElementById('byok-key-input');
  const byokTestBtn = document.getElementById('byok-test-btn');
  const byokSaveBtn = document.getElementById('byok-save-btn');
  const byokRemoveBtn = document.getElementById('byok-remove-btn');
  const byokMessage = document.getElementById('byok-message');

  let busy = false;
  let loading = false;
  let nativeAvailable = !document.body.classList.contains('standalone-mode');
  let selectedMode = nativeAvailable ? 'native' : 'heyhack';
  let byokConfigured = false;
  let byokUpdatedAt = null;
  let heyhackAvailable = false;
  const expandedJobs = new Set();
  const selectedUrisByJob = new Map();

  function updateWaitingIndicator() {
    message.classList.toggle('recon-waiting', busy || loading);
  }

  function getLabel(status) {
    const dict = {
      queued: 'Queued',
      starting: 'Starting',
      running: 'Running Discovery...',
      deleting: 'Deleting',
      completed: 'Completed',
      error: 'Failed'
    };
    return dict[status] || status;
  }

  function element(tag, text, parent) {
    const node = document.createElement(tag);
    if (text !== undefined) node.textContent = text;
    if (parent) parent.appendChild(node);
    return node;
  }

  async function request(path, options = {}) {
    options.credentials = 'same-origin';
    options.headers = {
      ...(options.headers || {}),
      'Accept': 'application/json',
      'X-Requested-With': 'XMLHttpRequest'
    };
    const response = await fetch(path, options);
    const text = await response.text();
    let data;
    try {
      data = JSON.parse(text);
    } catch (e) {
      const m = text.match(/Support ID(?: is)?:?\s*([a-f0-9-]+)/i);
      if (m) throw new Error(`WAF Blocked (Support ID: ${m[1]})`);
      if (text.trim().startsWith('<') || response.status >= 500) {
        throw new Error(`Discovery service request failed (HTTP ${response.status}). Please try again.`);
      }
      throw new Error(`Unexpected response (HTTP ${response.status})`);
    }
    if (!response.ok) throw new Error(data.error || 'Discovery request failed');
    if (data.error) throw new Error(data.error);
    return data;
  }

  function setByokMessage(text, isError = false, isSuccess = false) {
    if (!byokMessage) return;
    byokMessage.textContent = text || '';
    byokMessage.style.color = isError
      ? 'var(--danger)'
      : (isSuccess ? 'var(--green)' : 'var(--text-secondary)');
  }

  function syncModeAndByokUi() {
    const modeGrid = modeHeyhackLabel ? modeHeyhackLabel.closest('.recon-mode-grid') : null;
    const tabReconSpan = document.querySelector('#scan-tab-recon span');
    const cardEyebrow = document.querySelector('#recon-discovery-card .eyebrow');
    const cardTitle = document.querySelector('#recon-discovery-card h2');
    const cardDesc = document.querySelector('#recon-discovery-card .card-header .safe-note');

    if (!nativeAvailable) {
      selectedMode = 'heyhack';
      if (modeHeyhackRadio) modeHeyhackRadio.checked = true;
      if (modeNativeRadio) {
        modeNativeRadio.checked = false;
        modeNativeRadio.disabled = true;
      }
      if (modeNativeLabel) modeNativeLabel.hidden = true;
      if (modeGrid) modeGrid.classList.add('single-engine');
      if (tabReconSpan) tabReconSpan.textContent = 'XC Recon';
      if (cardEyebrow) cardEyebrow.textContent = 'SUBDOMAIN DISCOVERY · XC RECON (BYOK)';
      if (cardTitle) cardTitle.textContent = 'XC Recon Discovery';
      if (cardDesc) cardDesc.textContent = 'Discover subdomains and HTTPS endpoints using your personal XC Recon API key (BYOK), then queue selected endpoints directly for PQC & CBOM assessment.';
    } else {
      if (modeNativeLabel) modeNativeLabel.hidden = false;
      if (modeGrid) modeGrid.classList.remove('single-engine');
      if (tabReconSpan) tabReconSpan.textContent = 'Subdomain Discovery';
      if (cardEyebrow) cardEyebrow.textContent = 'SUBDOMAIN DISCOVERY · BUILT-IN FAST RECON & XC RECON (BYOK)';
      if (cardTitle) cardTitle.textContent = 'Subdomain Discovery';
      if (cardDesc) cardDesc.innerHTML = 'Discover live subdomains and HTTPS endpoints using <strong>Built-in Fast Recon</strong> (zero API key required) or <strong>XC Recon (BYOK)</strong>, then queue selected endpoints directly for PQC &amp; CBOM assessment.';
      if (modeNativeRadio) {
        modeNativeRadio.disabled = false;
      }
      if (modeHeyhackRadio && modeHeyhackRadio.checked) {
        selectedMode = 'heyhack';
      } else {
        selectedMode = 'native';
        if (modeNativeRadio) modeNativeRadio.checked = true;
      }
    }
    if (modeNativeLabel) modeNativeLabel.classList.toggle('active', selectedMode === 'native');
    if (modeHeyhackLabel) modeHeyhackLabel.classList.toggle('active', selectedMode === 'heyhack');

    if (byokStatusPill) {
      if (byokConfigured) {
        byokStatusPill.textContent = 'XC Recon BYOK: Active';
        byokStatusPill.className = 'policy-pill enforced';
      } else {
        byokStatusPill.textContent = 'XC Recon BYOK: Not Set';
        byokStatusPill.className = 'policy-pill classical';
      }
    }

    if (modeHeyhackBadge) {
      if (byokConfigured) {
        modeHeyhackBadge.textContent = 'BYOK Ready';
        modeHeyhackBadge.className = 'policy-pill enforced';
      } else {
        modeHeyhackBadge.textContent = 'BYOK Key Needed';
        modeHeyhackBadge.className = 'policy-pill client';
      }
    }

    if (byokRemoveBtn) {
      byokRemoveBtn.classList.toggle('hidden', !byokConfigured);
    }

    const isHeyhack = selectedMode === 'heyhack';
    const canRunCurrentMode = isHeyhack ? heyhackAvailable : true;
    if (domain) domain.disabled = !canRunCurrentMode || busy;
    if (portsInput) portsInput.disabled = !canRunCurrentMode || busy;
    if (button) {
      button.disabled = !canRunCurrentMode || busy;
      button.textContent = isHeyhack ? 'Start XC Recon Discovery' : 'Start Fast Recon Discovery';
    }
    if (importButton) {
      importButton.classList.toggle('hidden', !isHeyhack);
      importButton.disabled = !heyhackAvailable || busy;
    }

    if (isHeyhack && !heyhackAvailable) {
      if (byokPanel && byokPanel.classList.contains('hidden')) {
        byokPanel.classList.remove('hidden');
      }
      setMessage(
        nativeAvailable
          ? 'Please configure your XC Recon API Key (BYOK) above, or switch to Built-in Fast Recon (Zero Key).'
          : 'Please configure your XC Recon API Key (BYOK) above to start discovery.',
        true
      );
    } else if (message.textContent.includes('Please configure your XC Recon API Key')) {
      setMessage('');
    }
  }

  if (modeNativeRadio) {
    modeNativeRadio.addEventListener('change', syncModeAndByokUi);
  }
  if (modeHeyhackRadio) {
    modeHeyhackRadio.addEventListener('change', syncModeAndByokUi);
  }

  if (byokToggleBtn && byokPanel) {
    byokToggleBtn.addEventListener('click', () => {
      byokPanel.classList.toggle('hidden');
      if (!byokPanel.classList.contains('hidden') && byokInput) {
        byokInput.focus();
      }
    });
  }

  if (byokTestBtn) {
    byokTestBtn.addEventListener('click', async () => {
      const rawKey = byokInput ? byokInput.value.trim() : '';
      if (!rawKey) {
        setByokMessage('Please enter an XC Recon API key to test.', true, false);
        return;
      }
      byokTestBtn.disabled = true;
      setByokMessage('Testing XC Recon API key...', false, false);
      try {
        const res = await request('/api/recon/key/test', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ key: rawKey })
        });
        if (res.valid || res.ok) {
          setByokMessage('✓ XC Recon API key is valid! Click "Verify & Save Key" to store it.', false, true);
        } else {
          setByokMessage(res.error || 'Invalid XC Recon API key.', true, false);
        }
      } catch (err) {
        setByokMessage(err.message || 'Failed to test XC Recon API key.', true, false);
      } finally {
        byokTestBtn.disabled = false;
      }
    });
  }

  if (byokSaveBtn) {
    byokSaveBtn.addEventListener('click', async () => {
      const rawKey = byokInput ? byokInput.value.trim() : '';
      if (!rawKey) {
        setByokMessage('Please enter an XC Recon API key before saving.', true, false);
        return;
      }
      byokSaveBtn.disabled = true;
      setByokMessage('Verifying and encrypting your XC Recon API key...', false, false);
      try {
        const res = await request('/api/recon/key', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ key: rawKey })
        });
        byokConfigured = Boolean(res.configured);
        byokUpdatedAt = res.updated_at || null;
        heyhackAvailable = true;
        if (byokInput) byokInput.value = '';
        setByokMessage('✓ XC Recon BYOK key verified and saved (encrypted).', false, true);
        syncModeAndByokUi();
      } catch (err) {
        setByokMessage(err.message || 'Failed to save XC Recon API key.', true, false);
      } finally {
        byokSaveBtn.disabled = false;
      }
    });
  }

  if (byokRemoveBtn) {
    byokRemoveBtn.addEventListener('click', async () => {
      if (!window.confirm('Remove your saved XC Recon BYOK API key?')) return;
      byokRemoveBtn.disabled = true;
      setByokMessage('Removing saved XC Recon API key...', false, false);
      try {
        await request('/api/recon/key', { method: 'DELETE' });
        byokConfigured = false;
        byokUpdatedAt = null;
        heyhackAvailable = false;
        await refresh();
        setByokMessage('Saved XC Recon API key removed.', false, false);
      } catch (err) {
        setByokMessage(err.message || 'Failed to remove key.', true, false);
      } finally {
        byokRemoveBtn.disabled = false;
      }
    });
  }

  let focusedDomain = '';

  async function rescan(job) {
    if (busy) return;
    busy = true;
    focusedDomain = '';
    updateWaitingIndicator();
    const jobMode = job.mode || 'heyhack';
    setMessage(job.error_code === 'asset_not_found' ? 'Creating new Discovery job...' : `Sending Rescan request (${jobMode === 'heyhack' ? 'XC Recon BYOK' : 'Built-in Fast Recon'})...`);
    try {
      await request('/api/pqc/recon/jobs/' + encodeURIComponent(job.id) + '/rescan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode: jobMode })
      });
      setMessage('Rescan job accepted. Tracking progress...');
      await refresh();
    } catch (error) {
      setMessage(error.message);
    } finally {
      busy = false;
      updateWaitingIndicator();
      syncModeAndByokUi();
    }
  }

  async function importExistingForJob(job) {
    if (busy) return;
    busy = true;
    focusedDomain = '';
    updateWaitingIndicator();
    setMessage('Importing previous scan results for ' + job.domain + '...');
    try {
      await request('/api/pqc/recon/import', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ domain: job.domain, ports: job.ports || (portsInput ? portsInput.value : '443'), authorized: true })
      });
      setMessage('Import job accepted. Fetching previous scan results...');
      await refresh();
    } catch (error) {
      setMessage(error.message);
    } finally {
      busy = false;
      updateWaitingIndicator();
      syncModeAndByokUi();
    }
  }

  function closeDeleteModal() {
    pendingDeleteJob = null;
    if (deleteModal) deleteModal.hidden = true;
  }

  function openDeleteModal(job) {
    if (busy || !job) return;
    if (!deleteModal) {
      executeDelete(job, false);
      return;
    }
    pendingDeleteJob = job;
    if (deleteDomainEl) deleteDomainEl.textContent = job.domain || '';
    const hasRemote = job.has_remote_asset !== false && job.mode === 'heyhack';
    if (deleteBothBtn) deleteBothBtn.hidden = !hasRemote;
    deleteModal.hidden = false;
  }

  async function executeDelete(job, deleteRemote) {
    if (busy || !job) return;
    closeDeleteModal();
    busy = true;
    if (focusedDomain === normalizeDomainInput(job.domain)) focusedDomain = '';
    updateWaitingIndicator();
    setMessage(deleteRemote
      ? 'Deleting Discovery job from CBOM Generator and XC Recon...'
      : 'Deleting Discovery job from CBOM Generator...');
    try {
      const qs = deleteRemote ? '?delete_remote=true' : '?delete_remote=false';
      const result = await request('/api/pqc/recon/jobs/' + encodeURIComponent(job.id) + qs, { method: 'DELETE' });
      setMessage(result.provider_deleted
        ? 'Discovery job deleted from CBOM Generator and XC Recon.'
        : (job.mode === 'heyhack'
            ? 'Discovery job deleted from CBOM Generator (kept in XC Recon).'
            : 'Discovery job deleted from CBOM Generator.'));
      expandedJobs.delete(job.id);
      selectedUrisByJob.delete(job.id);
      await refresh();
    } catch (error) {
      setMessage(error.message);
    } finally {
      busy = false;
      updateWaitingIndicator();
      syncModeAndByokUi();
    }
  }

  if (deleteLocalBtn) {
    deleteLocalBtn.addEventListener('click', () => {
      if (pendingDeleteJob) executeDelete(pendingDeleteJob, false);
    });
  }
  if (deleteBothBtn) {
    deleteBothBtn.addEventListener('click', () => {
      if (pendingDeleteJob) executeDelete(pendingDeleteJob, true);
    });
  }
  if (deleteCancelBtn) deleteCancelBtn.addEventListener('click', closeDeleteModal);
  if (deleteCloseBtn) deleteCloseBtn.addEventListener('click', closeDeleteModal);
  if (deleteModal) {
    deleteModal.addEventListener('click', (e) => {
      if (e.target === deleteModal) closeDeleteModal();
    });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && !deleteModal.hidden) closeDeleteModal();
    });
  }

  function remove(job) {
    openDeleteModal(job);
  }

  function normalizeDomainInput(raw) {
    if (!raw || typeof raw !== 'string') return '';
    let cleaned = raw.trim().toLowerCase();
    cleaned = cleaned.replace(/^https?:\/\//i, '');
    cleaned = cleaned.split('/')[0].split('?')[0].split('#')[0];
    cleaned = cleaned.replace(/:\d+$/, '').replace(/\.+$/, '');
    return cleaned;
  }

  function setMessage(text, isWarning = false) {
    message.textContent = text || '';
    message.classList.toggle('recon-warning', Boolean(isWarning && text));
  }

  function focusDomainJobRow(targetDomain) {
    const norm = normalizeDomainInput(targetDomain);
    if (!norm) return null;
    focusedDomain = norm;
    const cards = Array.from(container.querySelectorAll('.recon-job'));
    const match = cards.find(c => (c.dataset.domain || '') === norm);
    if (!match) return null;
    cards.forEach(c => c.classList.remove('recon-job-focused'));
    void match.offsetWidth;
    match.classList.add('recon-job-focused');
    match.scrollIntoView({ behavior: 'smooth', block: 'center' });
    const rescanBtn = match.querySelector('.recon-rescan-btn') || match.querySelector('button');
    if (rescanBtn) {
      setTimeout(() => {
        rescanBtn.focus({ preventScroll: true });
      }, 250);
    } else {
      match.focus({ preventScroll: true });
    }
    return match;
  }

  function render(jobs) {
    container.replaceChildren();
    if (!jobs.length) {
      element('p', 'No Discovery jobs yet', container);
      return;
    }
    jobs.forEach(job => {
      const card = element('article', undefined, container);
      const normDomain = normalizeDomainInput(job.domain);
      card.className = normDomain && normDomain === focusedDomain ? 'recon-job recon-job-focused' : 'recon-job';
      card.dataset.domain = normDomain;
      card.tabIndex = -1;
      const head = element('div', undefined, card);
      head.className = 'recon-heading';

      const titleGroup = element('div', undefined, head);
      titleGroup.style.display = 'flex';
      titleGroup.style.alignItems = 'center';
      titleGroup.style.gap = '8px';
      titleGroup.style.flexWrap = 'wrap';
      element('h3', job.domain, titleGroup);

      const modeBadge = element(
        'span',
        job.mode === 'heyhack' ? '🔑 XC Recon BYOK' : 'Built-in Fast Recon',
        titleGroup
      );
      modeBadge.className = job.mode === 'heyhack' ? 'policy-pill preferred' : 'policy-pill classical';

      if (Array.isArray(job.ports) && job.ports.length) {
        const portBadge = element('span', 'Port ' + job.ports.join(', '), titleGroup);
        portBadge.className = 'mono-chip';
      }

      const waiting = ['queued', 'starting', 'running', 'deleting'].includes(job.status);
      card.setAttribute('aria-busy', waiting ? 'true' : 'false');
      const status = element('span', getLabel(job.status), titleGroup);
      status.className = waiting ? 'recon-job-status recon-waiting' : 'recon-job-status';

      const actions = element('div', undefined, head);
      actions.className = 'recon-job-actions';
      const isAssetExists = job.error_code === 'asset_exists' || (job.error && (
        job.error.includes('already exists in the Discovery service') ||
        job.error.includes('มี asset ของ domain นี้ใน Recon service อยู่แล้ว')
      ));
      if (!waiting) {
        if (isAssetExists) {
          const rescanBtn = element('button', 'Rescan Now', actions);
          rescanBtn.type = 'button';
          rescanBtn.className = 'btn btn-primary btn-sm recon-rescan-btn';
          rescanBtn.addEventListener('click', () => rescan(job));

          const importBtn = element('button', 'Import Previous Results', actions);
          importBtn.type = 'button';
          importBtn.className = 'secondary';
          importBtn.addEventListener('click', () => importExistingForJob(job));
        } else {
          const retry = element('button', job.error_code === 'asset_not_found' ? 'Asset not found — Rescan now' : 'Rescan', actions);
          retry.type = 'button';
          retry.className = 'secondary recon-rescan-btn';
          retry.addEventListener('click', () => rescan(job));
        }
      }
      const deleteButton = element('button', 'Delete Discovery job', actions);
      deleteButton.type = 'button';
      deleteButton.className = 'secondary recon-delete';
      deleteButton.addEventListener('click', () => remove(job));
      element('p', new Date(job.created_at).toLocaleString('en-GB'), card);
      if (job.note) element('p', job.note, card).className = 'safe-note';
      if (job.error) {
        const displayError = job.error.includes('มี asset ของ domain นี้ใน Recon service อยู่แล้ว')
          ? 'This domain already exists in the Discovery service. Would you like to Rescan now or Import previous scan results?'
          : job.error;
        const errEl = element('p', displayError, card);
        errEl.className = 'error';
      }
      if (job.status !== 'completed') return;
      const hosts = new Set(job.hostnames || job.services.map(s => s.hostname));
      const details = element('details', undefined, card);
      details.className = 'recon-results';
      details.open = expandedJobs.has(job.id);
      details.addEventListener('toggle', () => {
        if (details.open) expandedJobs.add(job.id);
        else expandedJobs.delete(job.id);
      });
      const summary = element('summary', undefined, details);
      const counts = element('span', undefined, summary);
      counts.className = 'safe-note';
      element('b', 'Show / Hide results · ', counts);
      element('span', 'Hostnames: ', counts);
      element('b', ' ' + hosts.size + ' · ', counts);
      element('span', 'Services: ', counts);
      element('b', ' ' + job.services.length, counts);
      if (!hosts.size) {
        element('p', 'No hostnames/services found in this domain scope', details);
        return;
      }
      const wrap = element('div', undefined, details);
      wrap.className = 'recon-table-wrap';
      const table = element('table', undefined, wrap);
      const row = element('tr', undefined, element('thead', undefined, table));

      let selectedSet = selectedUrisByJob.get(job.id);
      if (!selectedSet) {
        selectedSet = new Set();
        selectedUrisByJob.set(job.id, selectedSet);
      }

      const selectAllTh = element('th', '', row);
      const selectAll = element('input', undefined, selectAllTh);
      selectAll.type = 'checkbox';

      function syncSelectAllState() {
        const checkboxes = Array.from(table.querySelectorAll('.cbom-checkbox'));
        const checkedCount = checkboxes.filter(c => c.checked).length;
        selectAll.checked = checkboxes.length > 0 && checkedCount === checkboxes.length;
        selectAll.indeterminate = checkedCount > 0 && checkedCount < checkboxes.length;
      }

      selectAll.addEventListener('change', e => {
        const checkboxes = table.querySelectorAll('.cbom-checkbox');
        checkboxes.forEach(cb => {
          cb.checked = e.target.checked;
          if (cb.checked) selectedSet.add(cb.value);
          else selectedSet.delete(cb.value);
        });
        syncSelectAllState();
      });
      ['Hostname', 'Port', 'IP address', 'Service'].forEach(t => element('th', t, row));

      const defaultJobPort = (Array.isArray(job.ports) && job.ports.length && Number(job.ports[0]))
        ? Number(job.ports[0])
        : 443;
      const body = element('tbody', undefined, table);
      const displayServices = job.services.concat(
        Array.from(hosts)
          .filter(host => !job.services.some(s => s.hostname === host))
          .map(host => ({ hostname: host, port: '—' }))
      );

      displayServices.forEach(service => {
        const tr = element('tr', undefined, body);
        const actionCell = element('td', undefined, tr);
        const cb = element('input', undefined, actionCell);
        cb.type = 'checkbox';
        cb.className = 'cbom-checkbox';
        const portNum = Number(service.port);
        const effectivePort = (Number.isInteger(portNum) && portNum > 0 && portNum <= 65535)
          ? portNum
          : defaultJobPort;
        cb.value = effectivePort !== 443
          ? `https://${service.hostname}:${effectivePort}`
          : 'https://' + service.hostname;
        cb.checked = selectedSet.has(cb.value);
        cb.addEventListener('change', () => {
          if (cb.checked) selectedSet.add(cb.value);
          else selectedSet.delete(cb.value);
          syncSelectAllState();
        });
        [service.hostname, service.port, service.ip || '—', service.service || '—'].forEach(v => element('td', String(v), tr));
      });
      syncSelectAllState();

      const batchActionWrap = element('div', undefined, wrap);
      batchActionWrap.className = 'recon-batch-bar';
      const depthSelect = element('select', undefined, batchActionWrap);
      depthSelect.className = 'quick-depth-select';
      depthSelect.setAttribute('aria-label', 'Batch CBOM Scan Depth');
      const optFast = element('option', '⚡ Fast PQC Scan (~3s/host)', depthSelect);
      optFast.value = 'fast';
      optFast.selected = true;
      const optDeep = element('option', '🔬 Deep Full CBOM (~20s/host · All Ciphers & Cert Chains)', depthSelect);
      optDeep.value = 'deep';

      const batchBtn = element('button', 'Generate Asset Inventory for Selected', batchActionWrap);
      batchBtn.type = 'button';
      batchBtn.className = 'btn btn-primary';
      batchBtn.addEventListener('click', async () => {
        const selected = Array.from(table.querySelectorAll('.cbom-checkbox:checked')).map(cb => cb.value);
        if (selected.length === 0) return alert('Please select at least 1 item');
        const chosenDepth = depthSelect.value === 'deep' ? 'deep' : 'fast';
        batchBtn.disabled = true;
        const oldText = batchBtn.textContent;
        batchBtn.textContent = chosenDepth === 'deep'
          ? 'Queueing Deep Full CBOM...'
          : 'Queueing selected domains...';
        try {
          if (window.expandRootDomainsForUris) {
            window.expandRootDomainsForUris(selected);
          }
          const res = await fetch('/api/pqc/cbom/batch', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ uris: selected, scan_depth: chosenDepth })
          });
          if (!res.ok) throw new Error(await res.text());
          if (window.navigateToPanel) window.navigateToPanel('history');
          const hBtn = document.getElementById('history-refresh');
          if (hBtn) hBtn.click();
        } catch (err) {
          alert('Error: ' + err.message);
        } finally {
          batchBtn.disabled = false;
          batchBtn.textContent = oldText;
        }
      });
    });
  }

  async function refresh(options = {}) {
    const isBackgroundPoll = Boolean(options && options.background === true);
    if (loading || document.body.classList.contains('access-locked')) return;
    loading = true;
    if (!isBackgroundPoll) updateWaitingIndicator();
    try {
      const data = await request('/api/pqc/recon/jobs');
      if (typeof data.native_available === 'boolean') {
        nativeAvailable = data.native_available;
      }
      byokConfigured = Boolean(data.byok_configured);
      byokUpdatedAt = data.byok_updated_at || null;
      heyhackAvailable = Boolean(data.byok_configured);
      syncModeAndByokUi();
      const newJobs = data.jobs || [];
      const prevSig = JSON.stringify((window._lastReconJobs || []).map(j => [
        j.id, j.status, j.error, j.note,
        (j.hostnames || []).length,
        (j.services || []).length
      ]));
      const nextSig = JSON.stringify(newJobs.map(j => [
        j.id, j.status, j.error, j.note,
        (j.hostnames || []).length,
        (j.services || []).length
      ]));
      window._lastReconJobs = newJobs;
      if (!isBackgroundPoll || prevSig !== nextSig || !container.children.length) {
        render(window._lastReconJobs);
      }
    } catch (error) {
      if (!isBackgroundPoll) setMessage(error.message);
    } finally {
      loading = false;
      updateWaitingIndicator();
    }
  }

  form.addEventListener('submit', async event => {
    event.preventDefault();
    if (busy) return;
    const isImportSubmit = event.submitter === importButton;
    const modeToUse = isImportSubmit ? 'heyhack' : selectedMode;
    if (modeToUse === 'heyhack' && !heyhackAvailable) {
      if (byokPanel) byokPanel.classList.remove('hidden');
      setMessage('Please configure your XC Recon API Key (BYOK) before running XC Recon, or switch to Built-in Fast Recon.', true);
      return;
    }

    const normalizedInput = normalizeDomainInput(domain.value);
    if (!Array.isArray(window._lastReconJobs)) {
      await refresh();
    }
    const existingJob = (window._lastReconJobs || []).find(
      j => normalizeDomainInput(j.domain) === normalizedInput
    );
    if (existingJob && (!isImportSubmit || existingJob.status === 'completed')) {
      const warnText = `Domain "${existingJob.domain}" has already been discovered. You can Rescan this domain from the existing job below.`;
      setMessage(warnText, true);
      window.alert(warnText);
      focusDomainJobRow(existingJob.domain);
      return;
    }
    busy = true;
    updateWaitingIndicator();
    button.disabled = true;
    if (importButton) importButton.disabled = true;
    setMessage(modeToUse === 'heyhack'
      ? 'Sending XC Recon Discovery request...'
      : 'Starting Built-in Fast Recon (CT Logs + Smart DNS + TLS SAN)...');
    try {
      const data = await request(isImportSubmit ? '/api/pqc/recon/import' : '/api/pqc/recon/jobs', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          domain: domain.value,
          ports: portsInput ? portsInput.value : '443',
          authorized: document.getElementById('recon-authorized').checked,
          mode: modeToUse
        })
      });
      if (data.job && data.job.id) {
        expandedJobs.add(data.job.id);
      }
      setMessage(data.reused ? 'Showing existing job or latest result within 24 hours' : 'Job accepted. Tracking progress...');
      await refresh();
      // Poll faster while a native recon job is running (~15-25s)
      setTimeout(refresh, 4000);
      setTimeout(refresh, 9000);
    } catch (error) {
      const isAlreadyDiscovered = error.message && error.message.toLowerCase().includes('already been discovered');
      setMessage(error.message, isAlreadyDiscovered);
      if (isAlreadyDiscovered) {
        await refresh();
        window.alert(error.message);
        focusDomainJobRow(normalizedInput);
      }
    } finally {
      busy = false;
      updateWaitingIndicator();
      syncModeAndByokUi();
    }
  });

  document.getElementById('recon-refresh').addEventListener('click', () => refresh());
  document.addEventListener('wss:modechange', (ev) => {
    const isStandalone = Boolean(ev && ev.detail && ev.detail.standalone);
    nativeAvailable = !isStandalone;
    syncModeAndByokUi();
  });
  document.addEventListener('wss:languagechange', () => {
    if (window._lastReconJobs) render(window._lastReconJobs);
  });
  if (panel) {
    new MutationObserver(() => { if (isReconVisible()) refresh(); }).observe(panel, { attributes: true, attributeFilter: ['hidden'] });
  }
  if (outerScanPanel) {
    new MutationObserver(() => { if (isReconVisible()) refresh(); }).observe(outerScanPanel, { attributes: true, attributeFilter: ['hidden'] });
  }
  new MutationObserver(() => { if (!document.body.classList.contains('access-locked') && isReconVisible()) refresh(); }).observe(document.body, { attributes: true, attributeFilter: ['class'] });
  setInterval(() => { if (isReconVisible() && !document.hidden) refresh({ background: true }); }, 10000);
  syncModeAndByokUi();
})();
