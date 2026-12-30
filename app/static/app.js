(() => {
  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => [...document.querySelectorAll(sel)];
  const state = { type: 'exe', q: '', signature: 'all', page: 1, pageSize: 25, total: 0, records: [], selected: null };
  const labels = { exe: 'PE EXECUTABLE INDEX', dll: 'DLL LIBRARY INDEX', com: 'COM OBJECT INDEX' };
  const downloadFiles = { exe: 'catscope-executables.csv.zip', dll: 'catscope-dlls.csv.zip', com: 'catscope-com-objects.json.zip' };
  const countFormat = new Intl.NumberFormat('en-US');
  let debounce;

  function escapeHtml(value) {
    return String(value ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }
  function signatureBucket(row) {
    const text = String(row.signature_status_message || '').toLowerCase();
    const code = String(row.signature_status || '').trim();
    if (text.includes('unsigned') || text.includes('not signed') || text.includes('invalid') || (code && code !== '0')) return ['other', text.includes('invalid') ? 'Invalid (archived)' : 'Other / unknown'];
    if (text.includes('verified') || (text.includes('signed') && !text.includes('unsigned')) || code === '0') return ['signed', 'Verified (archived)'];
    return ['unknown', 'Not assessed'];
  }
  function niceName(row) { return row.file_name || row.clsid || 'Unnamed record'; }
  function drawRows() {
    const body = $('#records');
    $('#result-count').textContent = `${countFormat.format(state.total)} matching`;
    const pages = Math.max(1, Math.ceil(state.total / state.pageSize));
    $('#page-label').textContent = `Page ${state.page} of ${pages}`;
    $('#prev').disabled = state.page <= 1;
    $('#next').disabled = state.page >= pages;
    if (!state.records.length) {
      body.innerHTML = `<tr><td colspan="5" class="empty-row">No records match this search. Try a shorter term or reset the filters.</td></tr>`;
      return;
    }
    body.innerHTML = state.records.map((row, i) => {
      const [bucket, bucketName] = state.type === 'com' ? ['unknown', 'Not assessed'] : signatureBucket(row);
      const vendor = row.meta_company_name || row.meta_product_name || row.meta_description || (state.type === 'com' ? row.file_path : '') || 'No description in snapshot';
      return `<tr data-index="${i}" class="${state.selected === i ? 'selected' : ''}" tabindex="0" aria-label="Inspect ${escapeHtml(niceName(row))}">
        <td><div class="artifact-name" title="${escapeHtml(niceName(row))}">${escapeHtml(niceName(row))}</div><div class="artifact-sub">${escapeHtml(state.type === 'com' ? row.clsid || 'COM registration' : row.meta_product_name || row.meta_description || (state.type === 'dll' ? 'Dynamic-link library' : 'PE executable'))}</div></td>
        <td><div class="vendor" title="${escapeHtml(vendor)}">${escapeHtml(vendor)}</div></td>
        <td><span class="sig-pill ${bucket}">${escapeHtml(bucketName)}</span></td>
        <td><div class="path-cell" title="${escapeHtml(row.file_path || '')}">${escapeHtml(row.file_path || '—')}</div></td>
        <td><span class="open-mark" aria-hidden="true">›</span></td></tr>`;
    }).join('');
    $$('#records tr[data-index]').forEach((tr) => {
      const open = () => selectRecord(Number(tr.dataset.index));
      tr.addEventListener('click', open);
      tr.addEventListener('keydown', (event) => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); open(); } });
    });
  }
  function detail(label, value, hash = false) {
    if (value === null || value === undefined || String(value).trim() === '') return '';
    const safe = escapeHtml(value);
    const hashMarkup = hash ? `<span class="detail-value hash-value">${safe}</span><button class="copy-hash" type="button" data-copy="${safe}">Copy</button>` : `<span class="detail-value">${safe}</span>`;
    return `<div class="detail-row"><span class="detail-label">${escapeHtml(label)}</span>${hashMarkup}</div>`;
  }
  function selectRecord(index) {
    const row = state.records[index];
    if (!row) return;
    state.selected = index;
    $$('#records tr[data-index]').forEach((tr) => tr.classList.toggle('selected', Number(tr.dataset.index) === index));
    const trusted = state.type === 'com' ? 'This snapshot does not evaluate whether a COM registration is safe.' : 'Archived signature and scan metadata can be stale; this is not a current security verdict.';
    const name = niceName(row);
    let html = `<div class="record-title"><div class="record-glyph">${state.type.toUpperCase()}</div><div><h3>${escapeHtml(name)}</h3><p>${escapeHtml(row.meta_description || row.meta_product_name || row.clsid || 'Record from historical catalogue')}</p></div></div>`;
    html += `<div class="detail-banner"><strong>Historical snapshot.</strong> ${trusted}</div>`;
    html += `<section class="detail-section"><h4>Identity &amp; publisher</h4>${detail('File path / server', row.file_path)}${detail('Company', row.meta_company_name)}${detail('Product', row.meta_product_name)}${detail('Original filename', row.meta_original_filename)}${detail('File version', row.meta_file_version)}${detail('Machine type', row.meta_machinetype)}${detail('CLSID', row.clsid)}</section>`;
    html += `<section class="detail-section"><h4>Cryptographic hashes</h4>${detail('SHA-256', row.hash_sha256, true)}${detail('SHA-1', row.hash_sha1, true)}${detail('MD5', row.hash_md5, true)}${detail('SSDEEP', row.hash_ssdeep, true)}</section>`;
    html += `<section class="detail-section"><h4>Signature (archived)</h4>${detail('Status', row.signature_status_message || 'Not assessed in this dataset')}${detail('Signer', row.signature_subject)}${detail('Issuer', row.signature_issuer)}${detail('VirusTotal detections (archived)', row.filescan_vtdetection)}</section>`;
    if (row.registry) html += `<section class="detail-section"><h4>Registry data</h4>${detail('Registration', row.registry)}${detail('Instance', row.instance)}</section>`;
    $('#inspector-content').innerHTML = html;
    $$('.copy-hash').forEach((button) => button.addEventListener('click', async () => {
      try { await navigator.clipboard.writeText(button.dataset.copy); button.textContent = 'Copied'; }
      catch { button.textContent = 'Select to copy'; }
      setTimeout(() => { if (button.isConnected) button.textContent = 'Copy'; }, 1200);
    }));
    if (innerWidth <= 700) $('#inspector-content').scrollIntoView({ behavior: 'smooth', block: 'start' });
  }
  async function search() {
    const params = new URLSearchParams({ type: state.type, q: state.q, signature: state.signature, page: state.page, page_size: state.pageSize });
    $('#records').innerHTML = '<tr><td colspan="5" class="loading">Searching the local archive…</td></tr>';
    try {
      const response = await fetch(`/api/search?${params}`);
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || 'Search failed');
      state.total = data.total; state.records = data.records; state.selected = null;
      drawRows();
      $('#inspector-content').innerHTML = '<div class="empty-inspector"><div class="cat-orbit"><img src="/cat-mark.svg" alt="" width="72" height="72"></div><strong>Select a record</strong><p>Choose a row to inspect its metadata and hashes.</p></div>';
    } catch (error) {
      $('#records').innerHTML = `<tr><td colspan="5" class="empty-row">${escapeHtml(error.message)}. Check that the bundled output files are present.</td></tr>`;
    }
  }
  async function loadStats() {
    try {
      const response = await fetch('/api/stats');
      const data = await response.json();
      $('#count-exe').textContent = countFormat.format(data.stats.exe.count);
      $('#count-dll').textContent = countFormat.format(data.stats.dll.count);
      $('#count-com').textContent = countFormat.format(data.stats.com.count);
    } catch { ['#count-exe', '#count-dll', '#count-com'].forEach((id) => { $(id).textContent = '—'; }); }
  }
  async function exportCsv() {
    const params = new URLSearchParams({ type: state.type, q: state.q, signature: state.signature, page: '1', page_size: '100' });
    let all = [];
    try {
      const first = await (await fetch(`/api/search?${params}`)).json();
      all = first.records;
      const pages = Math.ceil(first.total / 100);
      for (let page = 2; page <= pages; page++) {
        params.set('page', String(page));
        const next = await (await fetch(`/api/search?${params}`)).json();
        all.push(...next.records);
      }
    } catch { return; }
    if (!all.length) return;
    const cols = [...new Set(all.flatMap((row) => Object.keys(row)))];
    const csv = [cols, ...all.map((row) => cols.map((key) => row[key] ?? ''))].map((cells) => cells.map((value) => `"${String(value).replaceAll('"', '""')}"`).join(',')).join('\r\n');
    const url = URL.createObjectURL(new Blob(['\ufeff', csv], { type: 'text/csv;charset=utf-8' }));
    const a = document.createElement('a'); a.href = url; a.download = `catscope-${state.type}-search.csv`; a.click(); URL.revokeObjectURL(url);
  }
  $$('.tab').forEach((tab) => tab.addEventListener('click', () => {
    state.type = tab.dataset.type; state.page = 1;
    $$('.tab').forEach((t) => { const active = t === tab; t.classList.toggle('active', active); t.setAttribute('aria-selected', String(active)); });
    $('#view-kicker').textContent = labels[state.type];
    $('#data-download').href = `/downloads/${downloadFiles[state.type]}`;
    search();
  }));
  $('#search').addEventListener('input', () => { clearTimeout(debounce); debounce = setTimeout(() => { state.q = $('#search').value; state.page = 1; search(); }, 180); });
  $$('input[name="signature"]').forEach((radio) => radio.addEventListener('change', () => { state.signature = radio.value; state.page = 1; search(); }));
  $('#page-size').addEventListener('change', () => { state.pageSize = Number($('#page-size').value); state.page = 1; search(); });
  $('#prev').addEventListener('click', () => { if (state.page > 1) { state.page--; search(); } });
  $('#next').addEventListener('click', () => { if (state.page < Math.ceil(state.total / state.pageSize)) { state.page++; search(); } });
  $('#clear-filters').addEventListener('click', () => { state.q = ''; state.signature = 'all'; state.page = 1; $('#search').value = ''; $('input[name="signature"][value="all"]').checked = true; search(); });
  $('#export').addEventListener('click', exportCsv);
  $('#dismiss-notice').addEventListener('click', () => $('.notice').remove());
  $('#close-inspector').addEventListener('click', () => { $('#inspector-content').innerHTML = '<div class="empty-inspector"><strong>Select a record</strong><p>Choose a row to inspect its metadata and hashes.</p></div>'; });
  document.addEventListener('keydown', (event) => { if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') { event.preventDefault(); $('#search').focus(); } });
  loadStats(); search();
})();
