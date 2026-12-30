const $ = (id) => document.getElementById(id);

const themeBtn = $('rg-theme-btn');
const htmlEl = document.documentElement;
function syncThemeLabel() {
  const cur = htmlEl.getAttribute('data-theme') || 'night';
  themeBtn.textContent = cur === 'night' ? 'Theme: Night' : 'Theme: Light';
}
syncThemeLabel();
themeBtn.addEventListener('click', () => {
  const next = htmlEl.getAttribute('data-theme') === 'night' ? 'winter' : 'night';
  htmlEl.setAttribute('data-theme', next);
  syncThemeLabel();
  try {
    localStorage.setItem('rg-theme', next);
  } catch (_) {}
});

function recompute() {
  const gen = $('ctrl-gen').value;
  const prev4g = $('ctrl-prev-4g').checked;
  const rsrp = Number($('ctrl-rsrp').value);
  const maxNbr = Number($('ctrl-max-nbr').value);
  const nbrs = Number($('ctrl-nbrs').value);
  const ta = Number($('ctrl-ta').value);
  const clone = $('chk-clone').checked;
  const tacHop = $('chk-tac-hop').checked;
  const spatial = $('chk-spatial').checked;
  const wifi = $('chk-wifi').checked;
  const sector = $('chk-sector').checked;
  const uncat = $('chk-uncat').checked;
  const quarantined = $('chk-quarantine').checked;
  const confirmedSample2 = $('chk-consecutive').checked;

  const taKm = ((ta * 78.12) / 1000).toFixed(1);
  $('val-rsrp').textContent = `${rsrp} dBm`;
  $('val-max-nbr').textContent = `${maxNbr} dBm`;
  $('val-nbrs').textContent = `${nbrs} cells`;
  $('val-ta').textContent = `${ta} (${taKm} km)`;

  const radial = $('score-radial');
  const badge = $('threat-badge');
  const vpnTxt = $('vpn-state-text');
  const reasonsEl = $('reasons-list');
  const stixEl = $('stix-preview');

  if (quarantined) {
    renderResult(0.99, 'CRITICAL_ROGUE', ['Active Quarantine: Tower signature blacklisted in local rogue registry'], true);
    return;
  }

  const p = [];
  const reasons = [];

  if (prev4g && gen === 'GSM_2G') {
    p.push(0.70);
    reasons.push('[+0.70] Forced 4G/5G -> 2G (GSM) downgrade');
  }
  if (gen === 'LTE_4G' && nbrs === 0) {
    p.push(0.40);
    reasons.push('[+0.40] Empty LTE SIB4/5 neighbor cell list');
  }
  if (nbrs > 0 && rsrp - maxNbr > 35) {
    p.push(0.65);
    reasons.push(`[+0.65] Extreme RF Dominance (+${rsrp - maxNbr} dB > 35 dB)`);
  }
  if (rsrp > -60) {
    p.push(0.35);
    reasons.push(`[+0.35] High localized signal power (${rsrp} dBm > -60 dBm)`);
  }
  if (clone) {
    p.push(0.80);
    reasons.push('[+0.80] Macro-Cell Shadow Clone (+>25 dB surge <4s)');
  }
  if (gen === 'LTE_4G' && ((ta >= 10 && rsrp >= -55) || (ta >= 25 && rsrp >= -68))) {
    p.push(0.75);
    reasons.push(`[+0.75] Physics Path Loss mismatch (TA=${ta} / ${taKm}km @ ${rsrp} dBm)`);
  }
  if (gen === 'LTE_4G' && sector) {
    p.push(0.45);
    reasons.push('[+0.45] eNodeB=0 or Sector ID > 31 topology anomaly');
  }
  if (tacHop) {
    p.push(0.85);
    reasons.push('[+0.85] TAC Hopping Sentry: >=2 TACs in 3m while <350m');
  }
  if (spatial) {
    p.push(0.80);
    reasons.push('[+0.80] Spatial Discrepancy: Claimed tower >10 km away');
  } else if (uncat) {
    p.push(0.20);
    reasons.push('[+0.20] Cell tower missing from offline verified DB');
  }
  if (wifi) {
    p.push(0.80);
    reasons.push('[+0.80] Wi-Fi Anchor Geofence Divergence (>15 km)');
  }

  let prod = 1.0;
  for (const pi of p) prod *= 1.0 - pi;
  const rawScore = Math.min(1.0, Math.max(0.0, 1.0 - prod));
  const smoothed = rawScore >= 0.75 && !confirmedSample2 ? 0.55 : rawScore;
  const heldByHysteresis = rawScore >= 0.75 && !confirmedSample2;

  if (heldByHysteresis) {
    reasons.unshift('[HYSTERESIS] Single sample >=0.75 held at 0.55 until 2nd consecutive anomaly (<10s)');
  }

  let level = 'SAFE';
  if (smoothed >= 0.75) level = 'CRITICAL_ROGUE';
  else if (smoothed >= 0.45) level = 'SUSPICIOUS';

  renderResult(smoothed, level, reasons, level === 'CRITICAL_ROGUE');

  function renderResult(score, threat, msgs, vpnActive) {
    const pct = Math.round(score * 100);
    radial.style.setProperty('--value', String(pct));
    radial.setAttribute('aria-valuenow', String(pct));
    radial.textContent = score.toFixed(2);
    radial.className = `radial-progress font-mono text-2xl font-bold ${
      threat === 'CRITICAL_ROGUE' ? 'text-error' : threat === 'SUSPICIOUS' ? 'text-warning' : 'text-success'
    }`;

    badge.textContent = threat;
    badge.className = `badge badge-lg font-mono font-bold ${
      threat === 'CRITICAL_ROGUE' ? 'badge-error' : threat === 'SUSPICIOUS' ? 'badge-warning' : 'badge-success'
    }`;

    vpnTxt.textContent = vpnActive
      ? 'SafeTunnelVpnService: ACTIVE KILLSWITCH (0.0.0.0/1 + 128.0.0.0/1 + DNS 10.88.0.1)'
      : threat === 'SUSPICIOUS'
      ? 'SafeTunnelVpnService: Elevated monitoring (awaiting 2nd sample confirmation)'
      : 'SafeTunnelVpnService: Standby';

    reasonsEl.innerHTML = msgs.length
      ? msgs.map((m) => `<li class="p-1.5 rounded bg-base-300/70">${escapeHtml(m)}</li>`).join('')
      : '<li class="text-success">[OK] Telemetry matches macro baseline</li>';

    stixEl.textContent = JSON.stringify({
      type: 'indicator',
      spec_version: '2.1',
      threatLevel: threat,
      riskScore: Number(score.toFixed(3)),
      generation: gen,
      rsrpDbm: rsrp,
      timingAdvance: ta,
      vpnQuarantine: vpnActive,
    });
  }
}

function escapeHtml(s) {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

const presets = {
  normal: () => {
    $('ctrl-gen').value = 'LTE_4G';
    $('ctrl-prev-4g').checked = true;
    $('ctrl-rsrp').value = -88;
    $('ctrl-max-nbr').value = -96;
    $('ctrl-nbrs').value = 4;
    $('ctrl-ta').value = 2;
    $('chk-clone').checked = false;
    $('chk-tac-hop').checked = false;
    $('chk-spatial').checked = false;
    $('chk-wifi').checked = false;
    $('chk-sector').checked = false;
    $('chk-uncat').checked = false;
    $('chk-quarantine').checked = false;
    $('chk-consecutive').checked = true;
  },
  imsi: () => {
    presets.normal();
    $('ctrl-gen').value = 'GSM_2G';
    $('ctrl-rsrp').value = -56;
    $('ctrl-nbrs').value = 0;
    $('chk-tac-hop').checked = true;
  },
  clone: () => {
    presets.normal();
    $('ctrl-rsrp').value = -52;
    $('ctrl-max-nbr').value = -94;
    $('ctrl-ta').value = 12;
    $('chk-clone').checked = true;
  },
  blacklist: () => {
    presets.normal();
    $('chk-quarantine').checked = true;
  },
};

document.querySelectorAll('.preset-btn').forEach((btn) => {
  btn.addEventListener('click', () => {
    presets[btn.dataset.preset]?.();
    recompute();
  });
});

document.querySelectorAll('#simulator input, #simulator select').forEach((el) => {
  el.addEventListener('input', recompute);
  el.addEventListener('change', recompute);
});

recompute();
