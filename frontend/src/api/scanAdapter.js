const OWASP_NAMES = {
  A01: 'Broken Access Control',
  A02: 'Cryptographic Failures',
  A03: 'Injection',
  A04: 'Insecure Design',
  A05: 'Security Misconfiguration',
  A06: 'Vulnerable and Outdated Components',
  A07: 'Identification and Authentication Failures',
  A08: 'Software and Data Integrity Failures',
  A09: 'Security Logging and Monitoring Failures',
  A10: 'Server-Side Request Forgery',
};

const titleCase = value => String(value || 'unknown').replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase());
const hostFrom = value => {
  try { return new URL(value).hostname; } catch { return value || 'Unknown target'; }
};
const dateOnly = value => value ? String(value).split('T')[0] : null;

function flattenDns(dns = {}) {
  const records = [];
  for (const type of ['a', 'aaaa', 'cname', 'mx', 'ns', 'txt', 'soa']) {
    (dns[type] || []).forEach(value => records.push({
      type: type.toUpperCase(),
      value: String(value),
      status: 'valid',
      note: dns.lookup_errors?.[type] || '',
    }));
  }
  const txtValues = (dns.txt || []).map(value => String(value));
  const txtLookupFailed = Boolean(dns.lookup_errors?.TXT);
  return {
    records,
    lookupErrors: dns.lookup_errors || {},
    spfStatus: txtLookupFailed ? 'TXT lookup failed' : txtValues.some(value => /v=spf1/i.test(value)) ? 'SPF record observed' : 'No SPF record observed',
    dmarcStatus: txtLookupFailed ? 'TXT lookup failed' : txtValues.some(value => /v=DMARC1/i.test(value)) ? 'DMARC record observed' : 'No DMARC record observed',
    dnssecStatus: 'Not assessed by current DNS checks',
  };
}

function mapFinding(finding, index) {
  const category = finding.owasp_category || 'Unmapped';
  const id = finding.id || `${category}-${index + 1}`;
  const severity = titleCase(finding.severity || 'info');
  const status = finding.severity === 'info'
    ? 'Info'
    : finding.verified || finding.finding_class === 'confirmed' ? 'Flagged' : 'Indicator';
  const details = finding.description || 'No additional description was supplied.';
  return {
    id,
    category: OWASP_NAMES[category] || category,
    owaspCategory: category,
    title: finding.title || 'Untitled finding',
    severity,
    status,
    details,
    remediation: finding.recommendation || 'Review the affected component and apply the relevant security control.',
    confidence: finding.confidence,
    confidenceScore: finding.confidence_score,
    evidence: finding.evidence || [],
    source: finding.source,
  };
}

function buildOwasp(analysis, coverage) {
  const findings = (analysis?.findings || []).map(mapFinding);
  const fullyDetectable = findings.filter(item => item.status === 'Flagged');
  const partiallyDetectable = findings.filter(item => item.status === 'Indicator');
  const informationalOnly = findings.filter(item => item.status === 'Info');
  const known = new Set(findings.map(item => item.owaspCategory));

  Object.entries(coverage || {}).forEach(([category, status]) => {
    if (known.has(category)) return;
    const assessed = ['no_issues_observed', 'confirmed', 'indicator', 'findings_reported', 'assessed_no_findings', 'evidence_recorded'].includes(String(status).toLowerCase());
    informationalOnly.push({
      id: `${category}-coverage`,
      category: OWASP_NAMES[category] || category,
      owaspCategory: category,
      title: assessed ? 'No findings observed in available checks' : 'Assessment not completed',
      severity: 'Info',
      status: assessed ? 'Pass' : 'Not Assessed',
      details: assessed
        ? 'The available checks completed without producing a finding for this category.'
        : `Coverage status: ${status}. This category should not be interpreted as secure.`,
      remediation: null,
      note: assessed ? 'Only the checks available to CyberLens were performed.' : 'This category was not fully assessed.',
    });
  });

  return { fullyDetectable, partiallyDetectable, informationalOnly };
}

export function normalizeScanDetails(passiveDetail, activeDetail = null) {
  const selected = activeDetail || passiveDetail;
  const passiveResult = passiveDetail?.mode === 'passive'
    ? passiveDetail.result
    : (selected?.mode === 'passive' ? selected.result : null);
  const activeResult = activeDetail?.result || (selected?.mode === 'active' ? selected.result : null);
  const analysis = selected?.analysis || passiveDetail?.analysis || {};
  const summary = analysis.summary || {};
  const rawTarget = selected?.target || passiveDetail?.target || passiveResult?.target?.normalized_url || '';
  const domain = passiveResult?.target?.hostname || hostFrom(rawTarget);
  const website = passiveResult?.website_info || {};
  const whoisRaw = passiveResult?.whois || {};
  const sslRaw = passiveResult?.ssl || {};
  const dnsRaw = passiveResult?.dns || {};
  const discovery = activeDetail?.discovery
    || activeResult?.discovery
    || selected?.discovery
    || null;

  const whois = {
    ...whoisRaw,
    registrar: whoisRaw.registrar || null,
    createdDate: dateOnly(whoisRaw.created_date),
    expiryDate: dateOnly(whoisRaw.expiry_date),
    domainAge: Number.isFinite(whoisRaw.domain_age_days) ? `${whoisRaw.domain_age_days} days` : 'N/A',
    status: whoisRaw.domain_status || [],
    nameservers: whoisRaw.nameservers || [],
  };
  const ssl = {
    ...sslRaw,
    grade: sslRaw.grade || 'N/A',
    daysRemaining: sslRaw.days_until_expiry,
    isExpired: sslRaw.days_until_expiry != null && sslRaw.days_until_expiry < 0,
    validFrom: dateOnly(sslRaw.valid_from),
    validTo: dateOnly(sslRaw.valid_to),
    protocolSupport: sslRaw.protocol ? { [sslRaw.protocol]: true } : {},
  };
  const dns = flattenDns(dnsRaw);
  const headers = (passiveResult?.header_findings || []).map(item => ({
    name: item.header_name || item.title || 'HTTP security header',
    status: item.state === 'weak' ? 'Warning' : 'Fail',
    severity: titleCase(item.severity),
    value: item.state === 'weak' ? 'Present but weak' : 'Missing',
    description: item.description || '',
    recommended: item.recommendation || '',
  }));

  const findings = (analysis.findings || []).map(mapFinding);
  const confidenceValues = (analysis.findings || []).map(item => Number(item.confidence_score || 0)).filter(Number.isFinite);
  const aiConfidence = confidenceValues.length
    ? Math.round(confidenceValues.reduce((sum, value) => sum + value, 0) / confidenceValues.length * 100)
    : 0;
  const recommendations = findings
    .filter(item => item.status !== 'Info')
    .sort((a, b) => ({ Critical: 0, High: 1, Medium: 2, Low: 3 }[a.severity] ?? 4) - ({ Critical: 0, High: 1, Medium: 2, Low: 3 }[b.severity] ?? 4))
    .slice(0, 8)
    .map(item => ({
      priority: item.severity,
      category: item.owaspCategory || 'General',
      title: item.title,
      description: item.remediation,
    }));

  const tech = website.technologies || [];
  const targetUrl = passiveResult?.target?.normalized_url || rawTarget;
  const scanId = selected?.id || passiveDetail?.id;
  const resultStatus = activeResult?.status || passiveResult?.status || selected?.status;

  return {
    id: scanId,
    reportScanId: scanId,
    targetUrl,
    domain,
    ip: (website.ip_addresses || [])[0] || 'Not resolved',
    scanDate: selected?.completed_at || selected?.created_at || new Date().toISOString(),
    status: resultStatus || selected?.status || 'completed',
    partial: Boolean(selected?.partial || passiveResult?.status === 'partial' || activeResult?.status === 'partial'),
    securityScore: Math.max(0, Math.min(100, 100 - Number(summary.risk_score || 0))),
    riskScore: Number(summary.risk_score || 0),
    riskLevel: titleCase(summary.risk_level || 'unknown'),
    aiConfidence,
    aiPrediction: {
      confidence: aiConfidence,
      featureWeights: [],
      recommendations,
    },
    hosting: {
      provider: website.hosting_org || 'Not identified',
      country: 'Not available',
      serverBanner: website.server_banner || 'Not disclosed',
      technologies: tech.map(item => typeof item === 'string' ? item : item.name),
    },
    whois,
    ssl,
    dns,
    headers,
    owasp: buildOwasp(analysis, analysis.owasp_coverage || selected?.owasp_coverage || {}),
    findings,
    analysis,
    discovery,
    endpoints: discovery?.endpoints || [],
    forms: discovery?.forms || [],
    moduleErrors: [...(passiveResult?.module_errors || []), ...(activeResult?.module_errors || [])],
    limitations: [...(passiveResult?.limitations || []), ...(activeResult?.limitations || [])],
    scanMode: activeDetail ? 'Full assessment' : 'Passive reconnaissance',
    raw: { passive: passiveResult, active: activeResult },
  };
}

export function normalizeHistoryItem(item) {
  const domain = hostFrom(item.target);
  return {
    id: item.id,
    reportScanId: item.id,
    targetUrl: item.target,
    domain,
    ip: 'Open scan details',
    scanDate: item.completed_at || item.created_at,
    status: item.status,
    partial: item.partial,
    securityScore: item.risk_score == null ? null : Math.max(0, 100 - item.risk_score),
    riskScore: item.risk_score,
    riskLevel: titleCase(item.risk_level || 'unknown'),
    ssl: { grade: '—' },
    mode: item.mode,
    progress: item.progress,
  };
}
