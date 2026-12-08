// Customer-facing CVE lookup. Reuses API_BASE_URL defined by app.js.
(function () {
  'use strict';

  const form = document.getElementById('nvdForm');
  const softwareInput = document.getElementById('nvdSoftware');
  const versionInput = document.getElementById('nvdVersion');
  const submitButton = document.getElementById('nvdLookupButton');
  const statusElement = document.getElementById('nvdStatus');
  const resultsElement = document.getElementById('nvdResults');

  if (!form) return;

  function addText(parent, tag, value, className) {
    const node = document.createElement(tag);
    node.textContent = String(value ?? '');
    if (className) node.className = className;
    parent.appendChild(node);
    return node;
  }

  function showStatus(message, isError = false) {
    statusElement.textContent = message;
    statusElement.className = isError ? 'nvd-error' : 'nvd-status';
  }

  function showResults(cves) {
    resultsElement.replaceChildren();
    if (cves.length === 0) {
      showStatus('No matching CVE records were returned.');
      return;
    }
    showStatus(`${cves.length} CVE record(s) retrieved from NIST.`);

    cves.forEach((cve) => {
      const card = document.createElement('article');
      card.className = 'nvd-result';
      const heading = document.createElement('div');
      heading.className = 'nvd-result-heading';
      const cveId = String(cve.cve_id ?? 'Unknown CVE');
      const link = document.createElement('a');
      link.textContent = cveId;
      link.href = `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cveId)}`;
      link.target = '_blank';
      link.rel = 'noopener noreferrer';
      link.className = 'nvd-link';
      heading.appendChild(link);
      addText(
        heading,
        'span',
        `${cve.severity || 'UNRATED'} · CVSS ${cve.cvss_score ?? 'N/A'}`,
        'nvd-score'
      );
      card.appendChild(heading);
      addText(card, 'p', cve.description || 'No description available.');

      const cpes = Array.isArray(cve.affected_software)
        ? cve.affected_software.slice(0, 3)
        : [];
      if (cpes.length) {
        addText(card, 'p', 'Affected software (NVD CPE):', 'nvd-label');
        cpes.forEach((item) => {
          addText(card, 'div', item.cpe || 'Not specified', 'nvd-cpe');
        });
      }
      resultsElement.appendChild(card);
    });
  }

  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    const software = softwareInput.value.trim();
    const version = versionInput.value.trim();
    if (!software) {
      showStatus('Enter a software name.', true);
      return;
    }

    submitButton.disabled = true;
    resultsElement.replaceChildren();
    showStatus('Searching the NIST National Vulnerability Database...');

    try {
      const params = new URLSearchParams({ software, version });
      const response = await fetch(`${API_BASE_URL}/cves?${params.toString()}`);
      if (!response.ok) {
        if (response.status === 503) {
          throw new Error('NIST is temporarily unavailable. Please try again.');
        }
        throw new Error(`Lookup failed (HTTP ${response.status}).`);
      }
      const data = await response.json();
      showResults(Array.isArray(data.cves) ? data.cves : []);
    } catch (error) {
      showStatus(error.message || 'Unable to retrieve CVEs.', true);
    } finally {
      submitButton.disabled = false;
    }
  });
})();
