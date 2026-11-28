import { normalizeTargetUrl } from './security-engine.js';

/**
 * Fetches live HTTP headers, MDN HTTP Observatory score, and passive DNS security
 * posture for a target website URL using CORS-enabled public APIs.
 */
export async function scanLiveWebsite(rawInput) {
  const { url, hostname } = normalizeTargetUrl(rawInput);

  const [hdrRes, obsRes, caaRes, dmarcRes] = await Promise.allSettled([
    fetch(`https://api.hackertarget.com/httpheaders/?q=${encodeURIComponent(url)}`).then(async (r) => {
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      const txt = await r.text();
      if (/API count exceeded|error check your search/i.test(txt)) throw new Error(txt.trim());
      return txt.trim();
    }),
    fetch(`https://observatory-api.mdn.mozilla.net/api/v2/scan?host=${encodeURIComponent(hostname)}`, {
      method: 'POST',
    }).then(async (r) => {
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      return r.json();
    }),
    fetch(`https://dns.google/resolve?name=${encodeURIComponent(hostname)}&type=CAA`).then((r) => r.json()),
    fetch(`https://dns.google/resolve?name=${encodeURIComponent(`_dmarc.${hostname}`)}&type=TXT`).then((r) => r.json()),
  ]);

  const rawHeaders = hdrRes.status === 'fulfilled' ? hdrRes.value : '';
  const headersError = hdrRes.status === 'rejected' ? hdrRes.reason?.message : null;
  const observatory = obsRes.status === 'fulfilled' && !obsRes.value?.error ? obsRes.value : null;
  const hasCaa = caaRes.status === 'fulfilled' && Array.isArray(caaRes.value?.Answer) && caaRes.value.Answer.length > 0;
  const hasDmarc = dmarcRes.status === 'fulfilled' && Array.isArray(dmarcRes.value?.Answer) && dmarcRes.value.Answer.some((a) => /v=DMARC1/i.test(a.data));

  return {
    url,
    hostname,
    rawHeaders,
    headersError,
    observatory,
    hasCaa,
    hasDmarc,
  };
}
