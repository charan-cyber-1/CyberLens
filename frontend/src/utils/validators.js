/**
 * Validates and normalizes target URLs for CyberLens
 */

export function validateUrl(input) {
  if (!input || typeof input !== 'string') {
    return { isValid: false, error: 'URL or Domain cannot be empty.' };
  }

  const trimmed = input.trim();

  // Basic regex check for domain or full URL
  const domainPattern = /^(https?:\/\/)?([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}(:\d+)?(\/.*)?$/;
  const ipPattern = /^(https?:\/\/)?(\d{1,3}\.){3}\d{1,3}(:\d+)?(\/.*)?$/;

  if (!domainPattern.test(trimmed) && !ipPattern.test(trimmed)) {
    return {
      isValid: false,
      error: 'Please enter a valid domain or URL (e.g., example.com or https://example.com)',
    };
  }

  // Format into standard URL
  let formattedUrl = trimmed;
  if (!/^https?:\/\//i.test(formattedUrl)) {
    formattedUrl = 'https://' + formattedUrl;
  }

  try {
    const parsed = new URL(formattedUrl);
    return {
      isValid: true,
      url: parsed.href,
      hostname: parsed.hostname,
      protocol: parsed.protocol.replace(':', ''),
      port: parsed.port || (parsed.protocol === 'https:' ? '443' : '80'),
    };
  } catch (err) {
    return {
      isValid: false,
      error: 'Invalid URL structure: ' + err.message,
    };
  }
}

export function formatTimeAgo(timestamp) {
  if (!timestamp) return 'Just now';
  const diff = Date.now() - new Date(timestamp).getTime();
  const minutes = Math.floor(diff / 60000);
  if (minutes < 1) return 'Just now';
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.floor(hours / 24);
  return `${days}d ago`;
}
