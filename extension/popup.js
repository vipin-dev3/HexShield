const baseUrlInput = document.getElementById('baseUrl');
const payloadInput = document.getElementById('payload');
const inspectBtn = document.getElementById('inspectBtn');

chrome.storage.local.get(['hexshieldBaseUrl'], (res) => {
  if (res.hexshieldBaseUrl) {
    baseUrlInput.value = res.hexshieldBaseUrl;
  }
});

inspectBtn.addEventListener('click', () => {
  const baseUrl = (baseUrlInput.value || 'http://localhost:5173').trim().replace(/\/$/, '');
  const payload = (payloadInput.value || '').trim();
  chrome.storage.local.set({ hexshieldBaseUrl: baseUrl });
  if (!payload) return;
  const channel = /^https?:\/\//i.test(payload) ? 'url' : 'sms';
  chrome.tabs.create({ url: `${baseUrl}/?channel=${channel}&payload=${encodeURIComponent(payload)}` });
});
