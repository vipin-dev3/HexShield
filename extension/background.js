const DEFAULT_HEXSHIELD_URL = 'http://localhost:5173';

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id: 'hexshield-inspect-link',
    title: 'Inspect Link with HexShield',
    contexts: ['link'],
  });
  chrome.contextMenus.create({
    id: 'hexshield-inspect-selection',
    title: 'Inspect Selected Text with HexShield',
    contexts: ['selection'],
  });
});

chrome.contextMenus.onClicked.addListener(async (info) => {
  const stored = await chrome.storage.local.get(['hexshieldBaseUrl']);
  const baseUrl = (stored.hexshieldBaseUrl || DEFAULT_HEXSHIELD_URL).replace(/\/$/, '');

  if (info.menuItemId === 'hexshield-inspect-link' && info.linkUrl) {
    const target = `${baseUrl}/?channel=url&payload=${encodeURIComponent(info.linkUrl)}`;
    chrome.tabs.create({ url: target });
  } else if (info.menuItemId === 'hexshield-inspect-selection' && info.selectionText) {
    const text = info.selectionText.trim();
    const channel = /^https?:\/\//i.test(text) ? 'url' : 'sms';
    const target = `${baseUrl}/?channel=${channel}&payload=${encodeURIComponent(text)}`;
    chrome.tabs.create({ url: target });
  }
});
