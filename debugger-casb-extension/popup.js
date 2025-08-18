document.addEventListener('DOMContentLoaded', function () {
  const hostInput = document.getElementById('host');
  const portInput = document.getElementById('port');
  const csvInput = document.getElementById('csv');
  const authInput = document.getElementById('auth');
  const customHeadersInput = document.getElementById('customHeaders');
  const proxyToggle = document.getElementById('proxyToggle');
  const saveBtn = document.getElementById('save');
  const statusDiv = document.getElementById('status');

  // Load saved values
  chrome.storage.sync.get(['proxyHost', 'proxyPort', 'proxyCSV', 'moAccessAuth', 'customHeaders', 'proxyEnabled'], function (data) {
    if (data.proxyHost) hostInput.value = data.proxyHost;
    if (data.proxyPort) portInput.value = data.proxyPort;
    if (data.proxyCSV) csvInput.value = data.proxyCSV;
    if (data.moAccessAuth) authInput.value = data.moAccessAuth;
    if (data.customHeaders) customHeadersInput.value = data.customHeaders;
    proxyToggle.checked = data.proxyEnabled !== false; // default ON
  });

  saveBtn.addEventListener('click', function () {
    const host = hostInput.value || 'localhost';
    const port = portInput.value || '443';
    const csv = csvInput.value || '';
    const auth = authInput.value || '';
    const customHeaders = customHeadersInput.value || '';
    const enabled = proxyToggle.checked;
    chrome.storage.sync.set({ proxyHost: host, proxyPort: port, proxyCSV: csv, moAccessAuth: auth, customHeaders: customHeaders, proxyEnabled: enabled }, function () {
      statusDiv.style.display = 'block';
      statusDiv.textContent = 'Configuration saved successfully';
      setTimeout(() => {
        statusDiv.style.display = 'none';
      }, 2000);
      // Notify background to update proxy
      chrome.runtime.sendMessage({ type: 'UPDATE_PROXY' });
    });
  });

  proxyToggle.addEventListener('change', function () {
    chrome.storage.sync.set({ proxyEnabled: proxyToggle.checked }, function () {
      chrome.runtime.sendMessage({ type: 'UPDATE_PROXY' });
    });
  });
}); 