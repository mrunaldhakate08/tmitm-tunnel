// Remove prompt() usage and use chrome.storage for proxyHost and proxyPort
let proxyHost = 'localhost';
let proxyPort = '443';
let proxyCSV = '';
let moAccessAuth = '';
let customHeaders = '';

function FindProxyForURL(url, host) {
    if (!proxyCSV) return 'DIRECT';
    const csvList = proxyCSV.split(',').map(s => s.trim()).filter(Boolean);
    for (let i = 0; i < csvList.length; i++) {
        if (host.endsWith(csvList[i])) {
            return `PROXY ${proxyHost}:${proxyPort}`;
        }
    }
    return 'DIRECT';
}

async function updateDNRRules() {
  // Remove all previous rules
  await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: [1, 2, 3, 4, 5], addRules: [] });
  if (!proxyCSV) return;
  const csvList = proxyCSV.split(',').map(s => s.trim()).filter(Boolean);
  if (csvList.length === 0) return;

  // Parse custom headers from textarea (key:value per line)
  const headersList = [];
  if (moAccessAuth) {
    headersList.push({ header: "mo-access-auth", operation: "set", value: moAccessAuth });
  }
  if (customHeaders) {
    const lines = customHeaders.split('\n').filter(line => line.trim());
    for (const line of lines) {
      const [key, value] = line.split(':').map(s => s.trim());
      if (key && value) {
        headersList.push({ header: key, operation: "set", value: value });
      }
    }
  }

  if (headersList.length === 0) return;

  // Build rule for each domain
  const rules = csvList.map((domain, idx) => ({
    id: idx + 1,
    priority: 1,
    action: {
      type: "modifyHeaders",
      requestHeaders: headersList
    },
    condition: {
      urlFilter: domain,
      resourceTypes: ["main_frame", "sub_frame", "xmlhttprequest", "script", "image", "font", "stylesheet", "object", "other"]
    }
  }));
  await chrome.declarativeNetRequest.updateDynamicRules({
    removeRuleIds: rules.map(r => r.id),
    addRules: rules
  });
}

function updateProxyFromStorage() {
  chrome.storage.sync.get(['proxyHost', 'proxyPort', 'proxyCSV', 'moAccessAuth', 'customHeaders'], function(data) {
    proxyHost = data.proxyHost || 'localhost';
    proxyPort = data.proxyPort || '443';
    proxyCSV = data.proxyCSV || '';
    moAccessAuth = data.moAccessAuth || '';
    customHeaders = data.customHeaders || '';
    enableScapProxy();
    updateDNRRules();
  });
}

function generatePacScript(proxyHost, proxyPort, csvList) {
  // If CSV contains '*', proxy all traffic
  if (csvList.includes('*')) {
    return `
      function FindProxyForURL(url, host) {
        return "PROXY ${proxyHost}:${proxyPort}";
      }
    `;
  }
  // Support wildcards like *.abc.com
  return `
    function FindProxyForURL(url, host) {
      var domains = ${JSON.stringify(csvList)};
      for (var i = 0; i < domains.length; i++) {
        var d = domains[i];
        if (d.startsWith('*.')) {
          var bare = d.slice(2);
          if (host === bare || host.endsWith('.' + bare)) {
            return "PROXY ${proxyHost}:${proxyPort}";
          }
        } else if (host === d || host.endsWith('.' + d)) {
          return "PROXY ${proxyHost}:${proxyPort}";
        }
      }
      return "DIRECT";
    }
  `;
}

function enableScapProxy(){
    return new Promise((resolve) => {
      chrome.storage.sync.get(['proxyEnabled'], function(data) {
        if (data.proxyEnabled === false) {
          console.log("Proxy is OFF, setting DIRECT mode.");
          chrome.proxy.settings.set(
            { value: { mode: "direct" }, scope: "regular" },
            function () { }
          );
          resolve(true);
          return;
        }
        console.log("enabling proxy....");
        console.log("Proxy host:", proxyHost);
        console.log("Proxy port:", proxyPort);
        console.log("Proxy CSV:", proxyCSV);
        const csvList = proxyCSV.split(',').map(s => s.trim()).filter(Boolean);
        const pacScript = generatePacScript(proxyHost, proxyPort, csvList);
        console.log("PAC script being set:", pacScript);
        config = {
          mode: "pac_script",
          pacScript: { data: pacScript }
        };
        chrome.proxy.settings.set(
          { value: config, scope: "regular" },
          function () { }
        );
        resolve(true);
      });
    })
}

// Listen for messages from popup to update proxy
chrome.runtime.onMessage.addListener(function(request, sender, sendResponse) {
  if (request.type === 'UPDATE_PROXY') {
    updateProxyFromStorage();
  }
});

// Initialize proxy settings from storage on startup
updateProxyFromStorage();