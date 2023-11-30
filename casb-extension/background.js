// Define the default configuration values
const extensionConfig = {
  jwt: "default",
};

const storage = chrome.storage.local;

// Defining the Initial values for the extension configuration
storage.set({ moExtensionConfig: extensionConfig }, () => {
  console.log('Configuration updated..!!');
});

shopifyCasbDomainList = ['*://admin.shopify.com/*', '*://*.shopifycloud.com/*','*://*.shopifyapps.com/*','*://*.shopifysvc.com/*']

function FindProxyForURL(url, host) {
  // use proxy for specific domains
  if (shExpMatch(host, "*shopify.com|*shopifycloud.com|*shopifyapps.com|*shopifysvc.com") || shExpMatch(url, "http*admin.shopify.com/login*"))
    return "PROXY scap.miniorange.com:443";

  // by default use no proxy
  return "DIRECT";
}

config = {
  mode: "pac_script",
  pacScript: {}
};

config.pacScript.data = FindProxyForURL.toString();

chrome.proxy.settings.set(
  { value: config, scope: "regular" },
  function () { }
);


const defaultHeaderValue = 'default';

function updateHeader(value, urlPatterns) {
  const headerValue = value || defaultHeaderValue;
  const rules = urlPatterns.map((pattern, index) => ({
    id: index + 1,
    priority: 1,
    action: {
      type: "modifyHeaders",
      requestHeaders: [{
        header: "X-Access-Auth",
        operation: "set",
        value: headerValue
      }]
    },
    condition: {
      urlFilter: pattern,
      resourceTypes: [
        "main_frame",
        "sub_frame",
        "stylesheet",
        "script",
        "image",
        "object",
        "xmlhttprequest",
        "other",
        "ping",
        "websocket",
        "media",
        "font",
        "csp_report"
      ]
    }
  }));

  chrome.declarativeNetRequest.updateDynamicRules({
    removeRuleIds: rules.map((_, index) => index + 1),
    addRules: rules
  });
}

// Adding X-Access-Auth Header to validate requests over the MITM server
chrome.tabs.onUpdated.addListener(function
  (tabId, changeInfo, tab) {
  storage.get("moExtensionConfig", async function (conf) {
    updateHeader(conf.moExtensionConfig.jwt,shopifyCasbDomainList);
  })

}
);


// chrome.runtime.onMessage.addListener(
//   function(request, sender, sendResponse) {
//     console.log("Data received from content script:", request.key);
//     // Additional logic for the received data
//   }
// );