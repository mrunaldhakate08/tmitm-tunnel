// Define the default configuration values
const extensionConfig = {
  shopify_plus: {
    casb: {
      enable: false,
      access_token: "default"
    }
  },
  shopify_non_plus: {
    casb: {
      enable: false,
      access_token: "default"
    },
    sso: {
      enable: false,
      access_token: "default"
    }
  }
};

const storage = chrome.storage.local;

// Defining the Initial values for the extension configuration
storage.set({ moExtensionConfig: extensionConfig }, () => {
  console.log('Configuration updated..!!');
});

shopifyCasbDomainList = ['*://admin.shopify.com/*', '*://*.shopifycloud.com/*', '*://*.shopifyapps.com/*', '*://*.shopifysvc.com/*']

function FindProxyForURL(url, host) {
  shopifyProxyWildCard = "*shopify.com|*shopifycloud.com|*shopifyapps.com|*shopifysvc.com|http*admin.shopify.com/login*"
  // use proxy for specific domains
  if (shExpMatch(host, shopifyProxyWildCard))
    return "PROXY 127.0.0.1:8000";

  // by default use no proxy
  return "DIRECT";
}

chrome.tabs.onUpdated.addListener(function(tabId, changeInfo, tab) {
  if (changeInfo.status === 'loading') {
    console.log("updated")
    config = {
      mode: "pac_script",
      pacScript: {}
    };
    
    config.pacScript.data = FindProxyForURL.toString();
    
    chrome.proxy.settings.set(
      { value: config, scope: "regular" },
      function () { }
    );
  }

});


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
    if (conf.moExtensionConfig.shopify_plus.casb.enable == true) {
      updateHeader(conf.moExtensionConfig.shopify_plus.casb.access_token, shopifyCasbDomainList);
    }

    if (conf.moExtensionConfig.shopify_non_plus.enable_casb == true) {
      updateHeader(conf.moExtensionConfig.jwt, shopifyCasbDomainList);
    }

  })

}
);
