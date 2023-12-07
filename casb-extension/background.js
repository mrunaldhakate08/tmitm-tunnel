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
      access_token: "default",
    }
  }
};

const storage = chrome.storage.local;

// Defining the Initial values for the extension configuration
storage.set({ moExtensionConfig: extensionConfig }, () => {
  console.log('Configuration updated..!!');
});

shopifyCasbDomainList = ['*://admin.shopify.com/*', '*://*.shopifycloud.com/*', '*://*.shopifyapps.com/*', '*://*.shopifysvc.com/*','*://accounts.shopify.com/*']

function FindProxyForURL(url, host) {
  shopifyProxyWildCard = "*shopify.com|*shopifycloud.com|*shopifyapps.com|*shopifysvc.com|http*admin.shopify.com/login*"
  // use proxy for specific domains

  if (shExpMatch(host, shopifyProxyWildCard))
    return "PROXY 13.233.114.137:443";

  // // by default use no proxys
  return "DIRECT";
}

function disableProxyScript(url){
  return "DIRECT";
} 

chrome.tabs.onUpdated.addListener(function(tabId, changeInfo, tab) {
  if (changeInfo.status === 'loading') {
    console.log("updated")
    config = {
      mode: "pac_script",
      pacScript: {}
    };
    // storage.get(["disableProxy"], function (proxy_status) {
    //   console.log("disableProxy",proxy_status.disableProxy);
    //   if(proxy_status.disableProxy){
    //     config.pacScript.data = disableProxyScript.toString();
    //   }
    //   else{
    //     config.pacScript.data = FindProxyForURL.toString();
    //   }
    //   chrome.proxy.settings.set(
    //     { value: config, scope: "regular" },
    //     function () { }
    //   );
    // });
    config.pacScript.data = FindProxyForURL.toString();
    
    chrome.proxy.settings.set(
      { value: config, scope: "regular" },
      function () { }
    );
    
  }
});

chrome.runtime.onMessage.addListener(function (request, sender, sendResponse) {
  if(request.action == "disableProxy"){
    config = {
      mode: "pac_script",
      pacScript: {}
    };
    console.log("disabling proxy");
    config.pacScript.data = disableProxyScript.toString();;
    chrome.proxy.settings.set(
      { value: config, scope: "regular" },
      function () {
        sendResponse({ message: "Proxy disbaled" });
      }
    );
    return true;
  }
});


chrome.runtime.onMessage.addListener(function (request, sender, sendResponse) {
  if (request.action == "getCookies") {
    let identity_session_cookie=false;
    let sid_cookie=false;
    chrome.cookies.getAll({domain:"accounts.shopify.com"}, function(cookies) {
      for (var i = 0; i < cookies.length; i++) {
        console.log("cookies", cookies[i].name );
        console.log(cookies[i].name=="_identity_session");
        if(cookies[i].name="_identity_session"){
          identity_session_cookie=true;
        }
        else if(cookies[i].name="koa.sid"){
          sid_cookie=true;
        }
      }
      chrome.storage.local.set({
      "identity_session_cookie":identity_session_cookie,
      "sid_cookie":sid_cookie
      }, function() {
      });
      sendResponse({ message: "Value stored successfully" });
    });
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
  storage.get(["moExtensionConfig","session_exists"], async function (conf) {
    if (conf.moExtensionConfig.shopify_plus.casb.enable == true) {
      updateHeader(conf.moExtensionConfig.shopify_plus.casb.access_token, shopifyCasbDomainList);
    }

    if (conf.moExtensionConfig.shopify_non_plus.enable_casb == true) {
      updateHeader(conf.moExtensionConfig.jwt, shopifyCasbDomainList);
    }
    console.log("updating headers flow",conf.session_exists)
    if(conf.session_exists == false){
      console.log("updating headers")
      console.log("conf.moExtensionConfig.jwt",conf.moExtensionConfig.jwt)
      updateHeader(conf.moExtensionConfig.jwt, shopifyCasbDomainList);
    }
    
  })
}
);
