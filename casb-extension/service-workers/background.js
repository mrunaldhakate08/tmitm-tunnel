// Define the default configuration values
extensionConfig = {
  shopify_plus: {
      enable: false,
      access_token: "default"
  },
  shopify_non_plus: {
      casb: {
        enable: false,
      },
      sso: {
        enable: false,
      },
      multi_staff:{
        enable: false,
      },
      access_token: "default"
  },
  google:{
    enable:false,
    access_token:"default"
  },
  state:{
    selected_os: "default",
    organization_policy_config:{
      is_fetched: "default",
      domain: "default"
    },
    is_extension_enabled:false,
  }
}

const storage = chrome.storage.local;

// Defining the Initial values for the extension configuration
storage.get("moExtensionConfig",function(conf){
  console.log(conf.moExtensionConfig)
  if(conf.moExtensionConfig == undefined){
    storage.set({ moExtensionConfig: extensionConfig }, () => {
      console.log('Configuration updated..!!');
    });    
  }
});



importScripts('./worker.js');

shopifyCasbDomainList = ['*://admin.shopify.com/*', '*://*.shopifycloud.com/*', '*://*.shopifyapps.com/*', '*://*.shopifysvc.com/*','*://accounts.shopify.com/*']

function FindProxyForURL(url, host) {
  shopifyProxyWildCard = "*shopify.com|*shopifycloud.com|*shopifyapps.com|*shopifysvc.com|http*admin.shopify.com/login*"
  // use proxy for specific domains

  if (shExpMatch(host, shopifyProxyWildCard))
    return "PROXY scap.miniorange.com:443";
  // // by default use no proxys
  return "DIRECT";
}

function disableProxyScript(url){
  return "DIRECT";
} 

chrome.runtime.onMessage.addListener(function(request, sender, sendResponse) {
  if (request.action === "isExtensionEnabled") {
    storage.get("moExtensionConfig",function (conf) { 
      var extStatus = conf.moExtensionConfig.state.is_extension_enabled == true;
      console.log("extStatus",extStatus);
      sendResponse({ extStatus: extStatus });
    });
  }
  return true;
});

chrome.runtime.onMessage.addListener(function(request, sender, sendResponse) {
  if (request.action === "getAccessToken") {
    storage.get("moExtensionConfig",function (conf) { 
      if(conf.moExtensionConfig.state.is_extension_enabled == true){
        fetch("<COMMON ENDPOINT>", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
          },
          data:{
            "none":"none",
          },
          body: JSON.stringify(request.data),
        })
          .then(response => response.json())
          .then(data => {
            sendResponse({ success: true, data: data });
          })
          .catch(error => {
            console.error(error);
            sendResponse({ success: false, error: error.message });
          });    
      }
      
    });
  }
  return true;
});

chrome.tabs.onUpdated.addListener(function(tabId, changeInfo, tab) {
  if (changeInfo.status === 'loading') {
    storage.get(["moExtensionConfig","session_exists"], function(conf){
        if(conf.session_exists == true){
          disableScapProxy();
        }
        if(conf.session_exists != true && conf.moExtensionConfig.shopify_non_plus.access_token !="default" && conf.moExtensionConfig.shopify_non_plus.access_token !=undefined ){
          console.log("conf.session_exists",conf.session_exists);
          console.log("conf.moExtensionConfig.shopify_non_plus.sso.access_token", conf.moExtensionConfig.shopify_non_plus.access_token);
          enableScapProxy();
        }
    });    
  }
});

chrome.runtime.onMessage.addListener(function (request, sender, sendResponse) {
  if(request.action == "disableProxy" ){
    chrome.proxy.settings.get(
      {'incognito': true},
      function(config) {
        if(config!=undefined && config.value.pacScript.data.includes("FindProxyForURL")){
          disableScapProxy();
          return true;
        }
      }
    );
    
  }
});

chrome.runtime.onMessage.addListener(function (request, sender, sendResponse) {
  if(request.action == "enableProxy" ){
    enableScapProxy();
    return true;
  }
});

chrome.runtime.onMessage.addListener(async function (request, sender, sendResponse) {
  if (request.action == "getCookies") {

    //get current tab id
    const currentTabId = await getCurrentTabId();
    //get all cookie stores
    const cookieStores = await getAllCookieStores();
    //get cookie store for current tab
    const storeWithTab = cookieStores.find(store => store.tabIds.includes(currentTabId));
    //get session status with the cookie store associated with active tab
    const sessionStat = await getSessionStatus(storeWithTab.id);
    console.log("session status: ", sessionStat);
    //set session status in storage
    await setSessionStatInLocalStorage(sessionStat);

    sendResponse({ message: "Value stored successfully" });
  }
});

chrome.runtime.onMessage.addListener(async function (request, sender, sendResponse) {
  if (request.action == "removeCookies") {

    //get current tab id
    const currentTabId = await getCurrentTabId();
    //get all cookie stores
    const cookieStores = await getAllCookieStores();
    //get cookie store for current tab
    const storeWithTab = cookieStores.find(store => store.tabIds.includes(currentTabId));
    //get session status with the cookie store associated with active tab
    await removeAllCookies(storeWithTab.id);
  
    sendResponse({ message: "Value stored successfully" });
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
    console.log(conf.moExtensionConfig);
    if (conf.moExtensionConfig.shopify_plus.enable == true) {
      updateHeader(conf.moExtensionConfig.shopify_plus.access_token, shopifyCasbDomainList);
    }

    if (conf.moExtensionConfig.shopify_non_plus.casb.enable == true ) {
      updateHeader(conf.moExtensionConfig.shopify_non_plus.access_token, shopifyCasbDomainList);
    }

    if(conf.session_exists == false && (conf.moExtensionConfig.shopify_non_plus.sso.enable == true || conf.moExtensionConfig.shopify_non_plus.multi_staff.enable == true)){
      updateHeader(conf.moExtensionConfig.shopify_non_plus.access_token, shopifyCasbDomainList);
    }
  })
}
);
