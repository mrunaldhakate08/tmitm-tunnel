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
    return "PROXY scap.miniorange.com:443";
  // // by default use no proxys
  return "DIRECT";
}

function disableProxyScript(url){
  return "DIRECT";
} 

function enableScapProxy(){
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

function disableScapProxy(){
  config = {
    mode: "pac_script",
    pacScript: {}
  };
  config.pacScript.data = disableProxyScript.toString();
  chrome.proxy.settings.set(
    { value: config, scope: "regular" },
    function () { }
  );
} 


function getCurrentTabId() {
  return new Promise((resolve) => {
    chrome.tabs.query({ active: true, currentWindow: true }, function(tabs) {
      if (tabs.length > 0) {
        resolve(tabs[0].id);
      }
    });
  });
}


function getAllCookieStores() {
  return new Promise((resolve) => {
    chrome.cookies.getAllCookieStores(function(cstores) {
      resolve(cstores);
    });
  });
}

function getSessionStatus(store_id){
  return new Promise((resolve) => {
    let identity_session_cookie=false;
    let sid_cookie=false;
    let is_loggedin= false;
    chrome.cookies.getAll({domain:"shopify.com", storeId :store_id},function(cookies) {
      for (var i = 0; i < cookies.length; i++) {
        
        if(cookies[i].name=="logged_in"){
          is_loggedin= true;
        }
        if(cookies[i].name=="_identity_session"){
          identity_session_cookie=true;
        }
        if(cookies[i].name=="koa.sid"){
          sid_cookie=true;
        }
      }
      resolve(is_loggedin && identity_session_cookie && sid_cookie);
    });
  });
}

function setSessionStatInLocalStorage(sessionStat) {
  return new Promise((resolve) => {
    storage.set({
      "session_exists":sessionStat,
      }, function() {
      resolve();
    });
  });
}


chrome.tabs.onUpdated.addListener(function(tabId, changeInfo, tab) {
  if (changeInfo.status === 'loading') {
    storage.get(["moExtensionConfig","session_exists"], function(conf){
        if(conf.session_exists == true){
          disableScapProxy();
        }
        if(conf.session_exists != true && conf.moExtensionConfig.shopify_non_plus.sso.access_token !="default"){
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
    //set session status in storage
    await setSessionStatInLocalStorage(sessionStat);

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
    if (conf.moExtensionConfig.shopify_plus.casb.enable == true) {
      updateHeader(conf.moExtensionConfig.shopify_non_plus.sso.access_token, shopifyCasbDomainList);
    }

    if (conf.moExtensionConfig.shopify_non_plus.casb.enable == true) {
      updateHeader(conf.moExtensionConfig.shopify_non_plus.sso.access_token, shopifyCasbDomainList);
    }

    if(conf.session_exists == false && conf.moExtensionConfig.shopify_non_plus.sso.enable == true){
      updateHeader(conf.moExtensionConfig.shopify_non_plus.sso.access_token, shopifyCasbDomainList);
    }
  })
}
);
