// Define the default configuration values
extensionConfig = {
  shopify_plus: {
      enable: false,
      access_token: "default",
      private_window_access_token: "default"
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
      access_token: "default",
      private_window_access_token: "default"
  },
  google:{
    enable:false,
    access_token:"default",
    private_window_access_token: "default"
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
  if(conf.moExtensionConfig == undefined){
    storage.set({ moExtensionConfig: extensionConfig }, () => {
      console.log('Configuration updated.');
    });    
  }
});

//disable proxy if extension is turned off
storage.get(["moExtensionConfig"], function (conf) {
  if(conf.moExtensionConfig != undefined && conf.moExtensionConfig.state.is_extension_enabled != true){
    disableScapProxy();
  } 
});

importScripts('./worker.js');
importScripts('./../applications/common/set-access-token.js')

shopifyCasbDomainList = ['*://*.shopify.com/*', '*://*.shopifycloud.com/*', '*://*.shopifyapps.com/*', '*://*.shopifysvc.com/*','*://accounts.shopify.com/*']
//enable scap proxy script
function FindProxyForURL(url, host) {
  shopifyProxyWildCard = "*shopify.com|*shopifycloud.com|*shopifyapps.com|*shopifysvc.com"
  // use proxy for specific domains

  if (shExpMatch(host, shopifyProxyWildCard))
    return "PROXY scap.miniorange.com:443";
  // // by default use no proxys
  return "DIRECT";
}

//disable scap proxy script
function disableProxyScript(url){
  return "DIRECT";
} 

//get the extension status
chrome.runtime.onMessage.addListener(function(request, sender, sendResponse) {
  if (request.action === "isExtensionEnabled") {
    storage.get("moExtensionConfig",function (conf) { 
      var extStatus = conf.moExtensionConfig.state.is_extension_enabled;
      sendResponse({ extStatus: extStatus });
    });
  }
  return true;
});

//intercept the post request and get the data from request body
chrome.webRequest.onBeforeRequest.addListener(
  function (details) {
    if (details.url.includes("/set-access-token") && details.method === "POST") {
      moFormData=details.requestBody.formData;
      setAccessToken(moFormData,details.tabId);
    }
  },
  { urls: ["https://proxy.miniorange.com/set-access-token*"] },
  ["requestBody"],
);

//enable proxy based on the the app configurations and flush the access token based on the session status
chrome.tabs.onUpdated.addListener(function(tabId, changeInfo, tab) {
  if (changeInfo.status === 'loading') {
    storage.get(["moExtensionConfig","session_exists"], async function(conf){
        console.log("configurations", conf.moExtensionConfig)
        //check incognito window status
        isIncognitoWindow = await checkWindow();
        if(isIncognitoWindow == true){
          varAccessToken="private_window_access_token";
        }else{
            varAccessToken="access_token";
        }

        if(conf.moExtensionConfig.state.is_extension_enabled == true){
          //keep scap proxy enabled for shopify casb
          if(conf.session_exists == true && conf.moExtensionConfig.shopify_non_plus.casb.enable != true && conf.moExtensionConfig.shopify_plus.enable !=true){
            disableScapProxy();
          }
          //handle shopify non-plus
          if(conf.session_exists != true && conf.moExtensionConfig.shopify_non_plus[varAccessToken] !="default" && conf.moExtensionConfig.shopify_non_plus[varAccessToken] !=undefined ){
            if(conf.moExtensionConfig.shopify_non_plus.sso.enable == true || conf.moExtensionConfig.shopify_non_plus.multi_staff.enable == true || conf.moExtensionConfig.shopify_non_plus.casb.enable == true){
              enableScapProxy();
            }
          }
          //handle shopify plus casb 
          if(conf.session_exists != true && conf.moExtensionConfig.shopify_plus[varAccessToken] !="default" && conf.moExtensionConfig.shopify_plus[varAccessToken] !=undefined){
            if(conf.moExtensionConfig.shopify_plus.enable == true){
              enableScapProxy();
              updateHeader(conf.moExtensionConfig.shopify_plus[varAccessToken], shopifyCasbDomainList);
            }
          }
        }else{
          //disable proxy if extension is turned off
          disableScapProxy();
        }
    });    
  }
});

//Listener for disabling scap proxy even on incognito window
chrome.runtime.onMessage.addListener(function (request, sender, sendResponse) {
  if(request.action == "disableProxy" ){

    //check if the user has enabled the extension in the incognito mode and set the incognito flag accordingly
    chrome.extension.isAllowedIncognitoAccess(function (isAllowed){
      var incognitoFlag = isAllowed ? true : false;
      chrome.proxy.settings.get(
        {'incognito': incognitoFlag},
        function(config) {
          if(config!=undefined && config.value.pacScript.data.includes("FindProxyForURL")){
            storage.get(["moExtensionConfig"], function (conf) {
              if(conf.moExtensionConfig.state.is_extension_enabled == true){
                disableScapProxy();
              }  
            });
            return true;
          }
        }
      );
    })
    
  }
});

//Listener for enabling scap proxy
chrome.runtime.onMessage.addListener(function (request, sender, sendResponse) {
  if(request.action == "enableProxy" ){
    storage.get(["moExtensionConfig"], function (conf) {
      if(conf.moExtensionConfig.state.is_extension_enabled == true){
        enableScapProxy();
      }  
    });
    return true;
  }
});

//Get cookies from the current active Tab cookie store and upadate the session status
chrome.runtime.onMessage.addListener(async function (request, sender, sendResponse) {
  if (request.action == "getCookies") {

    //get current tab id
    const currentTabId = await getCurrentTabId();
    //get all cookie stores
    const cookieStores = await getAllCookieStores();
    //get cookie store for current tab
    const storeWithTab = cookieStores.find(store => store.tabIds.includes(currentTabId));
    //get session status with the cookie store associated with active tab
    const sessionStat = await getSessionStatus(storeWithTab.id, request.domainName);
    console.log("session status: ", sessionStat);
    //set session status in storage
    await setSessionStatInLocalStorage(sessionStat);

    sendResponse({ message: "Value stored successfully" });
  }
});


//remove cookies from current active tab cookie store
chrome.runtime.onMessage.addListener(async function (request, sender, sendResponse) {
  if (request.action == "removeCookies") {

    //get current tab id
    const currentTabId = await getCurrentTabId();
    //get all cookie stores
    const cookieStores = await getAllCookieStores();
    //get cookie store for current tab
    const storeWithTab = cookieStores.find(store => store.tabIds.includes(currentTabId));
    //get session status with the cookie store associated with active tab
    await removeAllCookies(storeWithTab.id, request.domain);
  
    sendResponse({ message: "Value stored successfully" });
  }
});


chrome.runtime.onMessage.addListener(async function (request, sender, sendResponse) {
  if(request.action == "checkIncognitoWindow"){
    isIncognito = await checkWindow();
    sendResponse({ isIncognitoWindow: isIncognito });
  }
})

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
    //check if window is incognito window
    isIncognitoWindow = await checkWindow();
    if(isIncognitoWindow == true){
      varAccessToken="private_window_access_token";
    }else{
      varAccessToken="access_token";
    }
    if (conf.moExtensionConfig.shopify_plus.enable == true && conf.moExtensionConfig.shopify_plus[varAccessToken] != "default") {
      updateHeader(conf.moExtensionConfig.shopify_plus[varAccessToken], shopifyCasbDomainList);
    }
    else if (conf.moExtensionConfig.shopify_non_plus.casb.enable == true && conf.moExtensionConfig.shopify_non_plus[varAccessToken] !="default" ){
      updateHeader(conf.moExtensionConfig.shopify_non_plus[varAccessToken], shopifyCasbDomainList);
    }
    else if(conf.session_exists == false && (conf.moExtensionConfig.shopify_non_plus.sso.enable == true || conf.moExtensionConfig.shopify_non_plus.multi_staff.enable == true) && conf.moExtensionConfig.shopify_non_plus[varAccessToken]!="default"){
      updateHeader(conf.moExtensionConfig.shopify_non_plus[varAccessToken], shopifyCasbDomainList);
    }
    else{
      updateHeader('default', shopifyCasbDomainList);
      disableScapProxy();
    }
  })
}
);

//Listener to generate random password 
chrome.runtime.onMessage.addListener(function (request, sender, sendResponse) {
  if(request.action == "generatePass" ){
    const randomString = generateRandomString(request.length);
    sendResponse({ 'pass' :randomString });
  }
});

//listener for the the reseting access token to default
chrome.runtime.onMessage.addListener( async function(request){
  if(request.action == "resetMOAccessToken"){
    isIncognito = await checkWindow();
    if(isIncognito == true){
      varAccessToken="private_window_access_token";
    }else{
      varAccessToken="access_token";
    }
    resetAccessToken(varAccessToken);
  }
  return true
});

//reset access token on incognito window removal and disable proxy
chrome.windows.onRemoved.addListener((windowId) => {
  chrome.windows.getAll({}, (windows) => {
    //filter only incognito windows
    const remainingIncognitoWindows = windows.filter(window => window.incognito).length;
    if (remainingIncognitoWindows == 0) {
      resetAccessToken("private_window_access_token");
      disableScapProxy();
    }
  });
});

chrome.runtime.onMessage.addListener(async function(request){
  if(request.action == "deleteFormPostData"){
    deleteFormPostData();
  }
  return true;
})