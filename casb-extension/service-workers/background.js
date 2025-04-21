
const storage = chrome.storage.local;
importScripts('./migration-scripts/migration.js');
importScripts('./../application-constants/application-properties.js')
importScripts('./listeners.js')
importScripts('./worker.js');
importScripts('./../applications/common/set-access-token.js');
importScripts('./auth.js');
importScripts('./proxy.js');
importScripts('./webrequest-listeners/default-listener.js');
importScripts('./webrequest-listeners/custom-listeners/shopify-listener.js');

var moCasbUris;


//disable proxy if extension is turned off
storage.get(["moExtensionConfig"], function (conf) {
  if (conf.moExtensionConfig != undefined && conf.moExtensionConfig.state.is_extension_enabled != true) {
    disableScapProxy();
  }
});


//intercept the post request and get the data from request body
/*
*/
chrome.webRequest.onBeforeRequest.addListener(
  function (details) {
    storage.get(["moExtensionConfig",], async function (conf) {
      if (conf.moExtensionConfig.state.is_extension_enabled == true && isAppEnabled(conf.moExtensionConfig)) {
        var application_type = details.requestBody && details.requestBody.formData.ta[0];
        if(!conf.moExtensionConfig[application_type].enable){
          return;
        }
        var currentTabId = details.tabId;
        var cookieStores = await getAllCookieStores();
        var storeTabId = cookieStores.find(store => store.tabIds.includes(currentTabId));

        var headers = details.requestHeaders;
        var currMacAddrValue = await headers ? headers.find(header => header.name === 'macAddress') : undefined;
        var currOsTypeValue = await headers ? headers.find(header => header.name === 'osType') : undefined;

        var deviceMetadata = {"macAddress":currMacAddrValue, "osType":currOsTypeValue}
        

        if(details.requestBody && app_constants[application_type]){
          var proxyTokenHeader = headers ? headers.find(header => header.name === app_constants.mo_custom_auth_header_name) : undefined;
          var casbAppTokenCookieValue = await getMoProxyCookieValue(storeTabId.id, "miniorange.com", app_constants[application_type].mo_proxy_token_name); //application_type in req body should be same as key defined in app_constants  
          setCustomCookie(storeTabId.id, app_constants[application_type].mo_proxy_token_name, app_constants[application_type].mo_proxy_cookie_domain, casbAppTokenCookieValue);
          headerAssertionHandler(proxyTokenHeader, casbAppTokenCookieValue, moCasbUris.appSpecificDomains[application_type], deviceMetadata);

          await enableScapProxy(application_type);
        }
        
        //handle shopify specific requests
        if (details.requestBody && application_type.includes('shopify')) {
          var proxyTokenHeader = headers ? headers.find(header => header.name === app_constants.mo_custom_auth_header_name) : undefined;
          if (details.requestBody.formData.at[0] != undefined) {
            headerAssertionHandler(proxyTokenHeader, details.requestBody.formData.at[0], moCasbUris.appSpecificDomains.shopify,deviceMetadata)
          }
        }

        //Listener for set access token url
        if (details.url.includes("/set-access-token") && details.method == "POST") {
          if (application_type.includes('shopify')) {
            let redirection_flag = {
              redirect_to_admin: true
            }
            storage.set({ redirection_flag: redirection_flag }, () => {
              console.log('Configuration updated.');
            })
          }
          moFormData = details.requestBody.formData;
          setAccessToken(moFormData, currentTabId, storeTabId);
        }

        for(const mo_login_cookies of app_constants.mo_login_meta_cookies){
          await removeSpecificCookie(storeTabId.id, mo_login_cookies, "proxy.miniorange.com");
        }
        
        if(details.url.includes("/casb/device-verification")){
          headerAssertionHandler("default","default",app_constants.mo_proxy_base_domain_regex, deviceMetadata);
        }
      }
    })
  },
  {
    urls: [
      "https://proxy.miniorange.com/set-access-token",
    ]
  },
  ["requestBody"],
);



chrome.webRequest.onCompleted.addListener(
  function (details) {
    storage.get(["moExtensionConfig",], async function (conf) {
      if (conf.moExtensionConfig.state.is_extension_enabled == true && isAppEnabled(conf.moExtensionConfig)) {
        var currentTab = await getCurrentTab();  
        var currentTabId= currentTab.id;
        var cookieStores = await getAllCookieStores();
        var storeTabId = cookieStores.find(store => store.tabIds.includes(currentTabId));
        for(const mo_login_cookies of app_constants.mo_login_meta_cookies){
          await removeSpecificCookie(storeTabId.id, mo_login_cookies, "proxy.miniorange.com");
        }
      }
    })
  },
  {
    urls: [
      "https://proxy.miniorange.com/set-access-token?isAuthorized=true",
      "https://proxy.miniorange.com/casb/device-verification-pending",
      "https://proxy.miniorange.com/casb/device-verification-denied"
    ]
  },
  ["responseHeaders"],
);

chrome.webRequest.onBeforeRequest.addListener(
  function (details) {
    const url = new URL(details.url);
    const pathname = url.pathname;

    // Get extension configuration
    storage.get(["moExtensionConfig"], async function (conf) {
      if (conf.moExtensionConfig.state.is_extension_enabled === true && isAppEnabled(conf.moExtensionConfig)) {
        const currentTab = await getCurrentTab();
        const currentTabId = currentTab.id;
        const cookieStores = await getAllCookieStores();
        const storeTabId = cookieStores.find(store => store.tabIds.includes(currentTabId));

        setCookieWithOriginalDomain(storeTabId.id, ".shopify.com.miniorange.com");

        if (pathname === "/set-access-token") {

          chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
            if (tabs.length > 0) {
              setTimeout(() => {
                chrome.tabs.update(tabs[0].id, { url: "https://admin.shopify.com" });
              }, 200);
            }
          });

        } else if (pathname === "/set-access-token-shopify-plus") {
          let storePath = "";
          if (
            details.requestBody &&
            details.requestBody.formData &&
            details.requestBody.formData.storePath
          ) {
            storePath = details.requestBody.formData.storePath[0];
          }

          chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
            if (tabs.length > 0) {
              setTimeout(() => {
                let newUrl = "https://admin.shopify.com";
                if (storePath) {
                  newUrl += storePath;
                }
                chrome.tabs.update(tabs[0].id, { url: newUrl });
              }, 200);
            }
          });

          enableScapProxy("shopify");
        }
      }
    });
  },
  {
    urls: [
      "https://accounts.shopify.com.miniorange.net/set-access-token*?IsRedirect=true"
    ]
  },
  ["requestBody"]
);



const defaultHeaderValue = 'default';

function updateHeader(headersInfo, urlPatterns) {
  const rules = urlPatterns.map((pattern, index) => ({
    id: index + 1,
    priority: 1,
    action: {
      type: "modifyHeaders",
      requestHeaders: headersInfo.map(headerInfo => ({
        header: headerInfo[0],
        operation: "set",
        value: headerInfo[1] || defaultHeaderValue
      }))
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

chrome.webRequest.onAuthRequired.addListener(function (details, callbackFn) {
  callbackFn(getAuth());
}, {
  urls: [
    "<all_urls>",
  ]
}, ['asyncBlocking']);

chrome.webRequest.onBeforeRequest.addListener(
  async function (details) {
    let url = new URL(details.url);
    const urlParams = url.searchParams;
    const casbApp = urlParams.get('appName'); //appName param value should be same as key defined in app_constants
    const currentTabId = details.tabId;
    const cookieStores = await getAllCookieStores();
    const storeTabId = cookieStores.find(store => store.tabIds.includes(currentTabId));

    for (const app_cookie_details of app_constants[casbApp].app_session_cookies) {
      await removeAllCookies(storeTabId.id,app_cookie_details.domain);
    }
    await removeSpecificCookie(storeTabId.id, app_constants[casbApp].mo_proxy_token_name, "miniorange.com");
    await removeSpecificCookie(storeTabId.id, app_constants[casbApp].mo_proxy_token_name, app_constants[casbApp].mo_proxy_cookie_domain);
    await disableScapProxy(casbApp);

    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      if (tabs.length > 0) {
        chrome.tabs.update(tabs[0].id, { url: app_constants[casbApp].post_logout_redirect_url });
      }
    });
  },
  {
    urls: [
      "*://*/miniorange-casb/clear-session?appName*",
    ]
  },
  ["requestBody"]
);


chrome.runtime.onInstalled.addListener(async (details) => {
  
  chrome.runtime.setUninstallURL('https://proxy.miniorange.com/casb-extension/feedback', async () => {
    var currentTab = await getCurrentTab();
    var currentTabId = currentTab.id;
    var cookieStores = await getAllCookieStores();
    var storeTabId = cookieStores.find(store => store.tabIds.includes(currentTabId));

    setSessionKeyInStorage();
    storage.get("moExtensionConfig", async function (conf) {
      var prevExtConfig;
      //get previously loaded configurations if migration is enabled
      if(isMigrationRequired && conf.moExtensionConfig)
        prevExtConfig=JSON.parse(JSON.stringify(conf.moExtensionConfig));

      updatedConfig =  syncExtConfig(conf.moExtensionConfig, app_constants);

      //handle migration if changes in keys
      isMigrationRequired && handleShopifyNonPlusMigration(prevExtConfig,updatedConfig)
      
      storage.set({ moExtensionConfig: updatedConfig }, () => {
        console.log('Configuration updated.',updatedConfig);
      });

      for(app in updatedConfig){
        if(updatedConfig[app].enable){
            if(app =="shopify_non_plus" || app=="shopify_plus" )
                app= "shopify"
            
            
            for (const app_cookie_details of app_constants[app].app_session_cookies) {
              await removeAllCookies(storeTabId.id,app_cookie_details.domain);
            }
        }
      }
    });
    moCasbUris = createGlobalCasbUris();
    setCasbUris(moCasbUris);
    await enableScapProxy();
    setDeviceMacAddress();
    setDlpProxyEndpoint();
    chrome.alarms.create('refreshDeviceMacAddress', { periodInMinutes: 1 });
    chrome.alarms.create('setSessionKey', { periodInMinutes: 1 });
    chrome.alarms.create('setDlpProxy', { periodInMinutes: 1 });
  });
});
