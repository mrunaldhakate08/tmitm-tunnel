importScripts('./migration-scripts/migration.js');
importScripts('./../application-constants/application-properties.js')
importScripts('./../applications/common/storage-cache.js')
importScripts('./listeners.js')
importScripts('./worker.js');
importScripts('./../applications/common/casbAccessHandler.js');
importScripts('./accessHelper.js');
importScripts('./autoConfig.js');
importScripts('./webrequest-listeners/default-listener.js');
importScripts('./webrequest-listeners/custom-listeners/shopify-listener.js');

var moCasbUris;


globalStorage.init()
  .then(() => {
    console.log('globalStorage initialized in background context');
    
    //disable proxy if extension is turned off
    globalStorage.get(['moExtensionConfig'], function (conf) {
      if (conf.moExtensionConfig != undefined && conf.moExtensionConfig.state.is_extension_enabled != true) {
        disableScapProxy();
      }
    });
  })
  .catch(error => {
    console.error('Failed to initialize storage cache in background:', error);
  });



//intercept the post request and get the data from request body
/*
*/
chrome.webRequest.onBeforeRequest.addListener(
  (details) => {
      const url = new URL(details.url);

      if (url.hostname === app_constants.mo_proxy_domain && url.pathname.includes("/set-access-token")) {
          handleSetAccessToken(details);
      } else if (url.hostname === ("accounts.shopify.com." + app_constants.mo_domain) && url.pathname.includes("/set-access-token")) {
          handleShopifySetAccessToken(details);
      } else if(url.pathname.includes("/miniorange-casb/clear-session")) {
        if(url.pathname.includes("/valgenesis")){
          handleClearValgenesisSession(details);
        } else {
          handleClearCasbSession(details);
        }
      } else {
        return;
      }
  },
  {
      urls: [
          "https://" + app_constants.mo_proxy_domain + "/set-access-token",
          "https://accounts.shopify.com." + app_constants.mo_domain + "/set-access-token*?IsRedirect=true",
          "*://*/miniorange-casb/clear-session?appName*",
          "*://*/miniorange-casb/clear-session/valgenesis?postLogoutRedirectURL*",
      ]
  },
  ["requestBody"]
);

async function handleSetAccessToken(details) {
    globalStorage.get(['moExtensionConfig', 'deviceMetadata'], async function (conf) {
      if (conf.moExtensionConfig.state.is_extension_enabled == true && isAppEnabled(conf.moExtensionConfig)) {
        var application_type = details.requestBody && details.requestBody.formData.ta[0];
        if(!conf.moExtensionConfig[application_type].enable){
          return;
        }
        var domain = new URL(details.requestBody.formData.au[0]).hostname;
        var currentTabId = details.tabId;
        var cookieStores = await getAllCookieStores();
        var storeTabId = cookieStores.find(store => store.tabIds.includes(currentTabId));

        if(details.requestBody && app_constants[application_type]){
          var casbAppTokenCookieValue = await getMoProxyCookieValue(storeTabId.id, domain, app_constants[application_type].mo_proxy_token_name); //application_type in req body should be same as key defined in app_constants  



          if (application_type == "valgenesis"){
            var custom_domain_list = ["*://"+domain+"*"]

            if(app_constants[application_type].custom_rules && app_constants[application_type].custom_rules[domain]){
              custom_domain_list.push(app_constants[application_type].custom_rules[domain])
            }

            headerAssertionHandler(undefined, casbAppTokenCookieValue, conf.deviceMetadata, false, application_type,custom_domain_list);
            setCustomCookie(storeTabId.id, app_constants[application_type].mo_proxy_token_name, domain, casbAppTokenCookieValue);  
            await insertDomainToPacScript(domain);
            await insertDomainToPacScript(app_constants[application_type].custom_rules[domain].replace("*://", ""));
          }else{
            setCustomCookie(storeTabId.id, app_constants[application_type].mo_proxy_token_name, app_constants[application_type].mo_proxy_cookie_domain, casbAppTokenCookieValue);
            headerAssertionHandler(undefined, casbAppTokenCookieValue, conf.deviceMetadata, false, application_type);
          }


          if(application_type !== 'valgenesis' || (application_type === 'valgenesis' && conf.moExtensionConfig.valgenesis.inline_casb.enable === false)){
            await enableScapProxy(application_type);
          }
        }
        
        //handle shopify specific requests
        if (details.requestBody && application_type.includes('shopify')) {
          if (details.requestBody.formData.at[0] != undefined) {
            headerAssertionHandler(undefined, details.requestBody.formData.at[0], conf.deviceMetadata, false, 'shopify')
          }
        }

        //Listener for set access token url
        if (details.url.includes("/set-access-token") && details.method == "POST") {
          if (application_type.includes('shopify')) {
            let redirection_flag = {
              redirect_to_admin: true
            }
            globalStorage.set('redirection_flag', redirection_flag, () => {
              console.log('Configuration updated.');
            })
          }
          moFormData = details.requestBody.formData;
          setAccessToken(moFormData, currentTabId, storeTabId);
        }
      }
    });
  }

chrome.webRequest.onBeforeSendHeaders.addListener(
  function (details) {
    setDeviceMacAddress();
    setSessionKeyInStorage();
    globalStorage.get(['deviceMetadata'], function (conf) {
      try {
        const headers = details.requestHeaders;
        const currMacAddrValue = headers ? headers.find(header => header.name === 'macAddress')?.value : undefined;
        const currOsTypeValue = headers ? headers.find(header => header.name === 'osType')?.value : undefined;
        const moSessionKey = headers ? headers.find(header => header.name === 'mo-x-session-key')?.value : undefined;
        const metadataMissing = currMacAddrValue == undefined || currOsTypeValue == undefined;
        const sessionKeyMissing = moSessionKey == undefined;

        if (metadataMissing || sessionKeyMissing) {
          let deviceMetadata = {
            macAddress: currMacAddrValue,
            osType: currOsTypeValue
          };
  
          if (metadataMissing) {
            deviceMetadata = conf.deviceMetadata;
          }
  
          headerAssertionHandler("default", "default", deviceMetadata);
        }
      } catch (error) {
        console.error('Error in onBeforeSendHeaders listener:', error);
      }
    });
  },
  {
    urls: [
      "https://" + app_constants.mo_proxy_domain + "/saml/*/login*",
      "https://" + app_constants.mo_proxy_domain + "/backend/*/samllogin*",
      "https://" + app_constants.mo_proxy_domain + "/backend/*/acs",
      "https://" + app_constants.mo_proxy_domain + "/casb/device-verification"
    ]
  },
  ["requestHeaders"]
);

chrome.webRequest.onCompleted.addListener(
  function (details) {
    globalStorage.get(['moExtensionConfig'], async function (conf) {
      if (conf.moExtensionConfig.state.is_extension_enabled == true && isAppEnabled(conf.moExtensionConfig)) {
        var currentTab = await getCurrentTab();  
        var currentTabId= currentTab.id;
        var cookieStores = await getAllCookieStores();
        var storeTabId = cookieStores.find(store => store.tabIds.includes(currentTabId));
        for(const mo_login_cookies of app_constants.mo_login_meta_cookies){
          await removeSpecificCookie(storeTabId.id, mo_login_cookies, app_constants.mo_proxy_domain);
        }
      }
    })
  },
  {
    urls: [
      "https://" + app_constants.mo_proxy_domain + "/set-access-token?isAuthorized=true",
      "https://" + app_constants.mo_proxy_domain + "/casb/device-verification-pending",
      "https://" + app_constants.mo_proxy_domain + "/casb/device-verification-denied"
    ]
  },
  ["responseHeaders"],
);

function handleShopifySetAccessToken (details) {
    const url = new URL(details.url);
    const pathname = url.pathname;

    // Get extension configuration
    globalStorage.get(['moExtensionConfig'], async function (conf) {
      if (conf.moExtensionConfig.state.is_extension_enabled === true && isAppEnabled(conf.moExtensionConfig)) {
        const currentTab = await getCurrentTab();
        const currentTabId = currentTab.id;
        const cookieStores = await getAllCookieStores();
        const storeTabId = cookieStores.find(store => store.tabIds.includes(currentTabId));

        setCookieWithOriginalDomain(storeTabId.id, ".shopify.com." + app_constants.mo_domain);

        if (pathname === "/set-access-token") {

          chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
            if (tabs.length > 0) {
              setTimeout(() => {
                chrome.tabs.update(tabs[0].id, { url: "https://admin.shopify.com" });
              }, 200);
            }
          });

          var moProxyCasbCookieValue = await getMoProxyCookieValue(storeTabId?.id, ".shopify.com.miniorange.com", "MOPROXY-X-CASB-SESSION");
          var shopifyInlineCookieValue = await getMoProxyCookieValue(storeTabId?.id, ".shopify.com.miniorange.com", "MOPROXYTOKEN-SHOPIFY-INLINE");

          if (moProxyCasbCookieValue == "true"){
            //update header inline cookie value add header 
            await headerAssertionHandler(undefined, shopifyInlineCookieValue, conf.deviceMetadata, false, "shopify")
            await enableScapProxy("shopify")
          }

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
  }



const defaultHeaderValue = 'default';

function updateHeader(headersInfo, urlPatterns) {
  const baseRule = (pattern) => ({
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
  });

  chrome.declarativeNetRequest.getDynamicRules().then(existingRules => {
    let rulesToRemove = [];
    const incomingFilters = new Set(urlPatterns);
    rulesToRemove = existingRules
      .filter(rule => rule?.condition?.urlFilter && incomingFilters.has(rule.condition.urlFilter))
      .map(rule => rule.id);

    const usedIds = new Set(existingRules.map(r => r.id).filter(id => !rulesToRemove.includes(id)));
    const rules = urlPatterns.map(pattern => ({ id: 0, ...baseRule(pattern) }));
    let nextId = 1;
    for (const rule of rules) {
      while (usedIds.has(nextId)) nextId++;
      rule.id = nextId;
      usedIds.add(nextId);
      nextId++;
    }

    chrome.declarativeNetRequest.updateDynamicRules({
      removeRuleIds: rulesToRemove,
      addRules: rules
    });
  });
}

chrome.webRequest.onAuthRequired.addListener(function (details, callbackFn) {
  callbackFn(getAuth());
}, {
  urls: [
    "<all_urls>",
  ]
}, ['asyncBlocking']);

async function handleClearValgenesisSession(details) {
    let url = new URL(details.url);
    
    const currentTabId = details.tabId;
    const cookieStores = await getAllCookieStores();
    const storeTabId = cookieStores.find(store => store.tabIds.includes(currentTabId));
    extractDomainFromPacScript(url.hostname);
    extractDomainFromPacScript(app_constants["valgenesis"].custom_rules[url.hostname].replace("*://", ""));

    removeAllCookies(storeTabId.id,url.hostname);
    removeSpecificCookie(storeTabId.id, app_constants["valgenesis"].mo_proxy_token_name, app_constants.mo_domain);

  }

async function handleClearCasbSession(details) {
    let url = new URL(details.url);
    const urlParams = url.searchParams;
    const casbApp = urlParams.get('appName'); //appName param value should be same as key defined in app_constants
    const currentTabId = details.tabId;
    const cookieStores = await getAllCookieStores();
    const storeTabId = cookieStores.find(store => store.tabIds.includes(currentTabId));

    for (const app_cookie_details of app_constants[casbApp].app_session_cookies) {
      await removeAllCookies(storeTabId.id,app_cookie_details.domain);
    }
    await removeSpecificCookie(storeTabId.id, app_constants[casbApp].mo_proxy_token_name, app_constants.mo_domain);
    await removeSpecificCookie(storeTabId.id, app_constants[casbApp].mo_proxy_token_name, app_constants[casbApp].mo_proxy_cookie_domain);
    await disableScapProxy(casbApp);

    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      if (tabs.length > 0) {
        chrome.tabs.update(tabs[0].id, { url: app_constants[casbApp].post_logout_redirect_url });
      }
    });
  }


async function initializeExtension() {
  chrome.runtime.setUninstallURL('https://' + app_constants.mo_proxy_domain + '/casb-extension/feedback', async () => {
    var currentTab = await getCurrentTab();
    var currentTabId = currentTab.id;
    var cookieStores = await getAllCookieStores();
    var storeTabId = cookieStores.find(store => store.tabIds.includes(currentTabId));

    setSessionKeyInStorage();
    globalStorage.get(['moExtensionConfig'], async function (conf) {
      var prevExtConfig;
      //get previously loaded configurations if migration is enabled
      if(isMigrationRequired && conf.moExtensionConfig)
        prevExtConfig=JSON.parse(JSON.stringify(conf.moExtensionConfig));

      updatedConfig =  syncExtConfig(conf.moExtensionConfig, app_constants);

      //handle migration if changes in keys
      isMigrationRequired && handleShopifyNonPlusMigration(prevExtConfig,updatedConfig)
      
      globalStorage.set('moExtensionConfig', updatedConfig, () => {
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
      moCasbUris = createGlobalCasbUris(conf.moExtensionConfig);
      setCasbUris(moCasbUris);  
    });
    // moCasbUris = createGlobalCasbUris();
    // setCasbUris(moCasbUris);
    await enableScapProxy();
    setDeviceMacAddress();
    setDlpProxyEndpoint();
    setAgentProxyEndpoint();
    chrome.alarms.create('refreshDeviceMacAddress', { periodInMinutes: 0.25 });
    chrome.alarms.create('setSessionKey', { periodInMinutes: 0.25 });
    chrome.alarms.create('setAgentProxy', { periodInMinutes: 0.25 });
    chrome.alarms.create('setDlpProxy', { periodInMinutes: 1 });
  });
}

chrome.runtime.onInstalled.addListener(async (details) => {
  await initializeExtension();
});
