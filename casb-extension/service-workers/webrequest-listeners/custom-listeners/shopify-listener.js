
var moCasbUris;

// Initialize moCasbUris from storage
function initializeCasbUris() {
    return new Promise((resolve) => {
        globalStorage.get(["moExtensionConfig"], async function (conf) {
            moCasbUris = createGlobalCasbUris(conf.moExtensionConfig);
            setCasbUris(moCasbUris);
            resolve();
        });
    });
}

// set cloudflare clearance cookie attributes in storage
  globalStorage.get(["cf_cookie_attrs", "moExtensionConfig"], function (conf) {
    if (conf.cf_cookie_attrs == undefined) {
      globalStorage.set("cf_cookie_attrs", app_constants.shopify.cf_cookie_config, () => {
        console.log('Configuration updated.', app_constants.shopify.cf_cookie_config);
      });
    }
  });

/* Handle all Shopify application requests
  check if session and access token exists and enable/disable proxy accordingly
*/

// Initialize and then set up the listener
initializeCasbUris().then(() => {
    chrome.webRequest.onBeforeSendHeaders.addListener(
    async function (details) {
      globalStorage.get(["moExtensionConfig", "session_exists", "redirection_flag", "cf_cookie_attrs"], async function (conf) {

        if (conf.moExtensionConfig.state.is_extension_enabled) {
          
          if(!conf.moExtensionConfig.shopify_plus && !conf.moExtensionConfig.shopify_non_plus)
            return;
          
          var currentTabId = details.tabId;
          var cookieStores = await getAllCookieStores();
          var storeTabId = cookieStores.find(store => store.tabIds.includes(currentTabId));
          // var mo_proxy_token_value = storeTabId != undefined && storeTabId.id != undefined ? await getMoProxyCookieValue(storeTabId.id, app_constants.shopify.mo_proxy_cookie_domain, app_constants.shopify.mo_proxy_token_name) : "default";
          var mo_proxy_token_value =  await getMoProxyCookieValue(storeTabId?.id, ".shopify.com", "MOPROXYTOKEN-SHOPIFY-INLINE");


          var shopify_session_status=await checkIfCookieExists(storeTabId.id, app_constants.shopify.app_session_cookie_domain, app_constants.shopify.app_session_cookies);
          UpdateSessionStatus(shopify_session_status);  
  
          //bypass cloudflare captchas
          var cf_clearance_cookie_value = await getMoProxyCookieValue(storeTabId?.id, conf.cf_cookie_attrs.cf_clearance_cookie_domain, conf.cf_cookie_attrs.cf_clearance_cookie_name);
  
          if (cf_clearance_cookie_value != "default") {
            updateCookie(storeTabId.id, conf.cf_cookie_attrs.cf_clearance_cookie_name, conf.cf_cookie_attrs.cf_clearance_cookie_domain, cf_clearance_cookie_value)
  
            conf.cf_cookie_attrs.cf_clearance_cookie_value = cf_clearance_cookie_value;
  
            var currDate = new Date();
            var expDate = new Date(currDate.getFullYear(), currDate.getMonth(), currDate.getDate() + 15);
            conf.cf_cookie_attrs.cf_cookie_expiry_to_set = expDate.toString();
  
            globalStorage.set("cf_cookie_attrs", conf.cf_cookie_attrs, () => {
            });
          }
  
          //handle logout
          if (details && details.url.includes(app_constants.shopify.app_logout_endpoint)) {
            disableScapProxy("shopify");
            await removeAllCookies(storeTabId.id, app_constants.shopify.app_session_cookie_domain);
            updateCookie(storeTabId.id, app_constants.shopify.mo_proxy_token_name, app_constants.shopify.mo_proxy_cookie_domain, "default");
            chrome.tabs.update(details.tabId, { url: "https://www.shopify.com" });
          }
  
          /*
          This is to handle accounts.shopify.com as the common login endpoint  
          */
          if (details && details.url.includes(app_constants.shopify.app_login_endpoint)) {
            if (conf.session_exists != true && mo_proxy_token_value == "default" && isAppEnabled(conf.moExtensionConfig.shopify_non_plus)) {
              chrome.tabs.update(details.tabId, { url: "https://accounts.shopify.com" });
            }
          }
  
          //handle lookup flow of SP initiated flow when token and session do not exist
          if (details && details.url.includes('/lookup')) {
            if (isAppEnabled(conf.moExtensionConfig.shopify_non_plus)) {
              if (conf.session_exists !== true && mo_proxy_token_value == "default" && conf.moExtensionConfig.shopify_non_plus.sso_url) {
                await removeAllCookies(storeTabId.id, app_constants.shopify.app_session_cookie_domain);
                chrome.tabs.update(details.tabId, { url: conf.moExtensionConfig.shopify_non_plus.sso_url });
              }
            }
          }
  
  
          //handle redirection to accounts
          if (details && details.url.includes('accounts') && details.url.includes('personal')) {
            if (conf.redirection_flag && conf.redirection_flag.redirect_to_admin == true) {
              conf.redirection_flag.redirect_to_admin = false;
              globalStorage.set("redirection_flag", conf.redirection_flag, () => {
              });
              chrome.tabs.update(details.tabId, { url: "https://admin.shopify.com" });
            }
          }
  


          var headers = details.requestHeaders;
          var proxyTokenHeader = headers ? headers.find(header => header.name === app_constants.mo_custom_auth_header_name) : undefined;

          var currMacAddrValue = await headers ? headers.find(header => header.name === 'macAddress') : undefined;
          var currOsTypeValue = await headers ? headers.find(header => header.name === 'osType') : undefined;

          var deviceMetadata = {"macAddress":currMacAddrValue, "osType":currOsTypeValue}
  
          //always update header with updated cookie value
          headerAssertionHandler(proxyTokenHeader, mo_proxy_token_value, deviceMetadata, false, 'shopify');
  
          //keep scap proxy enabled for shopify casb
          if (conf.session_exists == true && conf.moExtensionConfig.shopify_non_plus.casb.enable != true && conf.moExtensionConfig.shopify_plus.enable != true) {
            disableScapProxy("shopify");
          }
          else if (mo_proxy_token_value != "default" && conf.session_exists != true) {
            if (isAppEnabled(conf.moExtensionConfig.shopify_non_plus) || isAppEnabled(conf.moExtensionConfig.shopify_plus)) {
              // enableScapProxy("shopify");
            }
          }
          else if (mo_proxy_token_value == "default" && details.frameId >= 0 && storeTabId != undefined && storeTabId.id != undefined) {
            disableScapProxy("shopify");
          }
        } else {
          //disable proxy and header if the extension is not enabled
          var defaultDeviceMetadata = {"macAddress":"default", "osType":"default"}
          disableScapProxy();
          headerAssertionHandler(proxyTokenHeader, "default", defaultDeviceMetadata, false, 'shopify');
        }
      });
    },
    {
      urls: moCasbUris.appSpecificDomains.shopify
    },
    ["requestHeaders"]
  );
});