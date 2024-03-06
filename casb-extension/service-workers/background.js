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
  atlassian:{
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

const app_constants = {
  atlassian:{
    mo_proxy_token_name :"MOPROXYTOKEN-ATLASSIAN",
    mo_proxy_cookie_domain:"atlassian.com",
    app_session_cookie_name:"cloud.session.token",
    app_session_cookie_domain:"id.atlassian.com",
    mo_uuid_cookie_name:"MOUUID-ATLASSIAN",
    mo_uuid_header_name:"mo-user-uuid"
  },
  shopify:{
    mo_proxy_token_name :"MOPROXYTOKEN-SHOPIFY",
    primary_app_session_cookie_name:"_identity_session",
    secondary_app_session_cookie_name:"logged_in",
    tertiary_app_session_cookie_name:"koa.sid",
    app_session_cookie_domain:"shopify.com",
  },
  mo_custom_auth_header_name:"Mo-Access-Auth"
}


const storage = chrome.storage.local;

importScripts('./listeners.js')
importScripts('./worker.js');
importScripts('./../applications/common/set-access-token.js')

const shopifyCasbDomainList = ['*://*.shopify.com/*', '*://*.shopifycloud.com/*', '*://*.shopifyapps.com/*', '*://*.shopifysvc.com/*','*://accounts.shopify.com/*']
const atlassianCasbDomainList = ['*://*.atlassian.com/*','*://*.atlassian.net/*','*://*.shopifyapps.com/*','*://*.shopifysvc.com/*','*://*.us-east-1.prod.public.atl-paas.net/*','*://*.prod.atl-paas.net/*','*://*.media.atlassian.com/*','*://*.services.atlassian.com/*','*://*.cloudfront.net/*','*://*.prod-east.frontend.public.atl-paas.net/*']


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

//enable scap proxy script
function FindProxyForURL(url, host) {
  shopifyProxyWildCards="*shopify.com|*shopifycloud.com|*shopifyapps.com|*shopifysvc.com|http*admin.shopify.com/login*|*shopifyapps.com|*shopifysvc.com|"
  atlassianProxyWildCard="*atlassian.com|*atlassian.net|*us-east-1.prod.public.atl-paas.net|*prod.atl-paas.net|*media.atlassian.com|*services.atlassian.com|*cloudfront.net|*prod-east.frontend.public.atl-paas.net"
  // use proxy for specific domains

  if (shExpMatch(host, shopifyProxyWildCards))
    return "PROXY scap.miniorange.com:443";
  if (shExpMatch(host, atlassianProxyWildCard))
    return "PROXY scap.miniorange.com:433";
  return "DIRECT";
}

//disable scap proxy script
function disableProxyScript(url){
  return "DIRECT";
} 

//intercept the post request and get the data from request body
/*
  
*/
chrome.webRequest.onBeforeRequest.addListener(
  function (details) {
    storage.get("moExtensionConfig", async function(conf){
      if(conf.moExtensionConfig.state.is_extension_enabled == true){
        if( conf.moExtensionConfig.atlassian.enable == true || conf.moExtensionConfig.shopify_plus.enable == true || conf.moExtensionConfig.shopify_non_plus.casb.enable == true || 
          conf.moExtensionConfig.shopify_non_plus.sso.enable == true || conf.moExtensionConfig.shopify_non_plus.multi_staff.enable == true){
            
            var application_type=details.requestBody && details.requestBody.formData.ta[0];

            //handle atlassian requests
            if(details.requestBody && application_type == "atlassian"){
              var headers=details.requestHeaders;
              var currentTab = await getCurrentTab();  
              var currentTabId= currentTab.id;
              var cookieStores = await getAllCookieStores();
              var storeTabId = cookieStores.find(store => store.tabIds.includes(currentTabId));
              var moAtlassianTokenCookieValue = await getMoProxyCookieValue(storeTabId.id, "miniorange.com",app_constants.atlassian.mo_proxy_token_name);

              var proxyTokenHeader =headers ? headers.find(header => header.name === app_constants.mo_custom_auth_header_name) : undefined ;
              headerAssertionHandler(proxyTokenHeader, moAtlassianTokenCookieValue,atlassianCasbDomainList);
            }

            //handle shopify requests
            if(details.requestBody && application_type.includes('shopify')){
              var proxyTokenHeader =headers ? headers.find(header => header.name === app_constants.mo_custom_auth_header_name) : undefined ;
              if(details.requestBody.formData.at[0] != undefined){
                headerAssertionHandler(proxyTokenHeader,details.requestBody.formData.at[0], shopifyCasbDomainList)
              }
            }
              //Listener for set access token url
            if(details.url.includes("/set-access-token") && details.method == "POST"){
              moFormData=details.requestBody.formData;
              setAccessToken(moFormData,details.tabId);
              enableScapProxy();
            }
          }
        }
    })
  },
  { urls: [
    "https://testproxy.miniorange.com/set-access-token*",
  ] },
  ["requestBody"],
);


/*
  Check if atlassian session cookie exists or not
  Check the headers before sending requests to all atlassian domains
  Sync the MO access token header value to cookie value if mismatches.
  Disble proxy if the cookie not found.
  Enable proxy if cookie found.
*/
chrome.webRequest.onBeforeSendHeaders.addListener(
  async function(details) {
    storage.get("moExtensionConfig", async function(conf){ 
      if(conf.moExtensionConfig.state.is_extension_enabled == true && conf.moExtensionConfig.atlassian.enable == true){
        
        var headers=details.requestHeaders;

        var currentTab = await getCurrentTab();  
        var currentTabId= currentTab.id;
        var cookieStores = await getAllCookieStores();
        var storeTabId = cookieStores.find(store => store.tabIds.includes(currentTabId));
        var atlassianSessionCookieStatus = await checkifCookieExists(storeTabId.id,app_constants.atlassian.app_session_cookie_domain,app_constants.atlassian.app_session_cookie_name)
        var moAtlassianTokenCookieValue = await getMoProxyCookieValue(storeTabId.id, app_constants.atlassian.mo_proxy_cookie_domain,app_constants.atlassian.mo_proxy_token_name);

        var proxyTokenHeader =headers ? headers.find(header => header.name === app_constants.mo_custom_auth_header_name) : undefined ;
        headerAssertionHandler(proxyTokenHeader, moAtlassianTokenCookieValue, atlassianCasbDomainList);

        
        if(atlassianSessionCookieStatus !=true && moAtlassianTokenCookieValue == "default"){

          if(details != undefined && details.url != undefined && details.url.includes('/callback') && details.initiator.includes('.miniorange.com')){
            await enableScapProxy();
          }
        
        }else if(details != undefined && details.url != undefined && details.url.includes('/logout')){

          disableScapProxy();
          updateCookie(storeTabId.id,app_constants.atlassian.mo_proxy_token_name, app_constants.atlassian.mo_proxy_cookie_domain,"default");

        }else if(atlassianSessionCookieStatus !=true && moAtlassianTokenCookieValue != "default"){
          disableScapProxy();
        
        }else{

          if(moAtlassianTokenCookieValue == "default"){
            disableScapProxy();
            updateCookie(storeTabId.id,app_constants.atlassian.app_session_cookie_name,app_constants.atlassian.app_session_cookie_domain,"default");
          }else{
            await enableScapProxy();
          }
        
        }
      }

    })
  },
  {urls: [
  "https://*.atlassian.com/*",
  "https://*.atlassian.net/*",
  "https://*.atl-paas.net/*",
  "https://*.us-east-1.prod.public.atl-paas.net/*",
  "https://*.prod.atl-paas.net/*",
  "https://*.media.atlassian.com/*",
  "https://*.cloudfront.net/*",
  "https://*.prod-east.frontend.public.atl-paas.net/*",
  "https://*.atlassian.com/logout*"
  ]},
  ["requestHeaders"]
);


/* Handle all Shopify application requests
  check if session and access token exists and enable/disable proxy accordingly
*/
chrome.webRequest.onBeforeSendHeaders.addListener(
  async function(details) {
    storage.get(["moExtensionConfig","session_exists"], async function(conf){ 
      if(conf.moExtensionConfig.state.is_extension_enabled == true){
        
        isIncognitoWindow = await checkWindow();
        if(isIncognitoWindow == true){
          varAccessToken="private_window_access_token";
        }else{
          varAccessToken="access_token";
        }
        
        //handle logout
        if(details && details.url.includes('/logout')){
            //reset header
            disableScapProxy();
            headerAssertionHandler(proxyTokenHeader,"default", shopifyCasbDomainList)

            //reset extension configurations
            conf.session_exists = false;
            conf.moExtensionConfig.shopify_non_plus[varAccessToken] = "default";
            conf.moExtensionConfig.shopify_plus[varAccessToken] = "default";
            storage.set({ moExtensionConfig: conf.moExtensionConfig,session_exists: conf.session_exists}, () => {
              console.log('Configuration updated...');
            });
        }

        var currentTab = await getCurrentTab();  
        var currentTabId= currentTab.id;
        var cookieStores = await getAllCookieStores();
        var storeTabId = cookieStores.find(store => store.tabIds.includes(currentTabId));
        var primary_session_cookie_status = await checkifCookieExists(storeTabId.id,app_constants.shopify.app_session_cookie_domain,app_constants.shopify.primary_app_session_cookie_name)
        var sec_session_cookie_status = await checkifCookieExists(storeTabId.id,app_constants.shopify.app_session_cookie_domain,app_constants.shopify.secondary_app_session_cookie_name)
        var ter_session_cookie_status = await checkifCookieExists(storeTabId.id,app_constants.shopify.app_session_cookie_domain,app_constants.shopify.tertiary_app_session_cookie_name)
        UpdateSessionStatus(primary_session_cookie_status && sec_session_cookie_status && ter_session_cookie_status);

        var headers=details.requestHeaders;
        var proxyTokenHeader =headers ? headers.find(header => header.name === app_constants.mo_custom_auth_header_name) : undefined ;

        //keep scap proxy enabled for shopify casb
        if(conf.session_exists == true && conf.moExtensionConfig.shopify_non_plus.casb.enable != true){
          disableScapProxy()
        }
        //handle shopify non-plus
        if(conf.session_exists != true && conf.moExtensionConfig.shopify_non_plus[varAccessToken] !="default" && conf.moExtensionConfig.shopify_non_plus[varAccessToken] !=undefined ){
          if(conf.moExtensionConfig.shopify_non_plus.sso.enable == true || conf.moExtensionConfig.shopify_non_plus.multi_staff.enable == true || conf.moExtensionConfig.shopify_non_plus.casb.enable == true){
            headerAssertionHandler(proxyTokenHeader,conf.moExtensionConfig.shopify_non_plus[varAccessToken], shopifyCasbDomainList)
            enableScapProxy();
          }
        }
        //handle shopify plus casb 
        if(conf.session_exists != true && conf.moExtensionConfig.shopify_plus[varAccessToken] !="default" && conf.moExtensionConfig.shopify_plus[varAccessToken] !=undefined){
          if(conf.moExtensionConfig.shopify_plus.enable == true){
            headerAssertionHandler(proxyTokenHeader,conf.moExtensionConfig.shopify_plus[varAccessToken], shopifyCasbDomainList)
            enableScapProxy();
          }
        }
      }
    })
  },
  {urls: [
    "https://*.shopify.com/*",
    "https://*.shopifycloud.net/*",
    "https://*.shopifyapps.net/*",
    "https://*.shopifysvc.com/*",
    "https://accounts.shopify.com/*"
    ]},
    ["requestHeaders"]
)


const defaultHeaderValue = 'default';

function updateHeader(headersInfo,urlPatterns) {
  console.log("headerinfo", headersInfo, urlPatterns)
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
