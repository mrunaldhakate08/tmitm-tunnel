// Define the default configuration values
extensionConfig = {
  shopify_plus: {
    enable: false
  },
  shopify_non_plus: {
    casb: {
      enable: false,
    },
    sso: {
      enable: false,
    },
    multi_staff: {
      enable: false,
    },
    sso_url: ""
  },
  atlassian: {
    enable: false,
  },
  office365: {
    enable: false,
  },
  google: {
    enable: false,
  },
  slack: {
    enable: false,
  },
  state: {
    selected_os: "default",
    organization_policy_config: {
      is_fetched: "default",
      domain: "default"
    },
    is_extension_enabled: false,
  },
}

cf_cookie_config = {
  cf_clearance_cookie_name: "cf_clearance",
  cf_clearance_cookie_domain: "shopify.com",
  cf_clearance_cookie_value: "default",
  cf_cookie_expiry_to_set: "default"
}


const storage = chrome.storage.local;
importScripts('./../application-constants/application-properties.js')
importScripts('./listeners.js')
importScripts('./worker.js');
importScripts('./../applications/common/set-access-token.js')

const shopifyCasbDomainList = ['*://*.shopify.com/*', '*://*.shopifycloud.com/*', '*://*.shopifyapps.com/*', '*://*.shopifysvc.com/*', '*://accounts.shopify.com/*']
const atlassianCasbDomainList = ['*://*.atlassian.com/*', '*://*.atlassian.net/*', '*://*.us-east-1.prod.public.atl-paas.net/*', '*://*.prod.atl-paas.net/*', '*://*.media.atlassian.com/*', '*://*.services.atlassian.com/*', '*://*.cloudfront.net/*', '*://*.prod-east.frontend.public.atl-paas.net/*']
const officeCasbDomainList = ['*://*.microsoftonline.com/*', '*://*.office.com/*', '*://*.microsoft.com/*', '*://*.microsoft.net/*', '*://*.sharepoint.com/*', '*://*.sharepointonline.com/*', '*://*.microsoft365.com/*', '*://*.live.com/*', '*://*.msftauth.net/*', '*://*.msauth.net/*', '*://*.microsoftazuread-sso.com/*']
const googleCasbDomainList = ['*://*.google.com/*', '*://*.clients6.google.com/*', '*://*.cloud.google.com /*', '*://*.docs.google.com /*', '*://*.google-analytics.com/*', '*://*.googletagmanager.com/*', '*://*.google.co.in/*', '*://*.googleusercontent.com/*', '*://*.google.co.uk/*', '*://*.google.ie/*', '*://*.usercontent.google.com/*','*://accounts.youtube.com/*']
const slackCasbDomainList = ['*://*.slack.com/*','*://*slack.com/*','*://*.slack-edge.com/*','*://*.slackb.com/*','*://slackb.com/*','*://*.slack-imgs.com/*','*://*slack-imgs.com/*','*://*.slack-files.com/*']

// Defining the Initial values for the extension configuration
storage.get("moExtensionConfig", function (conf) {
  if (conf.moExtensionConfig == undefined) {
    storage.set({ moExtensionConfig: extensionConfig }, () => {
      console.log('Configuration updated.');
    });
  }
});

// set cloudflare clearance cookie attributes in storage
storage.get("cf_cookie_attrs", function (conf) {
  if (conf.cf_cookie_attrs == undefined) {
    storage.set({ cf_cookie_attrs: cf_cookie_config }, () => {
      console.log('Configuration updated.', cf_cookie_config);
    });
  }
});

//disable proxy if extension is turned off
storage.get(["moExtensionConfig"], function (conf) {
  if (conf.moExtensionConfig != undefined && conf.moExtensionConfig.state.is_extension_enabled != true) {
    disableScapProxy();
  }
});

//enable scap proxy script
function FindProxyForURL(url, host) {
  proxyWildCards = "";
  if (shExpMatch(host, proxyWildCards))
    return "PROXY scap.miniorange.com:443";
  return "DIRECT";
}

//disable scap proxy script
function disableProxyScript(url) {
  return "DIRECT";
}

//intercept the post request and get the data from request body
/*
  
*/
chrome.webRequest.onBeforeRequest.addListener(
  function (details) {
    storage.get(["moExtensionConfig",], async function (conf) {
      if (conf.moExtensionConfig.state.is_extension_enabled == true && isAppEnabled(conf.moExtensionConfig)) {
        var application_type = details.requestBody && details.requestBody.formData.ta[0];
        var currentTabId = details.tabId;
        var cookieStores = await getAllCookieStores();
        var storeTabId = cookieStores.find(store => store.tabIds.includes(currentTabId));

        //handle atlassian requests
        if (details.requestBody && application_type == "atlassian") {
          var headers = details.requestHeaders;
          var moAtlassianTokenCookieValue = await getMoProxyCookieValue(storeTabId.id, "miniorange.com", app_constants.atlassian.mo_proxy_token_name);

          var proxyTokenHeader = headers ? headers.find(header => header.name === app_constants.mo_custom_auth_header_name) : undefined;
          /// check update header
          //headerAssertionHandler(proxyTokenHeader, details.requestBody.formData.at[0],atlassianCasbDomainList);
          updateCookie(storeTabId.id, app_constants.atlassian.mo_proxy_token_name, app_constants.atlassian.mo_proxy_cookie_domain, moAtlassianTokenCookieValue);

          headerAssertionHandler(proxyTokenHeader, moAtlassianTokenCookieValue, atlassianCasbDomainList);

          await enableScapProxy("atlassian");

        }

        if (details.requestBody && application_type == "office365") {
          var headers = details.requestHeaders;
          var moO365TokenCookieValue = await getMoProxyCookieValue(storeTabId.id, "miniorange.com", app_constants.office365.mo_proxy_token_name);
          var proxyTokenHeader = headers ? headers.find(header => header.name === app_constants.mo_custom_auth_header_name) : undefined;
          updateCookie(storeTabId.id, app_constants.office365.mo_proxy_token_name, app_constants.office365.mo_proxy_cookie_domain, moO365TokenCookieValue);

          headerAssertionHandler(proxyTokenHeader, moO365TokenCookieValue, officeCasbDomainList);
          await enableScapProxy("office365");

        }

        //handle shopify requests
        if (details.requestBody && application_type.includes('shopify')) {
          var proxyTokenHeader = headers ? headers.find(header => header.name === app_constants.mo_custom_auth_header_name) : undefined;
          if (details.requestBody.formData.at[0] != undefined) {
            headerAssertionHandler(proxyTokenHeader, details.requestBody.formData.at[0], shopifyCasbDomainList)
          }
        }

        // Handle Google Requests
        if (details.requestBody && application_type == "google") {
          var headers = details.requestHeaders;
          var mogoogleTokenCookieValue = await getMoProxyCookieValue(storeTabId.id, "miniorange.com", app_constants.google.mo_proxy_token_name);
          console.log("mogoogleTokenCookieValue-- ", mogoogleTokenCookieValue)
          var proxyTokenHeader = headers ? headers.find(header => header.name === app_constants.mo_custom_auth_header_name) : undefined;
          /// check update header
          //headerAssertionHandler(proxyTokenHeader, details.requestBody.formData.at[0],googleCasbDomainList);
          setCustomCookie(storeTabId.id, app_constants.google.mo_proxy_token_name, app_constants.google.mo_proxy_cookie_domain, mogoogleTokenCookieValue);

          headerAssertionHandler(proxyTokenHeader, mogoogleTokenCookieValue, googleCasbDomainList);

          await enableScapProxy("google");

        }

        if (details.requestBody && application_type == "slack") {
          var headers = details.requestHeaders;
          var moSlackTokenCookieValue = await getMoProxyCookieValue(storeTabId.id, "miniorange.com", app_constants.slack.mo_proxy_token_name);
          console.log("moslackTokenCookieValue-- ", moSlackTokenCookieValue)
          var proxyTokenHeader = headers ? headers.find(header => header.name === app_constants.mo_custom_auth_header_name) : undefined;
          
          updateCookie(storeTabId.id, app_constants.slack.mo_proxy_token_name, app_constants.slack.mo_proxy_cookie_domain, moSlackTokenCookieValue);
          headerAssertionHandler(proxyTokenHeader, moSlackTokenCookieValue, slackCasbDomainList);

          await enableScapProxy("slack");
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


/*
  Check if atlassian session cookie exists or not
  Check the headers before sending requests to all atlassian domains
  Sync the MO access token header value to cookie value if mismatches.
  Disble proxy if the cookie not found.
  Enable proxy if cookie found.
*/
chrome.webRequest.onBeforeSendHeaders.addListener(
  async function (details) {
    storage.get("moExtensionConfig", async function (conf) {
      if (conf.moExtensionConfig.state.is_extension_enabled == true && isAppEnabled(conf.moExtensionConfig.atlassian)) {

        var headers = details.requestHeaders;

        var currentTabId = details.tabId;
        var cookieStores = await getAllCookieStores();
        var storeTabId = cookieStores.find(store => store.tabIds.includes(currentTabId));

        var atlassianSessionCookieStatus = storeTabId != undefined ? await checkifCookieExists(storeTabId.id, app_constants.atlassian.app_session_cookie_domain, app_constants.atlassian.app_session_cookie_name) : false
        var moAtlassianTokenCookieValue = await getMoProxyCookieValue(storeTabId.id, app_constants.atlassian.mo_proxy_cookie_domain, app_constants.atlassian.mo_proxy_token_name);

        var proxyTokenHeader = await headers ? headers.find(header => header.name === app_constants.mo_custom_auth_header_name) : undefined;
        await headerAssertionHandler(proxyTokenHeader, moAtlassianTokenCookieValue, atlassianCasbDomainList);

        if (atlassianSessionCookieStatus == false && details != undefined && details.url != undefined && details.url.includes(app_constants.atlassian.app_login_endpoint) && details.initiator != undefined && details.initiator.includes('.miniorange.com')) {
          await enableScapProxy("atlassian");
        }

        else if (details != undefined && details.url != undefined && details.url.includes(app_constants.atlassian.app_logout_endpoint)) {
          disableScapProxy("atlassian");
          updateCookie(storeTabId.id, app_constants.atlassian.mo_proxy_token_name, app_constants.atlassian.mo_proxy_cookie_domain, "default");

        }
        else {
          if (moAtlassianTokenCookieValue == "default" && details.frameId >= 0) {
            disableScapProxy("atlassian");
            updateCookie(storeTabId.id, app_constants.atlassian.app_session_cookie_name, app_constants.atlassian.app_session_cookie_domain, "default");
          }
          else {
            await enableScapProxy("atlassian");
          }

        }
      }

    })
  },
  {
    urls: [
      "https://*.atlassian.com/*",
      "https://*.atlassian.net/*",
      "https://*.atl-paas.net/*",
      "https://*.us-east-1.prod.public.atl-paas.net/*",
      "https://*.prod.atl-paas.net/*",
      "https://*.media.atlassian.com/*",
      "https://*.cloudfront.net/*",
      "https://*.prod-east.frontend.public.atl-paas.net/*",
      "https://*.atlassian.com/logout*"
    ]
  },
  ["requestHeaders"]
);


/*
  Check if google session cookie exists or not
  Check the headers before sending requests to all atlassian domains
  Sync the MO access token header value to cookie value if mismatches.
  Disble proxy if the cookie not found.
  Enable proxy if cookie found.
*/
chrome.webRequest.onBeforeSendHeaders.addListener(
  async function (details) {
    storage.get("moExtensionConfig", async function (conf) {
      if (conf.moExtensionConfig.state.is_extension_enabled == true && isAppEnabled(conf.moExtensionConfig.google)) {
        var headers = details.requestHeaders;
        var currentTabId = details.tabId;
        var cookieStores = await getAllCookieStores();
        var storeTabId = cookieStores.find(store => store.tabIds.includes(currentTabId));
        var googleSessionCookieStatus = storeTabId != undefined ? await checkifCookieExists(storeTabId.id, app_constants.google.app_session_cookie_domain, app_constants.google.app_session_cookie_name) : false
        var mogoogleTokenCookieValue = storeTabId != undefined && storeTabId.id != undefined ? await getMoProxyCookieValue(storeTabId.id, app_constants.google.mo_proxy_cookie_domain, app_constants.google.mo_proxy_token_name) : "default";

        if (mogoogleTokenCookieValue == "default" && (storeTabId == undefined || storeTabId.id == undefined)) {
          return;
        }

        var proxyTokenHeader = await headers ? headers.find(header => header.name === app_constants.mo_custom_auth_header_name) : undefined;
        await headerAssertionHandler(proxyTokenHeader, mogoogleTokenCookieValue, googleCasbDomainList);

        if (googleSessionCookieStatus == false && details != undefined && details.url != undefined && details.url.includes(app_constants.google.app_login_endpoint) && details.initiator != undefined && details.initiator.includes('.miniorange.com')) {
          await enableScapProxy("google");
        }
        else if (details != undefined && details.url != undefined && details.url.includes("accounts.google.com") && details.url.includes(app_constants.google.app_logout_endpoint)) {
          disableScapProxy("google");
          updateCookie(storeTabId.id, app_constants.google.mo_proxy_token_name, app_constants.google.mo_proxy_cookie_domain, "default");
        }
        else {
          if (mogoogleTokenCookieValue == "default" && details.frameId >= 0 && storeTabId != undefined && storeTabId.id != undefined) {
            // mogoogleTokenCookieValue == "default"    --> token value is default but session persists 
            // details.frameId >= 0                     --> frameId -1 means you're in the main page, not an iframe and your req is raised by invalid or unknown tab.
            // storeTabId != undefined                  --> tabId is greater than -1 but still its an request where cookie store is missing 
            // storeTabId.id != undefined               --> Cookie Store exists but still storeId is missing 
            disableScapProxy("google");
            updateCookie(storeTabId.id, app_constants.google.app_session_cookie_name, app_constants.google.app_session_cookie_domain, "default");
          }
          else {
            await enableScapProxy("google");
          }

        }
      }

    })
  },
  {
    urls: [
      "https://*.google.com/*",
      "https://*.clients6.google.com/*",
      "https://*.cloud.google.com /*",
      "https://*.docs.google.com /*",
      "https://*.google-analytics.com/*",
      "https://*.googletagmanager.com/*",
      "https://*.google.co.in/*",
      "https://*.googleusercontent.com/*",
      "https://*.google.co.uk/*",
      "https://*.google.ie/*",
      "https://*.usercontent.google.com/*",
      "https://accounts.youtube.com/*",
    ],
    types: ["main_frame",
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
      "csp_report"]
  },
  ["requestHeaders"]
);

/*
  Check if slack session cookie exists or not
  Check the headers before sending requests to all slack domains
  Sync the MO access token header value to cookie value if mismatches.
  Disble proxy if the cookie not found.
  Enable proxy if cookie found.
*/
chrome.webRequest.onBeforeSendHeaders.addListener(
  async function (details) {
    storage.get("moExtensionConfig", async function (conf) {
      if (conf.moExtensionConfig.state.is_extension_enabled == true && isAppEnabled(conf.moExtensionConfig.slack)) {
        var headers = details.requestHeaders;
        var currentTabId = details.tabId;
        var cookieStores = await getAllCookieStores();
        var storeTabId = cookieStores.find(store => store.tabIds.includes(currentTabId));
        var slackSessionCookieStatus = storeTabId != undefined ? await checkifCookieExists(storeTabId.id, app_constants.slack.app_session_cookie_domain, app_constants.slack.app_session_cookie_name) : false
        var moslackTokenCookieValue = storeTabId != undefined && storeTabId.id != undefined ? await getMoProxyCookieValue(storeTabId.id, app_constants.slack.mo_proxy_cookie_domain, app_constants.slack.mo_proxy_token_name) : "default";

        if (moslackTokenCookieValue == "default" && (storeTabId == undefined || storeTabId.id == undefined)) {
          return;
        }

        var proxyTokenHeader = await headers ? headers.find(header => header.name === app_constants.mo_custom_auth_header_name) : undefined;
        await headerAssertionHandler(proxyTokenHeader, moslackTokenCookieValue, slackCasbDomainList);

        if (slackSessionCookieStatus == false && details != undefined && details.url != undefined && details.url.includes(app_constants.slack.app_login_endpoint) && details.initiator != undefined && details.initiator.includes('.miniorange.com')) {
          await enableScapProxy("slack");
        }
        else if (details != undefined && details.url != undefined && details.url.includes("slack.com") && details.url.includes(app_constants.slack.app_logout_endpoint)) {
          disableScapProxy("slack");
          updateCookie(storeTabId.id, app_constants.slack.mo_proxy_token_name, app_constants.slack.mo_proxy_cookie_domain, "default");
        }
        else {
          if (moslackTokenCookieValue == "default" && details.frameId >= 0 && storeTabId != undefined && storeTabId.id != undefined) {
            // mogoogleTokenCookieValue == "default"    --> token value is default but session persists 
            // details.frameId >= 0                     --> frameId -1 means you're in the main page, not an iframe and your req is raised by invalid or unknown tab.
            // storeTabId != undefined                  --> tabId is greater than -1 but still its an request where cookie store is missing 
            // storeTabId.id != undefined               --> Cookie Store exists but still storeId is missing 
            disableScapProxy("slack");
            updateCookie(storeTabId.id, app_constants.slack.app_session_cookie_name, app_constants.slack.app_session_cookie_domain, "default");
          }
          else {
            await enableScapProxy("slack");
          }

        }
      }

    })
  },
  {
    urls: [
      "https://*.slack.com/*",
      "https://*.slack-edge.com/*",
      "https://*.slackb.com/*",
      "https://slackb.com/*",
      "https://*.slack-imgs.com/*",
      "https://slack-imgs.com/*",
      "https://*.slack-files.com/*",
      "https://slack.com/*",
    ]
  },
  ["requestHeaders"]
);



/* Handle all Shopify application requests
  check if session and access token exists and enable/disable proxy accordingly
*/
chrome.webRequest.onBeforeSendHeaders.addListener(
  async function (details) {
    storage.get(["moExtensionConfig", "session_exists", "redirection_flag", "cf_cookie_attrs"], async function (conf) {
      if (conf.moExtensionConfig.state.is_extension_enabled == true) {

        var currentTabId = details.tabId;
        var cookieStores = await getAllCookieStores();
        var storeTabId = cookieStores.find(store => store.tabIds.includes(currentTabId));
        var mo_proxy_token_value = storeTabId != undefined && storeTabId.id != undefined ? await getMoProxyCookieValue(storeTabId.id, app_constants.shopify.mo_proxy_cookie_domain, app_constants.shopify.mo_proxy_token_name) : "default";

        //bypass cloudflare captchas
        var cf_clearance_cookie_value = await getMoProxyCookieValue(storeTabId.id, conf.cf_cookie_attrs.cf_clearance_cookie_domain, conf.cf_cookie_attrs.cf_clearance_cookie_name);

        if (cf_clearance_cookie_value != "default") {
          updateCookie(storeTabId.id, conf.cf_cookie_attrs.cf_clearance_cookie_name, conf.cf_cookie_attrs.cf_clearance_cookie_domain, cf_clearance_cookie_value)

          conf.cf_cookie_attrs.cf_clearance_cookie_value = cf_clearance_cookie_value;

          var currDate = new Date();
          var expDate = new Date(currDate.getFullYear(), currDate.getMonth(), currDate.getDate() + 15);
          conf.cf_cookie_attrs.cf_cookie_expiry_to_set = expDate.toString();

          storage.set({ cf_cookie_attrs: conf.cf_cookie_attrs }, () => {
          });
        }

        //handle logout
        if (details && details.url.includes(app_constants.shopify.app_logout_endpoint)) {
          disableScapProxy("shopify");
          updateCookie(storeTabId.id, app_constants.shopify.mo_proxy_token_name, app_constants.shopify.mo_proxy_cookie_domain, "default");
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
              chrome.tabs.update(details.tabId, { url: conf.moExtensionConfig.shopify_non_plus.sso_url });
            }
          }
        }


        //handle redirection to accounts
        if (details && details.url.includes('accounts') && details.url.includes('personal')) {
          if (conf.redirection_flag && conf.redirection_flag.redirect_to_admin == true) {
            conf.redirection_flag.redirect_to_admin = false;
            storage.set({ redirection_flag: conf.redirection_flag }, () => {
            });
            chrome.tabs.update(details.tabId, { url: "https://admin.shopify.com" });
          }
        }

        var primary_session_cookie_status = await checkifCookieExists(storeTabId.id, app_constants.shopify.app_session_cookie_domain, app_constants.shopify.primary_app_session_cookie_name)
        var sec_session_cookie_status = await checkifCookieExists(storeTabId.id, app_constants.shopify.app_session_cookie_domain, app_constants.shopify.secondary_app_session_cookie_name)
        var ter_session_cookie_status = await checkifCookieExists(storeTabId.id, app_constants.shopify.app_session_cookie_domain, app_constants.shopify.tertiary_app_session_cookie_name)
        UpdateSessionStatus(primary_session_cookie_status && sec_session_cookie_status && ter_session_cookie_status);

        var headers = details.requestHeaders;
        var proxyTokenHeader = headers ? headers.find(header => header.name === app_constants.mo_custom_auth_header_name) : undefined;

        //always update header with updated cookie value
        headerAssertionHandler(proxyTokenHeader, mo_proxy_token_value, shopifyCasbDomainList);

        //keep scap proxy enabled for shopify casb
        if (conf.session_exists == true && conf.moExtensionConfig.shopify_non_plus.casb.enable != true && conf.moExtensionConfig.shopify_plus.enable != true) {
          disableScapProxy("shopify");
        }
        else if (mo_proxy_token_value != "default" && conf.session_exists != true) {
          if (isAppEnabled(conf.moExtensionConfig.shopify_non_plus) || isAppEnabled(conf.moExtensionConfig.shopify_plus)) {
            enableScapProxy("shopify");
          }
        }
        else if (mo_proxy_token_value == "default" && details.frameId >= 0 && storeTabId != undefined && storeTabId.id != undefined) {
          disableScapProxy("shopify");
        }
      } else {
        //disable proxy and header if the extension is not enabled
        disableScapProxy();
        headerAssertionHandler(proxyTokenHeader, "default", shopifyCasbDomainList);
      }
    })
  },
  {
    urls: [
      "https://*.shopify.com/*",
      "https://*.shopifycloud.net/*",
      "https://*.shopifyapps.net/*",
      "https://*.shopifysvc.com/*",
      "https://accounts.shopify.com/*",
    ]
  },
  ["requestHeaders"]
)

/*
  Check if Office365 session cookie exists or not
  Check the headers before sending requests to all atlassian domains
  Sync the MO access token header value to cookie value if mismatches.
  Disble proxy if the cookie not found.
  Enable proxy if cookie found.
*/
chrome.webRequest.onBeforeSendHeaders.addListener(
  async function (details) {
    storage.get("moExtensionConfig", async function (conf) {
      if (conf.moExtensionConfig.state.is_extension_enabled == true && isAppEnabled(conf.moExtensionConfig.office365)) {
        var headers = details.requestHeaders;

        var currentTabId = details.tabId;
        var cookieStores = await getAllCookieStores();
        var storeTabId = await cookieStores.find(store => store.tabIds.includes(currentTabId));
        var officeSessionCookieStatus = storeTabId != undefined ? await checkifCookieExists(storeTabId.id, app_constants.office365.app_session_cookie_domain, app_constants.office365.app_session_cookie_name) : false
        var moOfficeTokenCookieValue = await getMoProxyCookieValue(storeTabId.id, app_constants.office365.mo_proxy_cookie_domain, app_constants.office365.mo_proxy_token_name);

        var proxyTokenHeader = await headers ? headers.find(header => header.name === app_constants.mo_custom_auth_header_name) : undefined;
        await headerAssertionHandler(proxyTokenHeader, moOfficeTokenCookieValue, officeCasbDomainList);

        if (officeSessionCookieStatus == false && details != undefined && details.url != undefined && details.url.includes(app_constants.office365.app_login_endpoint) && details.initiator != undefined && details.initiator.includes('.miniorange.com')) {
          await enableScapProxy("office365");
        }

        else if (details != undefined && details.url != undefined && details.url.includes(app_constants.office365.app_logout_endpoint)) {
          disableScapProxy("office365");
          updateCookie(storeTabId.id, app_constants.office365.mo_proxy_token_name, app_constants.office365.mo_proxy_cookie_domain, "default");

        }
        else {
          if (moOfficeTokenCookieValue == "default" && details.frameId >= 0) {
            disableScapProxy("office365");
            updateCookie(storeTabId.id, app_constants.office365.app_session_cookie_name, app_constants.office365.app_session_cookie_domain, "default");
          }
          else {
            await enableScapProxy("office365");
          }

        }
      }
    })
  },
  {
    urls: ["https://*.microsoftonline.com/*",
      "https://*.office.com/*",
      "https://*.microsoft.com/*",
      "https://*.microsoft.net/*",
      "https://*.sharepoint.com/*",
      "https://*.sharepointonline.com/*",
      "https://*.microsoft365.com/*",
      "https://*.live.com/*",
      "https://*.msftauth.net/*",
      "https://*.msauth.net/*",
      "https://*.microsoftazuread-sso.com/*"]
  },
  ["requestHeaders"]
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
  callbackFn({
    authCredentials: {
      username: "admin",
      password: "qYjwSxQEGPtT"
    }
  });
}, {
  urls: [
    "https://*.atlassian.com/*",
    "https://*.atlassian.net/*",
    "https://*.atl-paas.net/*",
    "https://*.us-east-1.prod.public.atl-paas.net/*",
    "https://*.prod.atl-paas.net/*",
    "https://*.media.atlassian.com/*",
    "https://*.cloudfront.net/*",
    "https://*.prod-east.frontend.public.atl-paas.net/*",
    "https://*.atlassian.com/logout*",
    "https://*.shopify.com/*",
    "https://*.shopifycloud.net/*",
    "https://*.shopifyapps.net/*",
    "https://*.shopifysvc.com/*",
    "https://accounts.shopify.com/*",
    "https://*.microsoftonline.com/*",
    "https://*.office.com/*",
    "https://*.microsoft.com/*",
    "https://*.microsoft.net/*",
    "https://*.sharepoint.com/*",
    "https://*.sharepointonline.com/*",
    "https://*.microsoft365.com/*",
    "https://*.live.com/*",
    "https://*.msftauth.net/*",
    "https://*.msauth.net/*",
    "https://*.microsoftazuread-sso.com/*",
    "https://*.google.com/*",
    "https://*.clients6.google.com/*",
    "https://*.cloud.google.com /*",
    "https://*.docs.google.com /*",
    "https://*.google-analytics.com/*",
    "https://*.googletagmanager.com/*",
    "https://*.google.co.in/*",
    "https://*.google.ie/*",
    "https://*.googleusercontent.com/*",
    "https://*.google.co.uk/*",
    "https://*.google.ie/*",
    "https://*.usercontent.google.com/*",
    "https://accounts.youtube.com/*",
    "https://*.slack.com/*",
    "https://*.slack-edge.com/*",
    "https://*.slackb.com/*",
    "https://*.slack-imgs.com/*",
    "https://slack-imgs.com/*",
    "https://*.slack-files.com/*",
    "https://slack.com/*",
    "https://slackb.com/*",
  ]
}, ['asyncBlocking']);

chrome.webRequest.onBeforeRequest.addListener(
  async function (details) {
    let url = new URL(details.url);
    const urlParams = url.searchParams;
    const casbApp = urlParams.get('appName');
    const currentTabId = details.tabId;
    const cookieStores = await getAllCookieStores();
    const storeTabId = cookieStores.find(store => store.tabIds.includes(currentTabId));

    switch (casbApp) {
      case "google": {
        await removeAllCookies(storeTabId.id, app_constants.google.app_session_cookie_domain);
        await removeSpecificCookie(storeTabId.id, app_constants.google.mo_proxy_token_name, "miniorange.com");
        await disableScapProxy("google");
        chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
          if (tabs.length > 0) {
            chrome.tabs.update(tabs[0].id, { url: "https://accounts.google.com/login" });
          }
        });
        break;
      }
      case "atlassian": {
        await removeAllCookies(storeTabId.id, app_constants.atlassian.app_session_cookie_domain);
        await removeSpecificCookie(storeTabId.id, app_constants.atlassian.mo_proxy_token_name, "miniorange.com");
        await disableScapProxy("atlassian");
        chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
          if (tabs.length > 0) {
            chrome.tabs.update(tabs[0].id, { url: "https://id.atlassian.com/login" });
          }
        });
        break;
      }
      case "office365": {
        await removeAllCookies(storeTabId.id, app_constants.office365.app_session_cookie_domain);
        await removeSpecificCookie(storeTabId.id, app_constants.office365.mo_proxy_token_name, "miniorange.com");
        await disableScapProxy("office365");
        chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
          if (tabs.length > 0) {
            chrome.tabs.update(tabs[0].id, { url: "https://office.com/login" });
          }
        });
        break;
      }
      case "shopify": {
        await removeAllCookies(storeTabId.id, app_constants.shopify.app_session_cookie_domain);
        await removeSpecificCookie(storeTabId.id, app_constants.shopify.mo_proxy_token_name, "miniorange.com");
        await disableScapProxy("shopify");
        chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
          if (tabs.length > 0) {
            chrome.tabs.update(tabs[0].id, { url: "https://accounts.shopify.com/login" });
          }
        });
        break;
      }
      case "slack": {
        await removeAllCookies(storeTabId.id, app_constants.slack.app_session_cookie_domain);
        await removeSpecificCookie(storeTabId.id, app_constants.slack.mo_proxy_token_name, "miniorange.com");
        await disableScapProxy("slack");
        chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
          if (tabs.length > 0) {
            chrome.tabs.update(tabs[0].id, { url: "https://slack.com/signin" });
          }
        });
        break;
      }
      default: {
        console.log("Invalid Application");
      }
    }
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

    for (apps in app_constants) {
      if (app_constants.hasOwnProperty(apps)) {
        if (typeof app_constants[apps] == "object" && app_constants[apps]) {
          await removeAllCookies(storeTabId.id, app_constants[apps].app_session_cookie_name);
        }
      }
    }
  });
});

