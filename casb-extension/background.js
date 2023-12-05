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
  // // use proxy for specific domains
  if (shExpMatch(host, shopifyProxyWildCard))
    return "PROXY 13.233.114.137:443";

  // by default use no proxys
  return "DIRECT";
}

// chrome.tabs.onUpdated.addListener(function(tabId, changeInfo, tab) {
//   if (changeInfo.status === 'loading') {
//     console.log("updated")
//     config = {
//       mode: "pac_script",
//       pacScript: {}
//     };
    
//     config.pacScript.data = FindProxyForURL.toString();
    
//     chrome.proxy.settings.set(
//       { value: config, scope: "regular" },
//       function () { }
//     );
//   }

// });

chrome.runtime.onMessage.addListener(function (request, sender, sendResponse) {
  if(request.action == "enableProxy"){
    config = {
      mode: "pac_script",
      pacScript: {}
    };
    config.pacScript.data = FindProxyForURL.toString();
    chrome.proxy.settings.set(
      { value: config, scope: "regular" },
      function () {
        sendResponse({ message: "Proxy Enabled" });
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

