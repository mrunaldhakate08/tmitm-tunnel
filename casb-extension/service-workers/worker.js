//enable scap proxy
function enableScapProxy(app_name) {
  return new Promise( (resolve) => {
     getAppBasedPacScript(app_name).then((pacScriptData) => {
      const config = {
        mode: "pac_script",
        pacScript: { data: pacScriptData }
      };
      chrome.proxy.settings.set(
        { value: config, scope: "regular" },
        function () { }
      );
      resolve(true);
    }).catch((error) => {
      console.log(error)
    })
  })
}
//disble scap proxy
function disableScapProxy(app_name) {
  return new Promise((resolve) => {
    unsetPacScriptDomains(app_name).then((pacScriptData) => {
      const config = {
        mode: "pac_script",
        pacScript: { data: pacScriptData }
      };
      chrome.proxy.settings.set(
        { value: config, scope: "regular" },
        function () { }
      );
      resolve(true);
    }).catch((error) => {
      console.log(error)
    })
  })
}


async function getAppBasedPacScript(appname) {
  return new Promise((resolve) => {
    var pacScript = FindProxyForURL.toString();
    var wildcardDomains = "";

    storage.get("appWildcardDomains", function (conf) {
      var append_domains = false
      if (conf.appWildcardDomains && conf.appWildcardDomains.length > 0) {
        var append_domains = true
      }

      switch (appname) {
        case "shopify":
          wildcardDomains = "*shopify.com|*shopifycloud.com|*shopifyapps.com|*shopifysvc.com|http*admin.shopify.com/login*|*shopifyapps.com|*shopifysvc.com"
          if (conf.appWildcardDomains == undefined || !conf.appWildcardDomains.includes(wildcardDomains)) {
            wildcardDomains = append_domains ? conf.appWildcardDomains + '|' + wildcardDomains : wildcardDomains
          } else {
            wildcardDomains = conf.appWildcardDomains
          }
          break;
        case "atlassian":
          wildcardDomains = "*atlassian.com|*atlassian.net|*us-east-1.prod.public.atl-paas.net|*prod.atl-paas.net|*media.atlassian.com|*services.atlassian.com|*cloudfront.net|*prod-east.frontend.public.atl-paas.net"
          if (conf.appWildcardDomains == undefined || !conf.appWildcardDomains.includes(wildcardDomains)) {
            wildcardDomains = append_domains ? conf.appWildcardDomains + '|' + wildcardDomains : wildcardDomains
          } else {
            wildcardDomains = conf.appWildcardDomains
          }
          break;
        case "office365":
          wildcardDomains = "*microsoftonline.com|*office.com|*microsoft.com|*microsoft.net|*sharepoint.com|*sharepointonline.com|*microsoft365.com|*live.com|*msftauth.net|*msauth.net|*microsoftazuread-sso.com"
          if (conf.appWildcardDomains == undefined || !conf.appWildcardDomains.includes(wildcardDomains)) {
            wildcardDomains = append_domains ? conf.appWildcardDomains + '|' + wildcardDomains : wildcardDomains
          } else {
            wildcardDomains = conf.appWildcardDomains
          }
          break;
        default:
          wildcardDomains = ""
      }

      storage.set({ "appWildcardDomains": wildcardDomains })
      var pacScriptWithDomains = pacScript.replace(/proxyWildCards = "";/, "proxyWildCards = \"" + wildcardDomains + "\";");
      resolve(pacScriptWithDomains);
    });
  })

}

function unsetPacScriptDomains(appname) {
  return new Promise((resolve) => {
    storage.get("appWildcardDomains", function (conf) {
      var pacScript = disableProxyScript.toString();
      if (appname) {
        if (conf.appWildcardDomains && conf.appWildcardDomains.length > 0) {
          var wildcardDomainsArray;
          pacScript = FindProxyForURL.toString();
          let appWildcardDomainsArray = conf.appWildcardDomains.split('|');

          switch (appname) {
            case "shopify":
              let shopifyWildcardDomains = "*shopify.com|*shopifycloud.com|*shopifyapps.com|*shopifysvc.com|http*admin.shopify.com/login*|*shopifyapps.com|*shopifysvc.com"
              let shopifyWildcardDomainsArray = new Set(shopifyWildcardDomains.split('|'));

              wildcardDomainsArray = appWildcardDomainsArray.filter(domain => !shopifyWildcardDomainsArray.has(domain));
              break;
            case "atlassian":
              let atlassianWildcardDomains = "*atlassian.com|*atlassian.net|*us-east-1.prod.public.atl-paas.net|*prod.atl-paas.net|*media.atlassian.com|*services.atlassian.com|*cloudfront.net|*prod-east.frontend.public.atl-paas.net"
              let atlassianWildcardDomainsArray = new Set(atlassianWildcardDomains.split('|'))

              wildcardDomainsArray = appWildcardDomainsArray.filter(domain => !atlassianWildcardDomainsArray.has(domain));
              break;
            case "office365":
              let officeWildcardDomains = "*microsoftonline.com|*office.com|*microsoft.com|*microsoft.net|*sharepoint.com|*sharepointonline.com|*microsoft365.com|*live.com|*msftauth.net|*msauth.net|*microsoftazuread-sso.com"
              let officeWildcardDomainsArray = new Set(officeWildcardDomains.split('|'))

              wildcardDomainsArray = appWildcardDomainsArray.filter(domain => !officeWildcardDomainsArray.has(domain));
              break;

            default:
              wildcardDomainsArray = []
          }

          var wildcardDomains = wildcardDomainsArray.join('|');
          pacScript = pacScript.replace(/proxyWildCards = "";/, "proxyWildCards = \"" + wildcardDomains + "\";");
          storage.set({ "appWildcardDomains": wildcardDomains })
        }
      } else {
        storage.remove('appWildcardDomains')
      }
      resolve(pacScript);
    })
  })
}

//get current tabID
function getCurrentTab() {
  return new Promise((resolve) => {
    chrome.tabs.query({ active: true, currentWindow: true }, function (tabs) {
      if (tabs.length > 0) {
        resolve(tabs[0]);
      } else {
        resolve(false);
      }
    });
  });
}

//get all cookie stores
function getAllCookieStores() {
  return new Promise((resolve) => {
    chrome.cookies.getAllCookieStores(function (cstores) {
      resolve(cstores);
    });
  });
}

//get the sesssion status by reading cookies
function checkifCookieExists(store_id, domain_name, cookie_name) {
  return new Promise((resolve) => {
    let proxy_token_exists = false
    chrome.cookies.getAll({ domain: domain_name, storeId: store_id }, function (cookies) {
      for (var i = 0; i < cookies.length; i++) {
        if (cookies[i].name == cookie_name) {
          proxy_token_exists = true;
          break;
        }
      }
      resolve(proxy_token_exists);
    });
  });
}

/*
  Checks if cookie exists and return the cookie value if the cookie found.
  If cookie does not exists return value as default.
*/
function getMoProxyCookieValue(store_id, domain_name, cookie_name) {
  return new Promise((resolve) => {
    let cookie_value = "default";
    chrome.cookies.getAll({ domain: domain_name, storeId: store_id }, function (cookies) {
      for (var i = 0; i < cookies.length; i++) {
        if (cookies[i].name == cookie_name) {
          cookie_value = cookies[i].value;
          break;
        }
      }
      resolve(cookie_value);
    });
  });
}

//remove all cookies
function removeCookies(store_id, custom_cookie_name, custom_cookie_domain) {
  return new Promise((resolve) => {
    chrome.cookies.getAll({ name: custom_cookie_name, storeId: store_id }, function (cookies) {
      for (var i = 0; i < cookies.length; i++) {
        if (cookies[i].name == custom_cookie_name) {
          chrome.cookies.remove({ url: `http${cookies[i].secure ? 's' : ''}://${cookies[i].domain}${cookies[i].path}`, name: cookies[i].name }, function () {
            console.log("cookies cleared successfully");
          });
        }
      }
      resolve();
    });
  })
}

function updateCookie(store_id, custom_cookie_name, custom_cookie_domain, custom_cookie_value) {
  chrome.cookies.getAll({ name: custom_cookie_name, storeId: store_id }, function (cookies) {
    for (var i = 0; i < cookies.length; i++) {
      if (cookies[i].name == custom_cookie_name) {
        try {
          chrome.cookies.set({
            domain: custom_cookie_domain,
            expirationDate: cookies[i].expirationDate,
            httpOnly: cookies[i].httpOnly,
            name: cookies[i].name,
            partitionKey: cookies[i].partitionKey,
            path: cookies[i].path,
            sameSite: cookies[i].sameSite,
            secure: cookies[i].secure,
            storeId: store_id,
            value: custom_cookie_value,
            url: `http${cookies[i].secure ? 's' : ''}://${custom_cookie_domain}/${cookies[i].path}`
          }, function (updatedCookie) {
            console.log('Cookie has been updated', updatedCookie);
          });
        }
        catch (error) {
          console.log("Failed to set cookie")
        }
      }
    }
  })
}
function setCustomCookie(store_id, custom_cookie_name, custom_cookie_domain, cookie_value) {
  try {
    var cookieToSet = {
      domain: custom_cookie_domain,
      httpOnly: true,
      name: custom_cookie_name,
      secure: true,
      sameSite: 'no_restriction',
      storeId: store_id,
      value: cookie_value,
      url: `https://${custom_cookie_domain}`
    }
    chrome.cookies.set(cookieToSet, function (updatedCookie) {
      console.log('Cookie has been updated', updatedCookie);
    });
  }
  catch (error) {
    console.log("Failed to set cookie", error);
  }
}

async function headerAssertionHandler(mo_proxy_custom_header, tos_mo_custom_header_value, domainList) {

  var moHeaderSet = [
    [app_constants.mo_custom_auth_header_name, tos_mo_custom_header_value],
  ]
  if (mo_proxy_custom_header != tos_mo_custom_header_value || mo_proxy_custom_header == undefined) {
    updateHeader(moHeaderSet, domainList)
  }
}

function UpdateSessionStatus(sessionStat) {
  return new Promise((resolve) => {
    storage.set({
      "session_exists": sessionStat,
    }, function () {
      resolve();
    });
  });
}