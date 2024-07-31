//enable scap proxy
function enableScapProxy(app_name) {
  return new Promise((resolve) => {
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

      const domainList = app_constants[appname]?.app_domainlist;
      if (conf.appWildcardDomains == undefined || !conf.appWildcardDomains.includes(domainList)) {
        wildcardDomains = append_domains ? conf.appWildcardDomains + '|' + domainList : domainList;
      } else {
        wildcardDomains = conf.appWildcardDomains;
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
          const appWildcardDomainList = app_constants[appname]?.app_domainlist;
          const appWildcardDomainSet = new Set(appWildcardDomainList.split('|'));

          wildcardDomainsArray = appWildcardDomainsArray.filter(domain => !appWildcardDomainSet.has(domain));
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

async function removeSpecificCookie(store_id, custom_cookie_name, custom_cookie_domain) {
  return new Promise((resolve) => {
         chrome.cookies.remove({
            url: `https://${custom_cookie_domain}`,
            name: custom_cookie_name,
            storeId: store_id,
          }, function (details) {
            if (chrome.runtime.lastError) {
              console.log(chrome.runtime.lastError);
            }
          });
      resolve();
  });
}

async function removeAllCookies(store_id,domain) {
  // Get all cookies for the specified domain and store
  const cookies = await new Promise((resolve) => {
    chrome.cookies.getAll({ domain: domain, storeId: store_id }, resolve);
  });

  // Remove each cookie asynchronously
  for (const cookie of cookies) {
    // console.log("cookie --> ",cookie)
    await new Promise((resolve) => {
      chrome.cookies.remove({
        url: `https://${cookie.domain}`,
        name: cookie.name,
        storeId: store_id
      }, function (details) {
        console.log("details of deleted cookie : ",details)
        if (chrome.runtime.lastError) {
          console.log(chrome.runtime.lastError);
        }
        resolve();
      });
    });
  }
}

function updateCookie(store_id, custom_cookie_name, custom_cookie_domain, custom_cookie_value) {
  chrome.cookies.getAll({ name: custom_cookie_name }, function (cookies) {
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
      value: cookie_value,
      storeId: store_id,
      expirationDate: Math.floor(Date.now() / 1000) + 30 * 24 * 60 * 60,
      url: `https://${custom_cookie_domain}`
    }
    chrome.cookies.set(cookieToSet, function (updatedCookie) {
      if (chrome.runtime.lastError) {
        console.log('Error setting cookie:', chrome.runtime.lastError);
      } else {
        console.log('Cookie has been updated', updatedCookie);
      }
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