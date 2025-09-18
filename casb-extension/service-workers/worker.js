 let pacScript = null;

//enable scap proxy
function enableScapProxy(app_name = null) {
  return new Promise((resolve) => {
    getAppBasedPacScript(app_name).then((pacScriptData) => {
      console.log("enabling proxy with pac script", pacScriptData)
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
    if(!pacScript){
    pacScript = FindProxyForURL.toString();
    pacScript = pacScript.replace("CASB_PROXY_ENDPOINT", "scap."+app_constants.mo_domain);
    }

    var wildcardDomains = "";

      globalStorage.get(["appWildcardDomains", "dlpProxyEndpoint", "AgentProxyEndpoint"], function (conf) {
      var append_domains = false
      if (conf.appWildcardDomains && conf.appWildcardDomains.length > 0) {
        var append_domains = true
      }

      if (appname){
        const domainList = app_constants[appname]?.app_domainlist;
        if (conf.appWildcardDomains == undefined || !conf.appWildcardDomains.includes(domainList)) {
          wildcardDomains = append_domains ? conf.appWildcardDomains + '|' + domainList : domainList;
        } else {
          wildcardDomains = conf.appWildcardDomains;
        }
      }
      
      if(conf.dlpProxyEndpoint){
        var pacScriptWithDlpEndpoint = pacScript.replace(/return "DIRECT";/, "return \"" + conf.dlpProxyEndpoint + "\";");
      }

      var finalPacScript = pacScript;
      
      if(conf.dlpProxyEndpoint){
        var pacScriptWithDlpEndpoint = pacScript.replace(/return "DIRECT";/, "return \"" + conf.dlpProxyEndpoint + "\";");
        finalPacScript = pacScriptWithDlpEndpoint;
      }

      if(conf.AgentProxyEndpoint){
        // Replace scap.miniorange.com with agent proxy endpoint
        finalPacScript = finalPacScript.replace(/PROXY scap\.miniorange\.com:443/g, conf.AgentProxyEndpoint);
      }

      globalStorage.set("appWildcardDomains", wildcardDomains)
      var pacScriptWithDomains = finalPacScript.replace(/proxyWildCards = "";/, "proxyWildCards = \"" + wildcardDomains + "\";");
      resolve(pacScriptWithDomains);
    });
  });
}

function unsetPacScriptDomains(appname = null) {
  return new Promise((resolve) => {
      globalStorage.get(["appWildcardDomains", "dlpProxyEndpoint"], function (conf) {
      var pacScript,disablePacScript = disableProxyScript.toString();
      if (appname) {
        if (conf.appWildcardDomains && conf.appWildcardDomains.length > 0) {
          var wildcardDomainsArray;
          pacScript = FindProxyForURL.toString();
          let appWildcardDomainsArray = conf.appWildcardDomains.split('|');
          const appWildcardDomainList = app_constants[appname]?.app_domainlist;
          const appWildcardDomainSet = new Set(appWildcardDomainList.split('|'));

          wildcardDomainsArray = appWildcardDomainsArray.filter(domain => !appWildcardDomainSet.has(domain));
          var wildcardDomains = wildcardDomainsArray.join('|');
          var pacScriptWithDlpEndpoint = pacScript.replace(/return "DIRECT";/, "return \"" + conf.dlpProxyEndpoint + "\";");
          disablePacScript = pacScriptWithDlpEndpoint.replace(/proxyWildCards = "";/, "proxyWildCards = \"" + wildcardDomains + "\";");
          globalStorage.set("appWildcardDomains", wildcardDomains)
        }
      } else {
        globalStorage.remove('appWildcardDomains')
      }
      if(conf.dlpProxyEndpoint){
        disablePacScript = `function FindProxyForURL(url, host) {
            return "${conf.dlpProxyEndpoint}";
          }`;
      }
      resolve(disablePacScript);
      });
  });
}

function extractDomainFromPacScript(domainToExtract) {
  return new Promise((resolve) => {
    globalStorage.get(["appWildcardDomains"], function (conf) {
      if (!conf.appWildcardDomains || conf.appWildcardDomains.length === 0) {
        resolve(null); // No domains to extract from
        return;
      }

      // Split current wildcard domains into array
      let currentWildcardDomainsArray = conf.appWildcardDomains.split('|');
      
      // Find the domain to extract (case-insensitive)
      const domainToExtractLower = domainToExtract.toLowerCase();
      const extractedDomain = currentWildcardDomainsArray.find(domain => 
        domain.toLowerCase() === domainToExtractLower
      );

      if (extractedDomain) {
        // Remove the extracted domain from the array
        const remainingDomainsArray = currentWildcardDomainsArray.filter(domain => 
          domain.toLowerCase() !== domainToExtractLower
        );
        
        // Join remaining domains back to string
        const remainingDomains = remainingDomainsArray.join('|');
        
        // Update storage with remaining domains
        globalStorage.set("appWildcardDomains", remainingDomains);
        
        resolve({
          extracted: extractedDomain,
          remaining: remainingDomains,
          success: true
        });
      } else {
        // Domain not found
        resolve({
          extracted: null,
          remaining: conf.appWildcardDomains,
          success: false,
          message: `Domain '${domainToExtract}' not found in PAC script`
        });
      }
    });
  });
}

function insertDomainToPacScript(domainToInsert) {
  return new Promise((resolve) => {
    globalStorage.get(["appWildcardDomains"], function (conf) {
      // Initialize if no wildcard domains exist
      let currentWildcardDomainsArray = [];
      if (conf.appWildcardDomains && conf.appWildcardDomains.length > 0) {
        currentWildcardDomainsArray = conf.appWildcardDomains.split('|');
      }

      // Check if domain already exists (case-insensitive)
      const domainToInsertLower = domainToInsert.toLowerCase();
      const domainExists = currentWildcardDomainsArray.some(domain => 
        domain.toLowerCase() === domainToInsertLower
      );

      if (domainExists) {
        // Domain already exists
        resolve({
          inserted: null,
          current: conf.appWildcardDomains || "",
          success: false,
          message: `Domain '${domainToInsert}' already exists in PAC script`
        });
        return;
      }

      // Add the new domain to the array
      currentWildcardDomainsArray.push(domainToInsert);
      
      // Join domains back to string
      const updatedDomains = currentWildcardDomainsArray.join('|');
      
      // Update storage with new domains list
      globalStorage.set("appWildcardDomains", updatedDomains);
      
      resolve({
        inserted: domainToInsert,
        current: updatedDomains,
        success: true,
        message: `Domain '${domainToInsert}' successfully inserted`
      });
    });
  });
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
function checkIfCookieExists(store_id, domain_name, cookie_names) {
  return new Promise((resolve) => {
    chrome.cookies.getAll({ domain: domain_name, storeId: store_id }, function (cookies) {
      const cookie_map = new Map(cookies.map(cookie => [cookie.name, true]));
      const cookies_exists = cookie_names.every(cookie_name => cookie_map.has(cookie_name));
      resolve(cookies_exists);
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


function setCookieWithOriginalDomain(store_id, domain_name) {
  return new Promise((resolve) => {
    chrome.cookies.getAll({ domain: domain_name, storeId: store_id }, function (cookies) {
      for (var i = 0; i < cookies.length; i++) {
        customDomain=  cookies[i].domain.replace("." + app_constants.mo_domain, "");
        setCustomCookie(store_id,cookies[i].name, customDomain, cookies[i].value )
      }
    });
  });
}

function setShopifyCookieWithOriginalDomain(store_id, domain_name){
  return new Promise((resolve) => {
    chrome.cookies.getAll({ domain: domain_name, storeId: store_id }, function(cookies) {
      cookies.forEach(function(cookie) {
  
        // Replace "shopify.com" with "shopify.com.miniorange.com"
        let modifiedDomain = cookie.domain.replace("shopify.com", "shopify.com." + app_constants.mo_domain);
        // Remove any leading dot for URL construction
        let cleanDomain = modifiedDomain.replace(/^\./, '');
        
        // Construct the URL using the clean domain
        let newUrl = "https://" + cleanDomain;
        
        // Prepare common cookie properties
        let cookieParams = {
          url: newUrl,
          name: cookie.name,
          value: cookie.value,
          // Force path to '/' for __Host- cookies.
          path: cookie.name.startsWith("__Host-") ? "/" : cookie.path,
          secure: cookie.secure || cookie.name.startsWith("__Host-") ? true : false,
          httpOnly: cookie.httpOnly,
          sameSite: cookie.sameSite,
          expirationDate: cookie.expirationDate
        };

        let miniorangeUrl = "https://" + app_constants.mo_domain;
        chrome.cookies.remove({ url: miniorangeUrl, name: cookie.name });
        
        if (cookie.name === "_shopify_y" || cookie.name === "_shopify_s" || cookie.name === "master_device_id" || cookie.name === "_merchant_essential"	) {
          cookieParams.domain = cleanDomain;
          chrome.cookies.set(cookieParams, function(newCookie) {
            if (chrome.runtime.lastError) {
              console.error("Error setting cookie (" + cookie.name + "):", chrome.runtime.lastError);
            }
          });
        } else{
          chrome.cookies.set(cookieParams, function(newCookie) {
            if (chrome.runtime.lastError) {
              console.error("Error setting cookie (" + cookie.name + "):", chrome.runtime.lastError);
            }
          });
        }
      });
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

  // Remove all cookies concurrently
  const removalPromises = cookies.map((cookie) => {
    return new Promise((resolve) => {
      chrome.cookies.remove({
        url: `https://${cookie.domain}`,
        name: cookie.name,
        storeId: store_id
      }, function (details) {
        console.log("details of deleted cookie : ", details)
        if (chrome.runtime.lastError) {
          console.log(chrome.runtime.lastError);
        }
        resolve();
      });
    });
  });

  await Promise.all(removalPromises);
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
  var cookieurl = custom_cookie_domain;
  if (custom_cookie_domain.startsWith(".")) {
    cookieurl = custom_cookie_domain.substring(1);
  }
  try {
  console.log("setting custom cookie at ", cookieurl, custom_cookie_domain)
    var cookieToSet = {
      httpOnly: true,
      name: custom_cookie_name,
      secure: true,
      sameSite: 'no_restriction',
      value: cookie_value,
      storeId: store_id,
      expirationDate: Math.floor(Date.now() / 1000) + 30 * 24 * 60 * 60,
      url: `https://${cookieurl}`
    }
    if (!(custom_cookie_name.includes("__Host") || custom_cookie_name.includes("_identity_session"))){
      cookieToSet.domain = custom_cookie_domain;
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

async function headerAssertionHandler(mo_proxy_custom_header, tos_mo_custom_header_value, currDeviceMetadata, skipAuthHeaderUpdate = false, targetAppName = null, custom_domain=null) {

  globalStorage.get(["deviceMetadata", "session_key", "moExtensionConfig"], async function (conf) {
    var shouldUpdateHeader = false
    var moHeaderSet = [
      ["macAddress", conf.deviceMetadata.macAddress],
      ["osType", conf.deviceMetadata.osType],
      ["mo-x-session-key", conf.session_key]
    ];

    if (!skipAuthHeaderUpdate) {
      moHeaderSet.push([app_constants.mo_custom_auth_header_name, tos_mo_custom_header_value]);
    }

    var domainList = [];
    if(custom_domain && custom_domain.length > 0){
      domainList.push(...custom_domain)
    }
    else if (targetAppName && moCasbUris?.appSpecificDomains[targetAppName]) {
      domainList = domainList.concat(moCasbUris.appSpecificDomains[targetAppName]);
    }

    if(currDeviceMetadata == undefined){
      shouldUpdateHeader = true
    }else{
      if(mo_proxy_custom_header == undefined || mo_proxy_custom_header == tos_mo_custom_header_value)
      shouldUpdateHeader = true

      if(currDeviceMetadata.macAddress == undefined || conf.deviceMetadata.macAddress != currDeviceMetadata.macAddress) 
        shouldUpdateHeader = true

      if(currDeviceMetadata.osType == undefined || conf.deviceMetadata.osType != currDeviceMetadata.osType)
        shouldUpdateHeader = true
    }
    if (!domainList.includes("*://"+app_constants.mo_proxy_domain+"/*")) {
      domainList.push("*://"+app_constants.mo_proxy_domain+"/*");
    }

    if(shouldUpdateHeader) {
      updateHeader(moHeaderSet, domainList)
    }
  });
}

function UpdateSessionStatus(sessionStat) {
  return new Promise((resolve) => {
    globalStorage.set(
      "session_exists", sessionStat,
       function () {
      resolve();
    });
  });
}


/*
Combine domain regex for all the applications.
*/
function getAppUriRegex(config){
  let domainLists = [];
  for (let app in config) {
    if (config[app].app_domainlist) {
      domainLists.push(config[app].app_domainlist);
    }
  }
  return domainLists;
}


function wildcardToRegex(wildcard) {
  return new RegExp(wildcard
      .replace(/\./g, '\\.')
      .replace(/\*\*/g, '.*')
      .replace(/\*/g, '[^/]*')
  );
}


/*
Sync the extension config in storage with the defined extension config. 
*/
function syncExtConfigApplicationKeys(configToSet, config){
  for (let appname in config) {
    if (!configToSet.hasOwnProperty(appname)) {
      configToSet[appname] = config[appname];
    }
    else{
      typeof config[appname] =="object" && syncExtConfigApplicationKeys( configToSet[appname],config[appname]);
    }
  }

  for (let appname in configToSet) {
    if (!config.hasOwnProperty(appname)) {
      delete configToSet[appname];
    }
  }
  return configToSet;
}

function addKeyToConfig(appConfigurtionSettings, extConfig){
  
  appConfigurtionSettings.forEach(appConfigSettings => {
    
    if(appConfigSettings.additional_app_configurations){
      let subconfig={}
      addKeyToConfig(appConfigSettings.additional_app_configurations,subconfig);
      subconfig["enable"] = false;
      extConfig[appConfigSettings.id] = subconfig;
    }else{
      if(appConfigSettings.type == "toggle") 
        extConfig[appConfigSettings.id] = {"enable":false};

      if(appConfigSettings.type == "textbox") 
        extConfig[appConfigSettings.id] = "";
    }
  });
}


function createExtConfig(applicationMetadata){
  var extConfigurations ={};
  for (app in applicationMetadata){
    configs = applicationMetadata[app]?.app_configurations_settings;
    if (configs)
      addKeyToConfig(configs, extConfigurations);
    
  }

  //add extension state configs
  var extState ={};
  extState["selected_os"] = "default";
  extState["organization_policy_config"] = {"is_fetched":"default","doamin":"default"};
  extState["is_extension_enabled"] = false;

  extConfigurations["state"] = extState;

  return extConfigurations;
}


function syncExtConfig(storageMoExtConfig, applicationMetadata){
  extensionConfig = createExtConfig(applicationMetadata); 

  if(!storageMoExtConfig){ 
    return extensionConfig;
  }

  return syncExtConfigApplicationKeys(storageMoExtConfig,extensionConfig);
}



function createGlobalCasbUris(extconf){
  var casbDomainList={};
  var appSpecifyDomainList = {};
  var allAppDomainList = [];
  for (const application in app_constants){
    var applicationDomainList = appendApplicationUris(application,allAppDomainList, extconf)
    if(applicationDomainList.length>0){
      appSpecifyDomainList[application] = applicationDomainList
    }
  }
  casbDomainList['allAppDomains'] = allAppDomainList
  casbDomainList['appSpecificDomains'] = appSpecifyDomainList;
  return casbDomainList;
}


function appendApplicationUris(applicationName,globalDomainList, extconf){
  var applicationDomains = [];
  if (applicationName === "valgenesis") {
    return []
  }

  // const domainArray = app_constants[applicationName].app_domainlist?.split('|');  
  const domainArray = app_constants[applicationName].inline_domains && app_constants[applicationName].inline_domains != "" && extconf[applicationName]?.inline_casb?.enable ? app_constants[applicationName].inline_domains.split('|') : app_constants[applicationName].app_domainlist?.split('|');


  // const domainArray = app_constants[applicationName].app_domainlist?.split('|');
  
  
  domainArray?.length > 0 && domainArray?.forEach(domain => {
    if(domain != ""){
      var regexUri = `*://${domain.replace('*', '*.')}/*`;
      globalDomainList.push(regexUri);
      applicationDomains.push(regexUri);
    }
  });
  return applicationDomains;
}

function setCasbUris(casbUris){
    globalStorage.set(
      "casbUris", casbUris,
       function () {
    console.log("Casb Uri updated in storage")
  });
}
