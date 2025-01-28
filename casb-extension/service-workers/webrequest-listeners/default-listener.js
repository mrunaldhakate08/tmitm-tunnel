
moCasbUris = createGlobalCasbUris();
setCasbUris(moCasbUris);


function getAppName(url) {
    for (let app in moCasbUris.appSpecificDomains) {
        if (moCasbUris.appSpecificDomains[app].some(pattern => wildcardToRegex(pattern).test(url))) {
            return app;
        }
    }
    return null;
}


chrome.webRequest.onBeforeSendHeaders.addListener(
    handleWebRequest,
    {urls: moCasbUris.allAppDomains,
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

chrome.webRequest.onBeforeSendHeaders.addListener(
    handleHeaderModify,
    {
        urls: ["*://proxy.miniorange.com/*"], 
        types: [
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
    },
    ["requestHeaders"]
);

chrome.webRequest.onBeforeSendHeaders.addListener(
    handleMOProxyWebRequest,   
    {urls: app_constants.mo_proxy_url_regex,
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

async function handleMOProxyWebRequest(details){
    await headerAssertionHandler(undefined, "default", app_constants.mo_proxy_base_domain_regex, undefined);
}

async function handleWebRequest(details){
    storage.get("moExtensionConfig", async function (conf) {
        if(!conf.moExtensionConfig.state.is_extension_enabled)
            return;
        
        //get the appname
        var appname=getAppName(details.url);
        
        if(!appname || !conf.moExtensionConfig[appname]?.enable)
            return;

        if(!app_constants[appname].default_listener)
            return;

        await handleApplicationRequest(details,appname);
    });
}


async function handleApplicationRequest(reqDetails,appname){
    
    var reqHeaders = reqDetails.requestHeaders;
    var currentTabId = reqDetails.tabId;
    var cookieStores = await getAllCookieStores();
    var storeTabId = await cookieStores.find(store => store.tabIds.includes(currentTabId));
    const session_key = await chrome.storage.local.get("session_key");

    var appSessionCookieStatus = storeTabId != undefined ? await checkIfCookieExists(storeTabId.id, app_constants[appname].app_session_cookie_domain, app_constants[appname].app_session_cookies) : false
    var moProxyTokenCookieValue = await getMoProxyCookieValue(storeTabId?.id, app_constants[appname].mo_proxy_cookie_domain, app_constants[appname].mo_proxy_token_name);
    
    if (moProxyTokenCookieValue == "default" && !storeTabId?.id)
        return;

    var proxyTokenHeaderValue = await reqHeaders ? reqHeaders.find(header => header.name === app_constants.mo_custom_auth_header_name) : undefined;

    var currMacAddrValue = await reqHeaders ? reqHeaders.find(header => header.name === 'macAddress') : undefined;
    var currOsTypeValue = await reqHeaders ? reqHeaders.find(header => header.name === 'osType') : undefined;

    var deviceMetadata = {"macAddress":currMacAddrValue, osType:currOsTypeValue}

    if(moProxyTokenCookieValue!="default"){
        await headerAssertionHandler(proxyTokenHeaderValue, moProxyTokenCookieValue, moCasbUris.appSpecificDomains[appname], deviceMetadata, session_key.session_key);
    }

    if (appSessionCookieStatus == false && reqDetails?.url?.includes(app_constants[appname].app_login_endpoint) && reqDetails?.initiator?.includes('.miniorange.com')) {
        await enableScapProxy(appname);
        return;
    }

    if (reqDetails?.url?.includes(app_constants[appname].app_logout_endpoint)) {
        disableScapProxy(appname);
        updateCookie(storeTabId.id, app_constants[appname].mo_proxy_token_name, app_constants[appname].mo_proxy_cookie_domain, "default");
        return;
    }

    if (moProxyTokenCookieValue == "default" && reqDetails?.frameId >= 0 && storeTabId?.id) {
        // moProxyTokenCookieValue == "default"    --> token value is default but session persists 
        // details.frameId >= 0                     --> frameId -1 means you're in the main page, not an iframe and your req is raised by invalid or unknown tab.
        // storeTabId != undefined                  --> tabId is greater than -1 but still its an request where cookie store is missing 
        // storeTabId.id != undefined               --> Cookie Store exists but still storeId is missing      
        
        disableScapProxy(appname);
        updateCookie(storeTabId.id, app_constants[appname].app_session_cookie_name, app_constants[appname].app_session_cookie_domain, "default");
        return;
    }
    
    await enableScapProxy(appname);
}

async function handleHeaderModify() {
    const moHeaderSet = [];
    const session_key = await chrome.storage.local.get("session_key");

    if (session_key && session_key.session_key) {
        moHeaderSet.push(["mo-x-session-key", session_key.session_key]);
    }

    const domainList = ["*://proxy.miniorange.com*"];
    
    updateHeader(moHeaderSet, domainList);
}
