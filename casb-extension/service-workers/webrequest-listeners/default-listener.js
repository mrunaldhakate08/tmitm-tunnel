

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

function getAppName(url) {
    for (let app in moCasbUris.appSpecificDomains) {
        if (moCasbUris.appSpecificDomains[app].some(pattern => wildcardToRegex(pattern).test(url))) {
            return app;
        }
    }
    return null;
}


// Initialize and then set up the listener
initializeCasbUris().then(() => {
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
});

async function handleWebRequest(details){
    globalStorage.get(["moExtensionConfig"], async function (conf) {
        if(!conf.moExtensionConfig.state.is_extension_enabled)
            return;
        
        //get the appname
        var appname=getAppName(details.url);
        
        if(!appname || !conf.moExtensionConfig[appname]?.enable)
            return;

        if(!app_constants[appname].default_listener)
            return;
        await handleApplicationRequest(details,appname, conf);
    });
}

async function checkCookieStatus(storeId, appCookieDetails) {
    let cookieExists = true;

    for (const app_cookie_details of appCookieDetails) {
        cookieExists && await checkIfCookieExists(
            storeId, 
            app_cookie_details.domain, 
            app_cookie_details.cookies
        );
    }

    return cookieExists;
}


async function handleApplicationRequest(reqDetails,appname, conf){

    var custom_domain_list
    var reqHeaders = reqDetails.requestHeaders;
    var currentTabId = reqDetails.tabId;
    var cookieStores = await getAllCookieStores();
    var storeTabId = await cookieStores.find(store => store.tabIds.includes(currentTabId));
    
    //valegenesis specfic code 
    // handling custom domain parts for valgenesis
    if(appname == "valgenesis" && conf.moExtensionConfig.valgenesis.enable && conf.moExtensionConfig.valgenesis.inline_casb.enable){
        var appSessionCookieStatus = storeTabId != undefined ? await checkCookieStatus(storeTabId.id, app_constants[appname].inline_domains) : false
    }
    else if(appname == "valgenesis" && conf.moExtensionConfig.valgenesis.enable && conf.moExtensionConfig.valgenesis.inline_casb.enable == false){
        var appSessionCookieStatus = storeTabId != undefined ? await checkCookieStatus(storeTabId.id, app_constants[appname].app_session_cookies) : false

        if (app_constants[appname].custom_cleanup_endpoint) {
            var url = new URL(reqDetails.url);
            var domain = url.hostname;

            for (const cleanup_endpoint of app_constants[appname].custom_cleanup_endpoint) {
                if (reqDetails.url.toLowerCase().includes(cleanup_endpoint.toLowerCase())) {
                    removeAllCookies(storeTabId.id, domain);
                    // removeAllCookies(storeTabId.id, "valgenesis.net");
                    return;
                }
            }
        }
    }
    else{
        var appSessionCookieStatus = storeTabId != undefined ? await checkCookieStatus(storeTabId.id, app_constants[appname].app_session_cookies) : false
    }
    

    // typeof app_constants[appname].mo_proxy_cookie_domain  will be an array in if we want to set the cookie to specific subdomains
    if (typeof app_constants[appname].mo_proxy_cookie_domain == "object"){
        var cookieDomain = new URL(reqDetails.url).hostname;
        var moProxyTokenCookieValue = await getMoProxyCookieValue(storeTabId?.id, cookieDomain, app_constants[appname].mo_proxy_token_name);
        custom_domain_list = ["*://"+cookieDomain+"*", app_constants[appname].custom_rules[cookieDomain]+"*"]

        if(app_constants[appname].custom_rules && app_constants[appname].custom_rules[domain]){
                custom_domain_list.push(app_constants[appname].custom_rules[domain])
        }
    }else if(appname == "odoo"){
        var cookieDomain = new URL(reqDetails.url).hostname;
        var moProxyTokenCookieValue = await getMoProxyCookieValue(storeTabId?.id, cookieDomain, app_constants[appname].mo_proxy_token_name);
        custom_domain_list = ["*://"+cookieDomain+"*"]
        await headerAssertionHandler(undefined, moProxyTokenCookieValue, deviceMetadata, false, appname,custom_domain_list);
    }
    else{
        var moProxyTokenCookieValue = await getMoProxyCookieValue(storeTabId?.id, app_constants[appname].mo_proxy_cookie_domain, app_constants[appname].mo_proxy_token_name);
    }

    if (moProxyTokenCookieValue == "default" && !storeTabId?.id && appname == "valgenesis") 
        return;
    var proxyTokenHeaderValue = await reqHeaders ? reqHeaders.find(header => header.name === app_constants.mo_custom_auth_header_name) : undefined;
    
    var currMacAddrValue = await reqHeaders ? reqHeaders.find(header => header.name === 'macAddress') : undefined;
    var currOsTypeValue = await reqHeaders ? reqHeaders.find(header => header.name === 'osType') : undefined;

    var deviceMetadata = {"macAddress":currMacAddrValue, osType:currOsTypeValue}

    if (appname == "valgenesis"){
        if(moProxyTokenCookieValue!="default"){
            await headerAssertionHandler(proxyTokenHeaderValue, moProxyTokenCookieValue, deviceMetadata, false, appname,custom_domain_list);
        }
    }else{
        await headerAssertionHandler(proxyTokenHeaderValue, moProxyTokenCookieValue, deviceMetadata, false, appname,custom_domain_list);
    }

    if(appname == "valgenesis" && conf.moExtensionConfig.valgenesis.inline_casb.enable == true){
        return;
    }

    if (appSessionCookieStatus == false && reqDetails?.url?.includes(app_constants[appname].app_login_endpoint) && reqDetails?.initiator?.includes('.' + app_constants.mo_domain)) {
        await enableScapProxy(appname);
        return;
    }

    if (reqDetails?.url?.includes(app_constants[appname].app_logout_endpoint)) {
        disableScapProxy(appname);
        for (const app_cookie_details of app_constants[appname].app_session_cookies) {
            await removeAllCookies(storeTabId.id,app_cookie_details.domain);
        }
        await removeSpecificCookie(storeTabId.id, app_constants[appname].mo_proxy_token_name, app_constants.mo_domain);
        await removeSpecificCookie(storeTabId.id, app_constants[appname].mo_proxy_token_name, app_constants[appname].mo_proxy_cookie_domain);
        return;
    }
    
    if (moProxyTokenCookieValue == "default" && reqDetails?.frameId >= 0 && storeTabId?.id) {
        // moProxyTokenCookieValue == "default"    --> token value is default but session persists 
        // details.frameId >= 0                     --> frameId -1 means you're in the main page, not an iframe and your req is raised by invalid or unknown tab.
        // storeTabId != undefined                  --> tabId is greater than -1 but still its an request where cookie store is missing 
        // storeTabId.id != undefined               --> Cookie Store exists but still storeId is missing      
        
        if(appname == "valgenesis" && conf.moExtensionConfig.valgenesis.enable  && conf.moExtensionConfig.valgenesis.inline_casb.enable){
            updateCookie(storeTabId.id, app_constants[appname].app_session_cookie_name, app_constants[appname].inline_domains, "default");
        }else if(appname != "valgenesis"){
            disableScapProxy(appname);
            updateCookie(storeTabId.id, app_constants[appname].app_session_cookie_name, app_constants[appname].app_session_cookie_domain, "default");
            return;
        }
    }

    await enableScapProxy(appname);
}
