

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

if(moCasbUris !==undefined){
    console.log(moCasbUris.allAppDomains)   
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
        console.log("default-listener", appname)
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
            const url = new URL(reqDetails.url);
            var domain = url.hostname;
            const path = url.pathname;
            
            // Check if path ends with the endpoint and doesn't have additional segments
            if (path.endsWith(app_constants[appname].custom_cleanup_endpoint) && 
                !path.includes(app_constants[appname].custom_cleanup_endpoint + '/')) {
                await removeAllCookies(storeTabId.id, domain)
                return;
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
        custom_domain_list = [cookieDomain]

        //app_constants[appname].custom_domain_list is default domain for which headers needs to be set and common for all valgenesis instances
        if (app_constants[appname].custom_domain_list){
            custom_domain_list.push(...app_constants[appname].custom_domain_list)
        }
    }else{
        var moProxyTokenCookieValue = await getMoProxyCookieValue(storeTabId?.id, app_constants[appname].mo_proxy_cookie_domain, app_constants[appname].mo_proxy_token_name);
    }





    if (moProxyTokenCookieValue == "default" && !storeTabId?.id)
        return;
    var proxyTokenHeaderValue = await reqHeaders ? reqHeaders.find(header => header.name === app_constants.mo_custom_auth_header_name) : undefined;
    
    var currMacAddrValue = await reqHeaders ? reqHeaders.find(header => header.name === 'macAddress') : undefined;
    var currOsTypeValue = await reqHeaders ? reqHeaders.find(header => header.name === 'osType') : undefined;

    var deviceMetadata = {"macAddress":currMacAddrValue, osType:currOsTypeValue}

    await headerAssertionHandler(proxyTokenHeaderValue, moProxyTokenCookieValue, deviceMetadata, false, appname,custom_domain_list);

    if(appname == "valgenesis" && conf.moExtensionConfig.valgenesis.inline_casb.enable == true){
        return;
    }

    if (appSessionCookieStatus == false && reqDetails?.url?.includes(app_constants[appname].app_login_endpoint) && reqDetails?.initiator?.includes('.miniorange.com')) {
        await enableScapProxy(appname);
        return;
    }

    if (reqDetails?.url?.includes(app_constants[appname].app_logout_endpoint)) {
        disableScapProxy(appname);
        for (const app_cookie_details of app_constants[appname].app_session_cookies) {
            await removeAllCookies(storeTabId.id,app_cookie_details.domain);
        }
        await removeSpecificCookie(storeTabId.id, app_constants[appname].mo_proxy_token_name, "miniorange.com");
        await removeSpecificCookie(storeTabId.id, app_constants[appname].mo_proxy_token_name, app_constants[appname].mo_proxy_cookie_domain);
        return;
    }
    
    if (moProxyTokenCookieValue == "default" && reqDetails?.frameId >= 0 && storeTabId?.id) {
        // moProxyTokenCookieValue == "default"    --> token value is default but session persists 
        // details.frameId >= 0                     --> frameId -1 means you're in the main page, not an iframe and your req is raised by invalid or unknown tab.
        // storeTabId != undefined                  --> tabId is greater than -1 but still its an request where cookie store is missing 
        // storeTabId.id != undefined               --> Cookie Store exists but still storeId is missing      
        
        disableScapProxy(appname);
        if(appname == "valgenesis" && conf.moExtensionConfig.valgenesis.enable  && conf.moExtensionConfig.valgenesis.inline_casb.enable){
            updateCookie(storeTabId.id, app_constants[appname].app_session_cookie_name, app_constants[appname].inline_domains, "default");
        }else{
            updateCookie(storeTabId.id, app_constants[appname].app_session_cookie_name, app_constants[appname].app_session_cookie_domain, "default");
        }
        return;
    }
    
    await enableScapProxy(appname);
}
