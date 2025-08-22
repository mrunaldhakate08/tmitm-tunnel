///get the extension status
chrome.runtime.onMessage.addListener(function(request, sender, sendResponse) {
    if (request.action === "isExtensionEnabled") {
    globalStorage.get(["moExtensionConfig"],function (conf) { 
        var extStatus = conf.moExtensionConfig.state.is_extension_enabled;
        sendResponse({ extStatus: extStatus });
    });
    }
    return true;
});


//Listener for disabling scap proxy even on incognito window
chrome.runtime.onMessage.addListener(async function (request, sender, sendResponse) {
    if(request.action == "disableProxy" ){
    await disableScapProxy();
    sendResponse({success : "true"})
    }
});

  //Listener for enabling scap proxy
chrome.runtime.onMessage.addListener(async function (request, sender, sendResponse) {
    if(request.action == "enableProxy" ){
        globalStorage.get(["moExtensionConfig"], async function (conf) {
        if(conf.moExtensionConfig.state.is_extension_enabled == true){
            await enableScapProxy(request.appname);
        }  
    });
    sendResponse({success :"true"})
    }
});



chrome.runtime.onMessage.addListener(async function(request){
    if(request.action == "deleteFormPostData"){
        deleteFormPostData();
    }
    return true;
})


//listener to update header
chrome.runtime.onMessage.addListener(function(request){
    if(request.action == "updateHeaders"){
        updateHeader(request.headerName,request.headerValue,atlassianCasbDomainList)
    }
    return true;
})

chrome.runtime.onMessage.addListener(async function(request){
    if(request.action == "resetMOAccessToken"){
        var currentTab = await getCurrentTab();  
        var currentTabId= currentTab.id;
        var cookieStores = await getAllCookieStores();
        var storeTabId = cookieStores.find(store => store.tabIds.includes(currentTabId));

        globalStorage.get(["moExtensionConfig"], async function (conf) {
            for(app in conf.moExtensionConfig){
                if(conf.moExtensionConfig[app].enable){
                    if(app =="shopify_non_plus" || app=="shopify_plus" )
                        app= "shopify"

                    for (const app_cookie_details of app_constants[app].app_session_cookies) {
                        await removeAllCookies(storeTabId.id,app_cookie_details.domain);
                    }

                    appSubDomains=app_constants[app]?.app_subdomains
                    appSubDomains.forEach(domain => {
                        let formattedDomain = domain.replace('*', '');
                        chrome.browsingData.remove({
                            "origins": ["https://" + formattedDomain, "http://" + formattedDomain]
                        }, {
                            "localStorage": true,
                            "cookies": true
                        });
                    });
                    
                    await removeSpecificCookie(storeTabId.id, app_constants[app].mo_proxy_token_name, "miniorange.com");
                    await removeSpecificCookie(storeTabId.id, app_constants[app].mo_proxy_token_name, app_constants[app].mo_proxy_cookie_domain);
                }
            }
        })
        
    }
    return true;
})

chrome.runtime.onMessage.addListener(async function(request, sender,sendResponse){
    if(request.action == "getCookieValue"){
        var currentTab = await getCurrentTab();  
        var currentTabId= currentTab.id;
        var cookieStores = await getAllCookieStores();
        var storeTabId = cookieStores.find(store => store.tabIds.includes(currentTabId));
        var cookie_value =await getMoProxyCookieValue(storeTabId.id, request.cookie_domain,request.cookie_name);
        sendResponse({cookie_value:cookie_value});
    }
    return true;
})

chrome.runtime.onMessage.addListener(async function(request){
    if(request.action == "setDeviceMetadata"){
        setDeviceMacAddress();
        setSessionKeyInStorage();
    }
    return true;
})


chrome.alarms.onAlarm.addListener((alarm) => {
    if (alarm.name === 'refreshDeviceMacAddress') {
        setDeviceMacAddress();
    }
    if (alarm.name === 'setSessionKey') {
        setSessionKeyInStorage();
    }
    if (alarm.name === 'setAgentProxy') {
        setAgentProxyEndpoint();
    }
    if (alarm.name === 'setDlpProxy') {
        setDlpProxyEndpoint();
    }
});
