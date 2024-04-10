///get the extension status
chrome.runtime.onMessage.addListener(function(request, sender, sendResponse) {
    if (request.action === "isExtensionEnabled") {
    storage.get("moExtensionConfig",function (conf) { 
        var extStatus = conf.moExtensionConfig.state.is_extension_enabled;
        sendResponse({ extStatus: extStatus });
    });
    }
    return true;
});


//Listener for disabling scap proxy even on incognito window
chrome.runtime.onMessage.addListener(async function (request, sender, sendResponse) {
    if(request.action == "disableProxy" ){

      //check if the user has enabled the extension in the incognito mode and set the incognito flag accordingly
        chrome.extension.isAllowedIncognitoAccess( async function (isAllowed){
            var incognitoFlag = isAllowed ? true : false;
            chrome.proxy.settings.get(
            {'incognito': incognitoFlag},
            async function(config) {
                if(config!=undefined && config.value.pacScript.data.includes("FindProxyForURL")){
                await disableScapProxy();
                }
            }
        );
    })
    sendResponse({success : "true"})
    }
});

  //Listener for enabling scap proxy
chrome.runtime.onMessage.addListener(async function (request, sender, sendResponse) {
    if(request.action == "enableProxy" ){
        storage.get(["moExtensionConfig"], async function (conf) {
        if(conf.moExtensionConfig.state.is_extension_enabled == true){
            await enableScapProxy();
        }  
    });
    sendResponse({success :"true"})
    }
});

chrome.runtime.onMessage.addListener(async function (request, sender, sendResponse) {
    if(request.action == "checkIncognitoWindow"){
        isIncognito = await checkWindow();
        sendResponse({ isIncognitoWindow: isIncognito });
    }
})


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
        
        for(apps in app_constants){
            if(app_constants.hasOwnProperty(apps)){ 
                if(typeof app_constants[apps] == "object" && app_constants[apps]){
                    updateCookie(storeTabId.id,app_constants[apps].mo_proxy_token_name, app_constants[apps].mo_proxy_cookie_domain,"default");
                }
            }
        }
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
