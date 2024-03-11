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

  //remove cookies from current active tab cookie store
chrome.runtime.onMessage.addListener( async function (request, sender, sendResponse) {
    if (request.action == "resetMOToken") {
        var currentTab = await getCurrentTab();
        var currentTabId= currentTab.id;
        var currentTabUrl = currentTab.url;
        var cookieStores = await getAllCookieStores();
        var storeTabId = cookieStores.find(store => store.tabIds.includes(currentTabId));
        updateCookie(storeTabId.id,MO_PROXY_TOKEN_NAME, MO_COOKIE_DOMAIN_NAME, currentTabUrl,"default");
        return true;
    }
});


chrome.runtime.onMessage.addListener(async function (request, sender, sendResponse) {
    if(request.action == "checkIncognitoWindow"){
        isIncognito = await checkWindow();
        sendResponse({ isIncognitoWindow: isIncognito });
    }
})

//reset access token on incognito window removal and disable proxy
chrome.windows.onRemoved.addListener((windowId) => {
    chrome.windows.getAll({}, (windows) => {
    //filter only incognito windows
    const remainingIncognitoWindows = windows.filter(window => window.incognito).length;
    if (remainingIncognitoWindows == 0) {
        console.log("disabling proxy here")
        disableScapProxy();
    }
    });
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
