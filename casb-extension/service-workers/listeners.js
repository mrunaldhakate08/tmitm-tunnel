///get the extension status
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {    
    switch (request.action) {
        case "isExtensionEnabled":
            globalStorage.get(["moExtensionConfig"], (conf) => {
                if (chrome.runtime.lastError) {
                    console.error(chrome.runtime.lastError);
                    return;
                }
                const extStatus = conf.moExtensionConfig?.state?.is_extension_enabled || false;
                sendResponse({ extStatus });
            });
            break;

        case "disableProxy":
            (async () => {
                try {
                    if(request.appname){
                        await disableScapProxy(request.appname);
                    }else{
                        await disableScapProxy();
                    }
                    sendResponse({ success: true });
                } catch (error) {
                    console.error("Error disabling proxy:", error);
                    sendResponse({ success: false });
                }
            })();
            break;

        case "enableProxy":
            globalStorage.get(["moExtensionConfig"], (conf) => {
                (async () => {
                    try {
                        if (chrome.runtime.lastError) throw new Error(chrome.runtime.lastError.message);
                        if (conf.moExtensionConfig?.state?.is_extension_enabled) {
                            await enableScapProxy(request.appname);
                        }
                        sendResponse({ success: true });
                    } catch (error) {
                        console.error("Error enabling proxy:", error);
                        sendResponse({ success: false });
                    }
                })();
            });
            break;
            
        case "deleteFormPostData":
            deleteFormPostData(); // Assuming this is synchronous or fire-and-forget
            break;
            
        case "updateHeaders":
            updateHeader(request.headerName, request.headerValue, atlassianCasbDomainList);
            break;

        case "resetMOAccessToken":
            (async () => {
                try {
                    var currentTab = await getCurrentTab();
                    var currentTabId = currentTab.id;
                    var cookieStores = await getAllCookieStores();
                    var storeTabId = cookieStores.find(store => store.tabIds.includes(currentTabId));

                    if(request.appname) {
                        const appKey = (request.appname === "shopify_non_plus" || request.appname === "shopify_plus") ? "shopify" : request.appname;
                        if (!app_constants[appKey]) return;

                        for (const app_cookie_details of app_constants[appKey].app_session_cookies) {
                            await removeAllCookies(storeTabId.id, app_cookie_details.domain);
                        }
                        const appSubDomains=app_constants[appKey]?.app_subdomains
                        appSubDomains.forEach(domain => {
                            let formattedDomain = domain.replace('*', '');
                            chrome.browsingData.remove({
                                "origins": ["https://" + formattedDomain, "http://" + formattedDomain]
                            }, {
                                "localStorage": true,
                                "cookies": true
                            });
                        });
                        await removeSpecificCookie(storeTabId.id, app_constants[appKey].mo_proxy_token_name, app_constants.mo_domain);
                        await removeSpecificCookie(storeTabId.id, app_constants[appKey].mo_proxy_token_name, app_constants[appKey].mo_proxy_cookie_domain);
                        sendResponse({ success: true });
                        return;
                    } else {
                    globalStorage.get(["moExtensionConfig"], (conf) => {
                        (async () => {
                            if (chrome.runtime.lastError) throw new Error(chrome.runtime.lastError.message);
                            for (const app in conf.moExtensionConfig) {
                                if (conf.moExtensionConfig[app].enable) {
                                    const appKey = (app === "shopify_non_plus" || app === "shopify_plus") ? "shopify" : app;
                                    for (const app_cookie_details of app_constants[appKey].app_session_cookies) {
                                        await removeAllCookies(storeTabId.id, app_cookie_details.domain);
                                    }
                                    appSubDomains=app_constants[appKey]?.app_subdomains
                                    appSubDomains.forEach(domain => {
                                        let formattedDomain = domain.replace('*', '');
                                        chrome.browsingData.remove({
                                            "origins": ["https://" + formattedDomain, "http://" + formattedDomain]
                                        }, {
                                            "localStorage": true,
                                            "cookies": true
                                        });
                                    });
                                    
                                    await removeSpecificCookie(storeTabId.id, app_constants[appKey].mo_proxy_token_name, app_constants.mo_domain);
                                    await removeSpecificCookie(storeTabId.id, app_constants[appKey].mo_proxy_token_name, app_constants[appKey].mo_proxy_cookie_domain);
                                }
                            }
                        })();
                    });
                  }
                } catch (error) {
                    console.error("Error resetting MO access token:", error);
                }
            })();
            break;

        case "getCookieValue":
            (async () => {
                try {
                    var currentTab = await getCurrentTab();
                    var currentTabId = currentTab.id;
                    var cookieStores = await getAllCookieStores();
                    var storeTabId = cookieStores.find(store => store.tabIds.includes(currentTabId));
                    var cookie_value = await getMoProxyCookieValue(storeTabId.id, request.cookie_domain, request.cookie_name);
                    sendResponse({ cookie_value });
                } catch (error) {
                    console.error("Error getting cookie value:", error);
                }
            })();
            break;
            
        case "setDeviceMetadata":
            setDeviceMacAddress();
            setSessionKeyInStorage();
            break;
            
        case "clearStorage":
             (async () => {
                try {
                    await new Promise(resolve => chrome.storage.local.clear(resolve));
                    const existingRules = await chrome.declarativeNetRequest.getDynamicRules();
                    const ruleIds = existingRules.map(rule => rule.id);
                    if (ruleIds.length > 0) {
                        await chrome.declarativeNetRequest.updateDynamicRules({
                            removeRuleIds: ruleIds,
                            addRules: []
                        });
                    }
                    const domainsToClear = [
                        app_constants.mo_domain,
                        app_constants.mo_proxy_domain,
                    ];
                    
                    for (const domain of domainsToClear) {
                        await chrome.browsingData.remove({
                            "origins": [`https://${domain}`, `http://${domain}`]
                        }, {
                            "localStorage": true,
                            "cookies": true,
                            "cache": true
                        });
                    }
                    await initializeExtension();
                    sendResponse({ success: true });
                } catch(error) {
                    console.error("Error clearing storage:", error);
                    sendResponse({ success: false });
                }
            })();
            break;
    }
    
    return true;
});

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
