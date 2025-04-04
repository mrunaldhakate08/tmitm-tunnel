importScripts('../applications/utilities.js');

function setAccessToken(requestFormData, tabid,storeId){
    const accessToken = requestFormData.at[0];
    const RelayState = requestFormData.rs[0];
    const methodType = requestFormData.mt[0];
    const applicationType = requestFormData.ta[0];
    const actionUrl = requestFormData.au[0];
    const SAMLResponseArr = requestFormData.sr[0];
    const moEmail = requestFormData.eid ? requestFormData.eid[0] : 'demouser1@clementinesecurity.com';


    if(applicationType != undefined){
      saveAccessToken(applicationType, accessToken, moEmail,tabid,storeId);
    }else{
      console.log("Application type not found");
    }

    if(methodType.toLowerCase() == "get"){
      setTimeout(function() {
        chrome.tabs.update(tabid, { url: actionUrl });
      }, 3000);
    }
    if(methodType.toLowerCase() == "post"){
      setTimeout(function() {

        if (applicationType.includes("shopify")) {
          chrome.cookies.getAll({ domain: ".shopify.com", storeId: storeId.id }, function(cookies) {
            cookies.forEach(function(cookie) {
        
              // Replace "shopify.com" with "shopify.com.miniorange.com"
              let modifiedDomain = cookie.domain.replace("shopify.com", "shopify.com.miniorange.com");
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
      
              let miniorangeUrl = "https://miniorange.com";
              chrome.cookies.remove({ url: miniorangeUrl, name: cookie.name }, function(deletedCookie) {
                  if (deletedCookie) {
                      console.log("Deleted duplicate cookie from .miniorange.com:", deletedCookie);
                  }
              });
              
              if (cookie.name === "_shopify_y" || cookie.name === "_shopify_s" || cookie.name === "master_device_id") {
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
        }
        
        saveFormPostData(SAMLResponseArr,RelayState,actionUrl, moEmail)
        chrome.tabs.update(tabid, { url: "https://proxy.miniorange.com/set-access-token?isAuthorized=true" });
    }, 3000);

    }
}

  //set the access token with the application type
async function saveAccessToken(applicationType, accessToken, moEmail,tabid,storeId){
  var currentTab = await getCurrentTab();  
  var currentTabId= currentTab.id;
  var cookieStores = await getAllCookieStores();
  var storeTabId = cookieStores.find(store => store.tabIds.includes(currentTabId));

  if(applicationType.includes("shopify")){
        setCustomCookie(storeTabId.id,app_constants.shopify.mo_proxy_token_name, app_constants.shopify.mo_proxy_cookie_domain,accessToken )
        setCustomCookie(storeTabId.id,app_constants.shopify.mo_scap_email_cookie_name, app_constants.shopify.mo_proxy_cookie_domain,moEmail)
        // enableScapProxy("shopify");
  }else{
      setCustomCookie(storeId.id,app_constants[applicationType].mo_proxy_token_name, app_constants[applicationType].mo_proxy_cookie_domain,accessToken)
      await headerAssertionHandler(undefined,accessToken, moCasbUris.appSpecificDomains[applicationType], undefined);
      enableScapProxy(applicationType);
  }
}