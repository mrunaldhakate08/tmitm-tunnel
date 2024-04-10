importScripts('../applications/utilities.js');

function setAccessToken(requestFormData, tabid){
    const accessToken = requestFormData.at[0];
    const RelayState = requestFormData.rs[0];
    const methodType = requestFormData.mt[0];
    const applicationType = requestFormData.ta[0];
    const actionUrl = requestFormData.au[0];
    const SAMLResponseArr = requestFormData.sr[0];
    const moEmail = requestFormData.email ? requestFormData.email[0] : 'demouser1@clementinesecurity.com';


    if(applicationType != undefined){
      saveAccessToken(applicationType, accessToken, moEmail,tabid);
    }else{
      console.log("Application type not found");
    }

    if(methodType.toLowerCase() == "get"){
      setTimeout(function() {
        chrome.tabs.update(tabid, { url: actionUrl });
      }, 5000);
    }
    if(methodType.toLowerCase() == "post"){
      setTimeout(function() {
        saveFormPostData(SAMLResponseArr,RelayState,actionUrl)
        chrome.tabs.update(tabid, { url: "https://proxy.miniorange.com/set-access-token?isAuthorized=true" });
    }, 5000);

    }
}

  //set the access token with the application type
async function saveAccessToken(applicationType, accessToken, moEmail,tabid){
  // isIncognitoWindow = checkWindow();
  // chrome.windows.getCurrent({ populate: true }, function (currentWindow) {
  //   storage.get("moExtensionConfig", function(config){
  //     if(currentWindow.incognito == true){
  //       config.moExtensionConfig[applicationType].private_window_access_token = accessToken;  
  //     }
  //     else{
  //       config.moExtensionConfig[applicationType].access_token = accessToken;
  //     }
  //     storage.set({ moExtensionConfig: config.moExtensionConfig }, () => {
  //     });
  //     storage.set({"overrideLocalStorage":false});
  //   })
  // });
  // set moproxy shopify cookie with acccess token from form posts 
  var currentTab = await getCurrentTab();  
  var currentTabId= currentTab.id;
  var cookieStores = await getAllCookieStores();
  var storeTabId = cookieStores.find(store => store.tabIds.includes(currentTabId));

  if(applicationType.includes("shopify")){
    console.log("Application type is shopify=> setting token cookie for shopify", applicationType);
        setCustomCookie(storeTabId.id,app_constants.shopify.mo_proxy_token_name, app_constants.shopify.mo_proxy_cookie_domain,accessToken )
        setCustomCookie(storeTabId.id,app_constants.shopify.mo_scap_email_cookie_name, app_constants.shopify.mo_proxy_cookie_domain,moEmail)
  }
  if(applicationType.includes("atlassian")){
    console.log("Application type is shopify=> setting token cookie for shopify", applicationType);
        setCustomCookie(storeTabId.id,app_constants.atlassian.mo_proxy_token_name, app_constants.atlassian.mo_proxy_cookie_domain,accessToken)
  }
  
}