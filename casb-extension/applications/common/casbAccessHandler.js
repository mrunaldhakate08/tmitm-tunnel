
importScripts('../applications/utilities.js');

function setAccessToken(requestFormData, tabid,storeId){
    // Check if this is OAuth flow (new parameters)
    if (requestFormData.token_type && requestFormData.access_token) {
        handleOAuthToken(requestFormData, tabid, storeId);
        return;
    }
    
    // Legacy SAML flow
    const accessToken = requestFormData.at[0];
    const RelayState = requestFormData.rs[0];
    const methodType = requestFormData.mt[0];
    const applicationType = requestFormData.ta[0];
    const actionUrl = requestFormData.au[0];
    const SAMLResponseArr = requestFormData.sr[0];
    const moEmail = requestFormData.eid ? requestFormData.eid[0] : 'demouser1@clementinesecurity.com';


    if(applicationType != undefined){
      saveAccessToken(applicationType, accessToken, moEmail,tabid,storeId, actionUrl);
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
          setShopifyCookieWithOriginalDomain(storeId.id, ".shopify.com");
        }
        
        saveFormPostData(SAMLResponseArr,RelayState,actionUrl, moEmail)
        chrome.tabs.update(tabid, { url: "https://proxy.miniorange.com/set-access-token?isAuthorized=true" });
    }, 3000);

    }
}

  //set the access token with the application type
async function saveAccessToken(applicationType, accessToken, moEmail,tabid,storeId, actionUrl){
  var currentTab = await getCurrentTab();  
  var currentTabId= currentTab.id;
  var cookieStores = await getAllCookieStores();
  var storeTabId = cookieStores.find(store => store.tabIds.includes(currentTabId));

  if(applicationType.includes("shopify")){
        setCustomCookie(storeTabId.id,app_constants.shopify.mo_proxy_token_name, app_constants.shopify.mo_proxy_cookie_domain,accessToken )
        setCustomCookie(storeTabId.id,app_constants.shopify.mo_scap_email_cookie_name, app_constants.shopify.mo_proxy_cookie_domain,moEmail)
        // enableScapProxy("shopify");
  }
  else if(applicationType.includes("valgenesis")){
    //custom code for valgenesis application
    globalStorage.get(["moExtensionConfig"], async function (conf) {
      if(conf.moExtensionConfig?.valgenesis?.inline_casb?.enable === true){
        let valgenesisInlineDomains = "*"+new URL(actionUrl).hostname+"|"+new URL(actionUrl).hostname;
        let valgenisisdomain = new URL(actionUrl).hostname
        app_constants.valgenesis.inline_domains = valgenesisInlineDomains;
        setCustomCookie(storeId.id,app_constants.valgenesis.mo_proxy_token_name, valgenisisdomain,accessToken)
        
        moCasbUris = createGlobalCasbUris(conf.moExtensionConfig);
        setCasbUris(moCasbUris);
        
        await headerAssertionHandler(undefined, accessToken, undefined, false, 'valgenesis',[valgenisisdomain, "vgadoc.valgenesis.com"]); 
      }
       else if(conf.moExtensionConfig?.valgenesis?.enable){
          let valgenisisdomain = new URL(actionUrl).hostname
          let urlpattern= ["*://"+valgenisisdomain+"*", app_constants.valgenesis.custom_rules[valgenisisdomain]+"*"]
          if (!app_constants.valgenesis.mo_proxy_cookie_domain.includes(valgenisisdomain)){
            app_constants.valgenesis.mo_proxy_cookie_domain.push(valgenisisdomain);
          }
          setCustomCookie(storeId.id,app_constants.valgenesis.mo_proxy_token_name, valgenisisdomain ,accessToken)
          await headerAssertionHandler(undefined, accessToken, undefined, false, 'valgenesis',urlpattern);
        }
    })
  }
  else{
      setCustomCookie(storeId.id,app_constants[applicationType].mo_proxy_token_name, app_constants[applicationType].mo_proxy_cookie_domain,accessToken)
      await headerAssertionHandler(undefined,accessToken, undefined, false, applicationType);
      enableScapProxy(applicationType);
  }
}

// Handle OAuth token flow
function handleOAuthToken(requestFormData, tabid, storeId) {
    console.log('Processing OAuth token flow');
    
    try {
        // Extract OAuth parameters with validation
        const tokenType = requestFormData.token_type && requestFormData.token_type[0];
        const expiresIn = requestFormData.expires_in && requestFormData.expires_in[0];
        const scope = requestFormData.scope && requestFormData.scope[0];
        const state = requestFormData.state && requestFormData.state[0];
        const idToken = requestFormData.id_token && requestFormData.id_token[0];
        const accessToken = requestFormData.access_token && requestFormData.access_token[0];
        
        // Parse state to get redirect URL
        let redirectUrl = null;
        const stateObj = JSON.parse(decodeURIComponent(state));
        redirectUrl = decodeURIComponent(stateObj.r);
        
        if (!redirectUrl) {
            return;
        }
        
        console.log('OAuth redirect URL:', redirectUrl);
                
        // Build the redirect URL with OAuth parameters
        const redirectUrlWithParams = buildOAuthRedirectUrl(redirectUrl, {
            token_type: tokenType || 'Bearer',
            expires_in: expiresIn || '3600',
            scope: scope || 'openid profile email',
            state: state,
            id_token: idToken || '',
            access_token: accessToken
        });
        
        console.log('Final redirect URL:', redirectUrlWithParams);
        
        // Redirect to the target URL with OAuth parameters
        setTimeout(function() {
            chrome.tabs.update(tabid, { url: redirectUrlWithParams });
        }, 1000);
        
    } catch (error) {
        console.error('Error in OAuth token handling:', error);
    }
}

// Build redirect URL with OAuth parameters
function buildOAuthRedirectUrl(baseUrl, oauthParams) {
    try {
        const url = new URL(baseUrl);
        
        // Add OAuth parameters as query parameters
        Object.keys(oauthParams).forEach(key => {
            if (oauthParams[key] !== null && oauthParams[key] !== undefined) {
                url.searchParams.set(key, oauthParams[key]);
            }
        });
        
        return url.toString();
    } catch (error) {
        console.error('Error building OAuth redirect URL:', error);
        return baseUrl; // Return original URL if there's an error
    }
}
