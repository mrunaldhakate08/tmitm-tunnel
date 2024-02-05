//enable scap proxy
function enableScapProxy(){
    config = {
      mode: "pac_script",
      pacScript: {}
    };
    config.pacScript.data = FindProxyForURL.toString();
    chrome.proxy.settings.set(
      { value: config, scope: "regular" },
      function () { }
    );
  }
  //disble scap proxy
  function disableScapProxy(){
    config = {
      mode: "pac_script",
      pacScript: {}
    };
    config.pacScript.data = disableProxyScript.toString();
    chrome.proxy.settings.set(
      { value: config, scope: "regular" },
      function () { }
    );
  } 
  
  //get current tabID
  function getCurrentTabId() {
    return new Promise((resolve) => {
      chrome.tabs.query({ active: true, currentWindow: true }, function(tabs) {
        if (tabs.length > 0) {
          resolve(tabs[0].id);
        }
      });
    });
  }
  
  //get all cookie stores
  function getAllCookieStores() {
    return new Promise((resolve) => {
      chrome.cookies.getAllCookieStores(function(cstores) {
        resolve(cstores);
      });
    });
  }
  
  //get the sesssion status by reading cookies
  function getSessionStatus(store_id, domain_name){
    return new Promise((resolve) => {
      let identity_session_cookie=false;
      let sid_cookie=false;
      let is_loggedin= false;
      chrome.cookies.getAll({domain:domain_name, storeId :store_id},function(cookies) {
        for (var i = 0; i < cookies.length; i++) {
          
          if(cookies[i].name=="logged_in"){
            is_loggedin= true;
          }
          if(cookies[i].name=="_identity_session"){
            identity_session_cookie=true;
          }
          if(cookies[i].name=="koa.sid"){
            sid_cookie=true;
          }
        }
        resolve(is_loggedin && identity_session_cookie && sid_cookie);
      });
    });
  }

  //remove all cookies
  function removeAllCookies(store_id, domain_name){
    return new Promise((resolve)=>{
      chrome.cookies.getAll({domain:domain_name, storeId :store_id},function(cookies) {
        for (var i = 0; i < cookies.length; i++) {
          chrome.cookies.remove({ url: `http${cookies[i].secure ? 's' : ''}://${cookies[i].domain}${cookies[i].path}`, name: cookies[i].name }, function(){
            console.log("cookies cleared successfully");
          });
        }
        resolve();
      });
    })
  }
  
  //set session status in chrome local storage
  function setSessionStatInLocalStorage(sessionStat) {
    return new Promise((resolve) => {
      storage.set({
        "session_exists":sessionStat,
        }, function() {
        resolve();
      });
    });
  }
  

//reset access token  
function resetAccessToken(accessTokenType){
  storage.get(["moExtensionConfig"], async function (conf) {
    if(conf.moExtensionConfig.shopify_non_plus.sso.enable == true || conf.moExtensionConfig.shopify_non_plus.multi_staff.enable == true || conf.moExtensionConfig.shopify_non_plus.casb.enable == true){
      conf.moExtensionConfig.shopify_non_plus[accessTokenType] = "default";
      storage.set({ moExtensionConfig: conf.moExtensionConfig }, () => {
          console.log("Configuration Updated");
      });
      storage.set({"overrideLocalStorage":true});
    }
    else if(conf.moExtensionConfig.shopify_plus.enable == true){
      conf.moExtensionConfig.shopify_plus[accessTokenType] = "default";
      storage.set({ moExtensionConfig: conf.moExtensionConfig }, () => {
          console.log("Configuration Updated");
      });
      storage.set({"overrideLocalStorage":true});
    }
    
    
  })
}