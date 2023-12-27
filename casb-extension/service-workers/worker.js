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
  
  
  function getCurrentTabId() {
    return new Promise((resolve) => {
      chrome.tabs.query({ active: true, currentWindow: true }, function(tabs) {
        if (tabs.length > 0) {
          resolve(tabs[0].id);
        }
      });
    });
  }
  
  
  function getAllCookieStores() {
    return new Promise((resolve) => {
      chrome.cookies.getAllCookieStores(function(cstores) {
        resolve(cstores);
      });
    });
  }
  
  function getSessionStatus(store_id){
    return new Promise((resolve) => {
      let identity_session_cookie=false;
      let sid_cookie=false;
      let is_loggedin= false;
      chrome.cookies.getAll({domain:"shopify.com", storeId :store_id},function(cookies) {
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
  
  function removeAllCookies(store_id){
    return new Promise((resolve)=>{
      chrome.cookies.getAll({domain:"shopify.com", storeId :store_id},function(cookies) {
        for (var i = 0; i < cookies.length; i++) {
          console.log("cookies name: ", cookies[i].name)
          chrome.cookies.remove({ url: `http${cookies[i].secure ? 's' : ''}://${cookies[i].domain}${cookies[i].path}`, name: cookies[i].name }, function(){
            console.log("cookies cleared successfully");
          });
        }
        resolve();
      });
    })
  }
  
  function setSessionStatInLocalStorage(sessionStat) {
    return new Promise((resolve) => {
      storage.set({
        "session_exists":sessionStat,
        }, function() {
        resolve();
      });
    });
  }
  
  