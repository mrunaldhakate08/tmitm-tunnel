function saveFormPostData(samlResponse, relayState, actionUrl, userName) {
    let dataToSave = {
        formPostData: {
            SAMLResponse: samlResponse,
            RelayState: relayState,
            actionUrl: actionUrl,
            Username: userName
        }
    };

    chrome.storage.local.set(dataToSave, function() {
        console.log("Form post data saved successfully.");
    });
}


function deleteFormPostData() {
    chrome.storage.local.remove('formPostData', function() {
        console.log("Form post data deleted successfully.");
    });
}

function checkWindow(){
    return new Promise((resolve) => {
        chrome.windows.getCurrent({ populate: true }, function (currentWindow) {
            resolve(currentWindow.incognito)
        });
    });
}

function generateRandomString(length){
    const characters = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()abcdefghijklmnopqrstuvwxyz';
    let randomString = '';
    for (let i = 0; i < length; i++) {
      const randomIndex = Math.floor(Math.random() * characters.length);
      randomString += characters.charAt(randomIndex);
    }
    return randomString;
  
}

function isAppEnabled(config) {
    const stack = [config];
    while (stack.length > 0) {
      const current = stack.pop();
  
      if (typeof current === 'object' && current !== null) {
        if ('enable' in current) {
          if (current.enable === true) {
            return true;
          }
        }
        for (let key in current) {
          stack.push(current[key]);
        }
      }
    }
  
    return false;
  }


  function setDeviceMacAddress(){
    console.log("Setting Device Mac Address into storage")
    fetch('http://localhost:8438/device/get-mac')
    .then(response => response.json())
    .catch(error => {
      console.log('Failed to fetch:', error);
      return 'Not available';
    })
    .then(data => {
      const macAddress = data.macAddress || 'Not available';
      const osType = data.osType || 'Not available';
      const deviceMetadata = {
        "macAddress": macAddress,
        "osType": osType
      } 
      storage.set({ 'deviceMetadata': deviceMetadata}, () => {
        
        //set mac address header rule for all mo-proxy domains
        headerAssertionHandler(undefined, "default", app_constants.mo_proxy_base_domain_regex, undefined);
      });
    })
}

async function setDlpProxyEndpoint(){
    fetch('https://endpointdefence.com/.well-known/dlp-configurations')
    .then(response => response.json())
    .then(data => {
      if (data && data.moDlpKey && "pKFYLhJrZyqCmM42Kv8P" === data.moDlpKey ){
        storage.get("dlpProxyEndpoint", function (conf) {
          if(!conf.dlpProxyEndpoint){
            storage.set({ "dlpProxyEndpoint": "PROXY localhost:11119" }, () => {
              enableScapProxy();
            });
            }
          })
        }
  })
  .catch(error => {
    console.log('Failed to fetch:', error);
    storage.get("dlpProxyEndpoint", function (conf) {
      if(conf.dlpProxyEndpoint){
        storage.remove( "dlpProxyEndpoint");
        enableScapProxy();
        }
      })
  })
}

function setSessionKeyInStorage(){
  storage.get("session_key", async function (conf) {
    if(conf.session_key== undefined){
      const sessionKey = crypto.randomUUID(); 
      storage.set({ session_key: sessionKey });
      
    }})
}

