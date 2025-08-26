function saveFormPostData(samlResponse, relayState, actionUrl, userName) {
    let dataToSave = {
        formPostData: {
            SAMLResponse: samlResponse,
            RelayState: relayState,
            actionUrl: actionUrl,
            Username: userName
        }
    };

    globalStorage.set('formPostData', dataToSave.formPostData);
    console.log("Form post data saved successfully.");
}


function deleteFormPostData() {
    globalStorage.set('formPostData', undefined, function(){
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
      globalStorage.set('deviceMetadata', deviceMetadata, () => {
        
        //set mac address header rule for all mo-proxy domains
        headerAssertionHandler(undefined, "default", undefined, true);
      });
    })
}

async function setDlpProxyEndpoint(){
    fetch('https://endpointdefence.com/.well-known/dlp-configurations')
    .then(response => response.json())
    .then(data => {
      if (data && data.moDlpKey && "pKFYLhJrZyqCmM42Kv8P" === data.moDlpKey ){
        globalStorage.get(["dlpProxyEndpoint"], function (conf) {
          if(!conf.dlpProxyEndpoint){
            globalStorage.set("dlpProxyEndpoint", "PROXY localhost:11119", () => {
              enableScapProxy();
            });
            }
          })
        }
  })
      .catch(error => {
      console.log('Failed to fetch:', error);
      globalStorage.get(["dlpProxyEndpoint"], function (conf) {
        if(conf.dlpProxyEndpoint){
          globalStorage.remove("dlpProxyEndpoint", () => {
            enableScapProxy();
          });
        }
      })
    })
}

async function setAgentProxyEndpoint(){
  try {
    // Check if response is OK (status 200)
    const response = await fetch('http://localhost:8004/');
    if (response.ok) {
        globalStorage.get(["AgentProxyEndpoint"], function (conf) {
          if (!conf.AgentProxyEndpoint) {
            globalStorage.set("AgentProxyEndpoint", "PROXY localhost:6586", () => {
              enableScapProxy();
            });
          }
        });
      } else {
        globalStorage.get(["AgentProxyEndpoint"], function (conf) { 
          if (conf.AgentProxyEndpoint) {
            globalStorage.remove("AgentProxyEndpoint", () => {
              enableScapProxy();
            });
          }    
        });
      }
    } catch (error) {
      globalStorage.get(["AgentProxyEndpoint"], function (conf) { 
        if (conf.AgentProxyEndpoint) {
          globalStorage.remove("AgentProxyEndpoint", () => {
            enableScapProxy();
          });
        }    
      });
  }
}

function setSessionKeyInStorage(){
  globalStorage.get(["session_key"], function (conf) {
    if(conf.session_key == undefined){
      const sessionKey = crypto.randomUUID(); 
      globalStorage.set('session_key', sessionKey);
      
    }});
}

