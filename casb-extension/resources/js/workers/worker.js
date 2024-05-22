/**
 * Handle all the storage related operations here.
 * All the extension configurations will be set and updated into the storage here.
 */

var storage = chrome.storage.local;

//default extension config
extensionConfig = {
    shopify_plus: {
        enable: false,
    },
    shopify_non_plus: {
        casb: {
            enable: false,
        },
        sso: {
            enable: false,
        },
        multi_staff: {
            enable: false,
        },
        sso_url: ""
    },
    atlassian: {
        enable: false,
    },
    office365: {
        enable: false,
    },
    state: {
        selected_os: "default",
        organization_policy_config: {
            is_fetched: "default",
            domain: "default"
        },
        is_extension_enabled: false,
    }
}

var policy = {}

//fetch organization policies from the proxy server and update them into the moextension
function fetchOrganizationPolicy() {
    var domain = (document.getElementById('domain-input')).value;
    // storage.get("moExtensionConfig", async function (conf) {
    fetch('https://proxy.miniorange.com/fetch-policies', {
        method: "POST",
        headers: {
            "Content-Type": "application/json",
        },
        data: {
            "domain": domain,
        },
    })
        .then(response => response.json())
        .then(data => {
            policy = {}
            setPolicyData(data.data)
            storage.get("moExtensionConfig", function (conf) {
                for (const fetaures in policy) {
                    feature = fetaures.split('.');
                    if (feature.length > 1) {
                        conf.moExtensionConfig[feature[0]][feature[1]]['enable'] = policy[fetaures];
                    }
                    else {
                        conf.moExtensionConfig[feature[0]]['enable'] = policy[fetaures];
                    }
                }
                conf.moExtensionConfig.state.organization_policy_config.is_fetched = true;
                conf.moExtensionConfig.state.organization_policy_config.domain = "google.com";
                storage.set({ moExtensionConfig: conf.moExtensionConfig }, () => {
                    console.log('Updated extension config:', conf.moExtensionConfig);
                });
                // } 
            });
        })
        .catch(error => {
            console.log('Error fetching data:', error);
        });
}

//set the policies fetched from the proxy server into the moextension
function setPolicyData(data, parent = null) {
    for (const key in data) {
        if (data.hasOwnProperty(key)) {
            index = parent ? `${parent}.${key}` : key
            if (typeof data[key] === 'object' && data[key] !== null) {
                setPolicyData(data[key], key);
            } else {
                policy[index] = data[key]
            }
        }
    }
}

//set the application configuration policy into moextension
function configurePolicy(policies) {
    storage.get("moExtensionConfig", function (conf) {
        console.log("policies-",policies)
        Object.keys(policies).forEach(function (policykey) {
            console.log("policykey-",policykey)
            var attrs = policykey.split('.');
            if (attrs.length == 1 && !policykey.includes('sso_url')) {
                console.log("attrs[0] --> ",attrs[0])
                console.log("conf.moExtensionConfig --> ",conf.moExtensionConfig)
                console.log("conf.moExtensionConfig[attrs[0] --> ",conf.moExtensionConfig[attrs[0]])
                conf.moExtensionConfig[attrs[0]].enable = policies[policykey]
            }
            if (attrs.length == 2 && !policykey.includes('sso_url')) {
                conf.moExtensionConfig[attrs[0]][attrs[1]].enable = policies[policykey]
            }
            if (policykey.includes('sso_url')) {
                conf.moExtensionConfig[attrs[0]][attrs[1]] = policies[policykey];
            }
        })
        storage.set({ moExtensionConfig: conf.moExtensionConfig }, () => {
            console.log('Configuration saved...');
        });
    })
}


//set extension power state in moextension
function setIsEnabled(extensionstate) {

    storage.get("moExtensionConfig", async function (conf) {
        if (conf.moExtensionConfig) {
            conf.moExtensionConfig.state.is_extension_enabled = extensionstate;
            storage.set({ moExtensionConfig: conf.moExtensionConfig }, () => {
                console.log("Configuration Updated");
            });
            if (extensionstate == false) {
                chrome.runtime.sendMessage({ action: "disableProxy" }, function () {
                    console.log('Proxy disabled!')
                });
                chrome.runtime.sendMessage({ action: "resetMOAccessToken" }, function () {
                })
            }
        }
    });
}

//reset extension config into storage
function resetConfig() {
    storage.get("moExtensionConfig", async function (conf) {
        if (conf.moExtensionConfig) {
            conf.moExtensionConfig = extensionConfig;
            storage.set({ moExtensionConfig: conf.moExtensionConfig }, () => {
                console.log("Configuration Updated");
            });
        }
    });
}