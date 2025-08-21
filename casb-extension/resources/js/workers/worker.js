/**
 * Handle all the storage related operations here.
 * All the extension configurations will be set and updated into the storage here.
 */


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
            globalStorage.get(['moExtensionConfig'], function (conf) {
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
                globalStorage.set('moExtensionConfig', conf.moExtensionConfig, () => {
                    console.log('Updated extension config:', conf.moExtensionConfig);
                });
            });
            // } 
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
    globalStorage.get(['moExtensionConfig'], function (conf) {
        Object.keys(policies).forEach(function (policykey) {
            var attrs = policykey.split('.');
            if (attrs.length == 1 && !policykey.includes('sso_url')) {
                conf.moExtensionConfig[attrs[0]].enable = policies[policykey]
            }
            if (attrs.length == 2 && !policykey.includes('sso_url')) {
                conf.moExtensionConfig[attrs[0]][attrs[1]].enable = policies[policykey]
            }
            if (policykey.includes('sso_url')) {
                conf.moExtensionConfig[attrs[0]][attrs[1]] = policies[policykey];
            }
        })
        globalStorage.set('moExtensionConfig', conf.moExtensionConfig, () => {
            console.log('Configuration saved...');
        });
    })
}


//set extension power state in moextension
function setIsEnabled(extensionstate) {
    globalStorage.get(['moExtensionConfig'], function (conf) {
        if (conf.moExtensionConfig) {
            conf.moExtensionConfig.state.is_extension_enabled = extensionstate;
            globalStorage.set('moExtensionConfig', conf.moExtensionConfig, () => {
                console.log("Configuration Updated");
            });
            if (extensionstate == false) {
                chrome.runtime.sendMessage({ action: "disableProxy" }, function () {
                    console.log('Proxy disabled!')
                });
                chrome.runtime.sendMessage({ action: "resetMOAccessToken" }, function () {
                })
                // Reset proxy wildcard domains when power is turned off
                globalStorage.remove("appWildcardDomains", function () {
                    console.log("Proxy domains cleared");
                });
            } else {
                chrome.runtime.sendMessage({ action: "setDeviceMetadata" }, function () {
                    console.log('Device metadata set!')
                });
                chrome.runtime.sendMessage({ action: "resetMOAccessToken" }, function () {
                })
            }
        }
    });
}

//reset extension config into storage
function resetConfig() {
    globalStorage.get(['moExtensionConfig'], function (conf) {
        if (conf.moExtensionConfig) {
            const config = conf.moExtensionConfig;
            for (const key in config) {
                if (typeof config[key] === "object") {
                    if ('enable' in config[key]) {
                        config[key].enable = false;
                    }

                    if (key === 'shopify_non_plus' && config[key].casb) {
                        config[key].enable = false;
                        config[key].casb.enable = false;
                        config[key].sso_url = "";
                    }
                }
            }

            config.state = { is_extension_enabled: false };
            config.state.selected_os = 'default';

            console.log('Reset config to:', config);

            globalStorage.set('moExtensionConfig', config, () => {
                console.log("Configuration reset complete.");

                globalStorage.remove("appWildcardDomains", function () {
                    console.log("Wildcard domains cleared during reset");
                });
            });
        }
    });
}
