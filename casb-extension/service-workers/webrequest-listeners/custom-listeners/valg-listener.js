var moCasbUris;

// Initialize moCasbUris from storage
function initializeCasbUris() {
    return new Promise((resolve) => {
        globalStorage.get(["moExtensionConfig"], async function (conf) {
            moCasbUris = createGlobalCasbUris(conf.moExtensionConfig);
            setCasbUris(moCasbUris);
            resolve();
        });
    });
}

// Initialize and then set up the declarative rules
initializeCasbUris().then(() => {
    // Remove any existing rules first
    chrome.declarativeNetRequest.getDynamicRules().then((rules) => {
        const ruleIds = rules.map(rule => rule.id);
        if (ruleIds.length > 0) {
            chrome.declarativeNetRequest.updateDynamicRules({
                removeRuleIds: ruleIds
            });
        }
    });

    // Add new rule for valgenesis
    chrome.declarativeNetRequest.updateDynamicRules({
        addRules: [{
            id: 7529854,
            priority: 1,
            action: {
                type: "modifyHeaders",
                responseHeaders: [{
                    header: "Access-Control-Allow-Origin",
                    operation: "set",
                    value: "*"
                }]
            },
            condition: {
                urlFilter: "valgenesis.net",
                resourceTypes: ["main_frame", "sub_frame", "xmlhttprequest", "script", "stylesheet"]
            }
        }]
    }).then(() => {
        console.log("Declarative net request rule added successfully");
    }).catch((error) => {
        console.error("Error adding declarative net request rule:", error);
    });
});