const isMigrationRequired = true;
function handleShopifyNonPlusMigration(prevConfig, newConfig){
    if(prevConfig?.shopify_non_plus.sso?.enable != undefined)
        newConfig.shopify_non_plus.enable = prevConfig.shopify_non_plus.sso?.enable;
}