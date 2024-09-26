function getkey(key) {
    return key;
}

function getAuth(){
    const _s = new Error().stack;
    if (_s.includes(r13('onpxtebhaq.wf'))){
        var ob = c("YXV0aENyZWRlbnRpYWxz","Q2Via2xQZXJxcmFndm55Zg==","dXNlcm5hbWU","WkJDZWJrbA==","cGFzc3dvcmQ","dktIcW1YWUk=");
        return ob;
    }
    else {return c("Q2Via2xQZXJxcmFndm55Zg","csJKne2MMHYN","WkJDZWJrbA==","KAldyn1mcoqp","UGVycXJhZ3ZueWY=","QuaPEmXHY")};
}

function c(_a, _b,_c,_d,_e,_f){
    var ack = getkey(_es(_a,_b));
    var u = getkey(_es(_c,_d));
    var p = getkey(_es(_e,_f));
    return {
        [ack]: {
            [u]: _u(),
            [p]: _p()
        }
    };
}


function _es(o,a) {
    return atob(o);
}

function _u() {
    return r13('nqzva');
}

function _p() {
    return r13('dLwjFkDRTCgG');
}


function r13(str) {
    return str.replace(/[a-zA-Z]/g, function(c) {
        return String.fromCharCode(c.charCodeAt(0) + (c.toLowerCase() < 'n' ? 13 : -13));
    });
}

function b13(str){
    return str.replace(/[a-zA-Z]/g, function(c) {
        return String.fromCharCode(c.charCodeAt(0) + (c.toLowerCase() >= 'n' ? -13 : 13));
    });
}
