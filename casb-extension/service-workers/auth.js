function getkey(key) {
    return key;
}

function getAuth(){
    const _s = new Error().stack;
    if (_s.includes(r13('onpxtebhaq.wf'))){
        var ob = c(b13("LKI0nRAlMJEyoaEcLJkm"),b13("D2Ivn2kDMKWkpzSaqz55Mt=="),b13("qKAypz5uoJH"),b13("JxWQMJWeoN=="),b13("pTSmp3qipzD"),b13("qxgVpJ1LJHx="));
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
            [u]: _u(["EXrylfLmGMaK","CZRvdbJzMBfb","nqzva","hzbenyhqMmCo","YSCZYWuYyeld","AWmuGjdBnsKd"]),
            [p]: _p(["AWmuGjdBnsKd","dLwjFkDRTCgG","EJhvyxSKGvwI","hGxRzrGVEPnQ","GCvtquklhIsj","swvEIZIlXbti","dIYZiVlrsyup"])
        }
    };
}


function _es(o,a) {
    return atob(o);
}

function _u(k) {
    var ces = k.includes("AWmuGjdBnsKId") ? k[0] : k[2] 
    return r13(ces);
}

function _p(l) {

    var aes = l.includes("dIYZiVlrsyup") ? l[1] : l[2]
    return r13(aes);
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
