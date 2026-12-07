// SPDX-FileCopyrightText: 2026 Muhammad H. Ali
// SPDX-License-Identifier: MIT
// Candidate format CTP1. Locally provisioned policy never originates in TLS records.
// One subjectPublicKey BIT STRING identity covers cross-signed certificates with the same key.
void registrySkip(view<X509Reader> cursor,view<Vector<uint8>> der,int32 tag) { X509Field skipped=cursor.field(der,tag); }
string registryPublicKeyId(view<Vector<uint8>> der,view<X509Field> cert) {
    X509Reader outer=new X509Reader(cert.body,cert.end); X509Field tbs=outer.field(der,48);
    X509Reader fields=new X509Reader(tbs.body,tbs.end);
    if (der[fields.position]==160) { registrySkip(fields,der,160); }
    registrySkip(fields,der,2);registrySkip(fields,der,48);registrySkip(fields,der,48);registrySkip(fields,der,48);registrySkip(fields,der,48);
    X509Field spki=fields.field(der,48);X509Reader key=new X509Reader(spki.body,spki.end);
    registrySkip(key,der,48);X509Field bits=key.field(der,3);key.done();
    x509Require(bits.end>bits.body+1 && der[bits.body]==0,"unrecognized public key encoding in trust policy");
    Sha256 digest=new Sha256();digest.update(der,bits.body+1,bits.end-bits.body-1);
    return digest.finishHex();
}
int64 registryIssuance(view<Vector<uint8>> der) {
    X509Reader top=new X509Reader(0,der.size());X509Field cert=top.field(der,48);top.done();
    X509Reader outer=new X509Reader(cert.body,cert.end);X509Field tbs=outer.field(der,48);
    X509Reader fields=new X509Reader(tbs.body,tbs.end);
    if (der[fields.position]==160) {registrySkip(fields,der,160);}
    registrySkip(fields,der,2);registrySkip(fields,der,48);registrySkip(fields,der,48);X509Field dates=fields.field(der,48);
    X509Reader validity=new X509Reader(dates.body,dates.end);X509Field start=validity.field(der,-1);
    return x509Date(der,start);
}
bool registryKeyAllowed(view<Vector<string>> keys,view<Vector<int64>> dates,string key,int64 issuance) {
    int32 i=0;while(i<keys.size()){if(keys[i]==key){return dates[i]>0 && issuance<=dates[i];}i=i+1;}return true;
}
Vector<uint8> registryFilter(view<Vector<uint8>> der,int32 start,view<Vector<string>> keys,view<Vector<int64>> dates,int64 issuance) {
    Vector<uint8> kept=new Vector<uint8>(); X509Reader seq=new X509Reader(start,der.size());int32 count=0;
    while (seq.position<seq.end) {
        X509Field candidate=seq.field(der,48);
        count=count+1;x509Require(count<=512 && candidate.end-candidate.start<=65536,"trust certificate limit");
        string key=registryPublicKeyId(der,candidate);
        if(registryKeyAllowed(keys,dates,key,issuance)){tlsAppend(kept,der,candidate.start,candidate.end-candidate.start);}
    }
    return kept;
}
X509ServerKey registryAuthenticateFiltered(view<Vector<uint8>> leaf,view<Vector<uint8>> issuers,view<Vector<uint8>> config,string host,string utc,view<Vector<uint8>> crls,string requiredPolicy) {
    x509Require(config.size()>=6 && config[0]==67 && config[1]==84 && config[2]==80 && config[3]==49,"unsupported local trust policy");
    int32 n=cast<int32>(config[4])*256+cast<int32>(config[5]);
    x509Require(n<=512 && 6+79*n<config.size(),"malformed local trust policy");
    Vector<string> keys=new Vector<string>();Vector<int64> dates=new Vector<int64>();int32 at=6;int32 i=0;
    while(i<n) {
        Vector<uint8> keyText=new Vector<uint8>();int32 j=0;
        while(j<64) {uint8 c=config[at+j];x509Require((c>=48 && c<=57) || (c>=97 && c<=102),"invalid trust key fingerprint");keyText.push(c);j=j+1;}
        string key=string_from_bytes(keyText);int32 z=0;while(z<keys.size()){x509Require(keys[z]!=key,"duplicate key in local trust policy");z=z+1;}
        at=at+64;Vector<uint8> timeText=new Vector<uint8>();j=0;bool blocked=true;
        while(j<15){uint8 c=config[at+j];timeText.push(c);if(c!=45){blocked=false;}j=j+1;}
        int64 cutoff=0;if(!blocked){cutoff=x509Time(string_from_bytes(timeText));}keys.push(key);dates.push(cutoff);
        at=at+15;i=i+1;
    }
    int64 issuance=registryIssuance(leaf);
    X509Reader one=new X509Reader(0,leaf.size());X509Field presented=one.field(leaf,48);one.done();
    x509Require(registryKeyAllowed(keys,dates,registryPublicKeyId(leaf,presented),issuance),"server key excluded by local trust policy");
    Vector<uint8> roots=registryFilter(config,at,keys,dates,issuance);
    x509Require(roots.size()>0,"all configured anchors excluded by local trust policy");
    Vector<uint8> chain=registryFilter(issuers,0,keys,dates,issuance);
    if(requiredPolicy!=""){return x509AuthenticateServerPolicy(leaf,chain,roots,host,utc,crls,requiredPolicy);}
    if(crls.size()>0){return x509AuthenticateServerWithCrls(leaf,chain,roots,host,utc,crls);}
    return x509AuthenticateServer(leaf,chain,roots,host,utc);
}

// CTP2 wraps a complete CTP1 snapshot with administrator-provided constraints.
// Both key exclusions and additional path checks apply to the same handshake.
X509ServerKey registryAuthenticate(view<Vector<uint8>> leaf,view<Vector<uint8>> issuers,view<Vector<uint8>> config,string host,string utc) {
    if(config.size()>0 && config[0]==48){return x509AuthenticateServer(leaf,issuers,config,host,utc);}
    Vector<uint8> crls=new Vector<uint8>();
    if(config.size()>=8 && config[0]==67 && config[1]==84 && config[2]==80 && config[3]==50) {
        int32 policyBytes=cast<int32>(config[4]);
        int32 crlBytes=cast<int32>(config[5])*65536+cast<int32>(config[6])*256+cast<int32>(config[7]);
        int32 start=8+policyBytes+crlBytes;
        x509Require(start<config.size() && (policyBytes>0 || crlBytes>0),"invalid extended trust policy length");
        Vector<uint8> ascii=new Vector<uint8>();tlsAppend(ascii,config,8,policyBytes);
        tlsAppend(crls,config,8+policyBytes,crlBytes);
        Vector<uint8> base=new Vector<uint8>();tlsAppend(base,config,start,config.size()-start);
        return registryAuthenticateFiltered(leaf,issuers,base,host,utc,crls,string_from_bytes(ascii));
    }
    return registryAuthenticateFiltered(leaf,issuers,config,host,utc,crls,"");
}
