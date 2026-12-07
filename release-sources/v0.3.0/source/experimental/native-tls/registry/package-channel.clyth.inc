// SPDX-FileCopyrightText: 2026 Muhammad H. Ali
// SPDX-License-Identifier: MIT
import tlsclient

// The native TLS owner lives for exactly one HTTP origin in the redirect loop.
struct NativeRegistryChannel {
    private TlsClientChannel channel;
    constructor(TlsClientChannel channel) { this.channel=channel.transfer(); }
    void write(string content) {
        int32 offset=0;
        while(offset<cast<int32>(content.length)) {
            int32 n=cast<int32>(content.length)-offset;if(n>16384){n=16384;}
            SecretBytes piece=new SecretBytes(n);int32 i=0;
            while(i<n){piece.set(i,cast<uint8>(content[offset+i]));i=i+1;}
            this.channel.write(piece);offset=offset+n;
        }
    }
    string read() {
        while (!this.channel.peerClosed()) {
            SecretBytes incoming=this.channel.read();
            if(incoming.size()>0) {
                Vector<uint8> bytes=new Vector<uint8>();int32 i=0;
                while(i<incoming.size()){bytes.push(incoming.get(i));i=i+1;}
                return string_from_bytes(bytes);
            }
        }
        return "";
    }
    void close() { this.channel.closeWrite();this.channel.abort(); }
    void abort() { this.channel.abort(); }
}
NativeRegistryChannel pkgAuthenticate(view<PkgOS> os,string host,string port) {
    string config=os.call(25,host,port,"");
    try {
        if (config.length<16) {raise PackageError("missing native TLS trust configuration");}
        string utc=config.slice(0,15);
        Vector<uint8> roots=string_to_bytes(config.slice(15,cast<int32>(config.length)-15));
        Vector<FileStream> streams=new Vector<FileStream>();
        streams.push(new FileStream("/proc/self/fd/3","wb"));
        streams.push(new FileStream("/proc/self/fd/4","rb"));
        TlsTransport transport=new TlsTransport(new TcpSocket(),streams.transfer());transport.connectedBroker();
        TlsClientEpochs epochs=tlsNegotiateProtocol(transport,roots,host,utc,"http/1.1");
        TlsClientChannel channel=new TlsClientChannel(transport.transfer(),epochs.transfer());
        return new NativeRegistryChannel(channel.transfer());
    } catch (Exception issue) {
        os.call(28,"","","");
        raise PackageError("native registry TLS: "+issue.message);
    }
}
