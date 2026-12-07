// SPDX-FileCopyrightText: 2026 Muhammad H. Ali
// SPDX-License-Identifier: MIT
    // TLS-only raw socket IPC. The operating-system process owns one TCP fd.
    void connectedBroker() {
        if (this.mode!=0 || this.files.size()!=2) { raise TlsClientError.Transport("invalid connected broker streams"); }
        this.mode=3;
    }
    private void brokerWord(view<Vector<uint8>> bytes,int32 n) {
        int32 i=0;while (i<4) { bytes.push(cast<uint8>(n%256));n=n/256;i=i+1; }
    }
    private int32 wireCall(int32 op,view<Vector<uint8>> data,int32 at,int32 n) {
        view<Vector<FileStream>> streams=this.files;view<FileStream> tx=streams[0];view<FileStream> rx=streams[1];
        int32 count=n;if (count>16640) { count=16640; }
        Vector<uint8> header=new Vector<uint8>();this.brokerWord(header,op);this.brokerWord(header,0);this.brokerWord(header,0);
        if (op==27) { this.brokerWord(header,4);this.brokerWord(header,count); }
        else { this.brokerWord(header,count); }
        if (tx.write(header,0,header.size())!=header.size()) { raise TlsClientError.Transport("socket broker disconnected"); }
        if ((op==26 || op==29) && tx.write(data,at,count)!=count) { raise TlsClientError.Transport("socket broker write failed"); }
        tx.flush();
        if (rx.read(header,0,8)!=8) { raise TlsClientError.Transport("socket broker reply truncated"); }
        if (header[0]!=0 || header[1]!=0 || header[2]!=0 || header[3]!=0 || header[6]!=0 || header[7]!=0) {
            raise TlsClientError.Transport("socket broker transport error");
        }
        int32 len=cast<int32>(header[4])+256*cast<int32>(header[5]);
        if (op==27) {
            if (len>count || rx.read(data,at,len)!=len) { raise TlsClientError.Transport("unexpected socket broker length"); }
            return len;
        }
        if (len!=0) { raise TlsClientError.Transport("unexpected socket broker output"); }
        return count;
    }
