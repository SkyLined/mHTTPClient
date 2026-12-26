import http.server, importlib, threading;
from unittest.mock import patch;

from mHTTPClient import cClientUsingAutomaticProxyServer;
from mHTTPProtocol import cURL;

def fTestAutomaticProxy():
  for sMethod in ("fStop", "fTerminate"):
    oClient = cClientUsingAutomaticProxyServer(o0zCertificateStore = None);
    aoTerminated = [];
    oClient.fAddCallback("terminated", lambda oSender: aoTerminated.append(oSender));
    getattr(oClient, sMethod)();
    assert oClient.fbWait(5);
    assert aoTerminated == [oClient];

  oAutomaticProxyModule = importlib.import_module("mHTTPClient.cClientUsingAutomaticProxyServer");
  oURL = cURL.foFromBytesString(b"http://user:pass@example.test/path");
  class cPointer:
    def __init__(oSelf, s0Value):
      oSelf.s0Value = s0Value;
    def fbIsNULLPointer(oSelf):
      return oSelf.s0Value is None;
    def fsGetString(oSelf):
      return oSelf.s0Value;

  class cProxyInfo:
    def foCreatePointer(oSelf):
      return oSelf;

  class cWinHTTP:
    def __init__(oSelf, s0Proxy):
      oSelf.s0Proxy = s0Proxy;
    def WinHttpGetProxyForUrl(oSelf, hInternet, sURL, oOptions, oInfo):
      assert sURL == "http://example.test/path";
      oInfo.dwAccessType = (
        oAutomaticProxyModule.WINHTTP_ACCESS_TYPE_NO_PROXY if oSelf.s0Proxy is None else
        oAutomaticProxyModule.WINHTTP_ACCESS_TYPE_NAMED_PROXY
      );
      oInfo.lpszProxy = cPointer(oSelf.s0Proxy);
      oInfo.lpszProxyBypass = cPointer(None);
      return True;

  oClient = cClientUsingAutomaticProxyServer(o0zCertificateStore = None);
  try:
    for (s0Proxy, s0ExpectedURL) in (
      (None, None),
      ("proxy.example:8080", "http://proxy.example:8080/"),
      ("http://proxy.example:8080", "http://proxy.example:8080/"),
      ("http=proxy.example:8080", "http://proxy.example:8080/"),
    ):
      with patch.object(oAutomaticProxyModule, "WINHTTP_PROXY_INFO", cProxyInfo), \
           patch.object(oAutomaticProxyModule, "LPCWSTR", lambda sValue: sValue), \
           patch.object(oAutomaticProxyModule, "oWinHTTPDLL", cWinHTTP(s0Proxy)):
        o0ProxyURL = oClient.fo0GetProxyServerURLForURL(oURL);
      s0ActualURL = o0ProxyURL.fsSerialize() if o0ProxyURL else None;
      assert s0ActualURL == s0ExpectedURL, (s0Proxy, s0ActualURL, s0ExpectedURL);
  finally:
    oClient.fStop();
    assert oClient.fbWait(5);

  asRequests = [];
  class cHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1";
    def do_GET(oSelf):
      asRequests.append(oSelf.path);
      sbBody = b"automatic proxy test";
      oSelf.send_response(200);
      oSelf.send_header("Content-Length", str(len(sbBody)));
      oSelf.end_headers();
      oSelf.wfile.write(sbBody);

    def log_message(oSelf, sFormat, *txArguments):
      pass;

  oServer = http.server.ThreadingHTTPServer(("127.0.0.1", 0), cHandler);
  oThread = threading.Thread(target = oServer.serve_forever);
  oThread.start();
  try:
    oURL = cURL.foFromBytesString(b"http://127.0.0.1:%d/test" % oServer.server_address[1]);
    oProxyURL = cURL.foFromBytesString(b"http://127.0.0.1:%d/" % oServer.server_address[1]);
    for (o0ProxyURL, sStopMethod) in (
      (None, "fStop"), (None, "fTerminate"), (oProxyURL, "fStop"), (oProxyURL, "fTerminate"),
    ):
      oClient = cClientUsingAutomaticProxyServer(o0zCertificateStore = None);
      aoChildClients = [];
      oTerminated = threading.Event();
      oClient.fAddCallback("terminated", lambda oSender: oTerminated.set());
      oClient.fAddCallback(
        "created client",
        lambda oSender, *, oClient, o0ProxyServerURL: aoChildClients.append(oClient),
      );
      try:
        with patch.object(oClient, "fo0GetProxyServerURLForURL", return_value = o0ProxyURL):
          oResponse = oClient.fo0GetResponseForURL(oURL);
        assert oResponse.uStatusCode == 200;
        assert oResponse.sbBody == b"automatic proxy test";
        sRequest = asRequests.pop(0);
        sExpectedRequest = "/test" if o0ProxyURL is None else oURL.fsSerialize();
        assert sRequest == sExpectedRequest, (sRequest, sExpectedRequest);
        assert len(aoChildClients) == 1;
        if o0ProxyURL is not None:
          oChild = aoChildClients[0];
          atEvents = [];
          for sEventName in (
            "proxy host invalid", "resolving proxy hostname", "resolving proxy hostname failed",
            "resolved proxy hostname to ip address",
            "creating connection to proxy failed", "creating connection to server through proxy failed",
            "securing connection to proxy", "securing connection to server through proxy",
            "terminated connection to server through proxy", "received out-of-band data from proxy",
          ):
            oClient.fAddCallback(
              sEventName,
              lambda oSender, *, sName = sEventName, **dxArguments: atEvents.append((sName, dxArguments)),
            );
          oException = ValueError("test error");
          atSourceEvents = [
            ("proxy host invalid", "proxy host invalid", {"sbHost": b"127.0.0.1", "oException": oException}),
            ("resolving proxy hostname to ip address", "resolving proxy hostname", {"sbHostname": b"localhost"}),
            ("resolving proxy hostname to ip address failed", "resolving proxy hostname failed", {"sbHostname": b"localhost", "oException": oException}),
            ("resolved proxy hostname to ip address", "resolved proxy hostname to ip address", {"sbHostname": b"localhost", "sbIPAddress": b"127.0.0.1", "sCanonicalName": "localhost"}),
            ("creating connection to proxy failed", "creating connection to proxy failed", {"sbHost": b"127.0.0.1", "sbIPAddress": b"127.0.0.1", "uPortNumber": 80, "oException": oException}),
            ("creating connection to server through proxy failed", "creating connection to server through proxy failed", {"oProxyServerURL": oProxyURL, "oConnection": object(), "sbServerHost": b"localhost", "uServerPortNumber": 443, "uStatusCode": 403}),
            ("securing connection to proxy", "securing connection to proxy", {"sbHost": b"127.0.0.1", "sbIPAddress": b"127.0.0.1", "uPortNumber": 443, "oConnection": object(), "oSSLContext": object()}),
            ("securing connection to server through proxy", "securing connection to server through proxy", {"oProxyServerURL": oProxyURL, "oConnection": object(), "sbServerHost": b"localhost", "uServerPortNumber": 443, "oSSLContext": object()}),
            ("terminated connection to server through proxy", "terminated connection to server through proxy", {"oProxyServerURL": oProxyURL, "oConnection": object(), "sbServerHost": b"localhost", "uServerPortNumber": 443}),
            ("received out-of-band data from proxy", "received out-of-band data from proxy", {"oConnection": object(), "sbOutOfBandData": b"x"}),
          ];
          for (sSourceEvent, sTargetEvent, dxArguments) in atSourceEvents:
            oChild.fFireCallbacks(sSourceEvent, **dxArguments);
            (sActualEvent, dxActualArguments) = atEvents.pop(0);
            assert sActualEvent == sTargetEvent;
            assert dxActualArguments == dict(dxArguments, oClient = oChild, oProxyServerURL = oProxyURL);
      finally:
        getattr(oClient, sStopMethod)();
        assert oClient.fbWait(5), "Automatic client did not stop";
        assert oTerminated.wait(5), "Automatic client did not report termination";
  finally:
    oServer.shutdown();
    oServer.server_close();
    oThread.join(5);
    assert not oThread.is_alive(), "HTTP test server did not stop";
