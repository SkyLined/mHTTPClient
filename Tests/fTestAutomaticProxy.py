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
