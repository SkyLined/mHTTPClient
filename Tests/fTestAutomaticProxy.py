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
