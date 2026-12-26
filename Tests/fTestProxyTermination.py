import http.server, threading;

from mHTTPClient import cClientUsingProxyServer;
from mHTTPProtocol import cURL;

def fTestProxyTermination():
  class cHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1";
    def do_GET(oSelf):
      oSelf.send_response(200);
      oSelf.send_header("Content-Length", "0");
      oSelf.end_headers();

    def log_message(oSelf, sFormat, *txArguments):
      pass;

  oServer = http.server.ThreadingHTTPServer(("127.0.0.1", 0), cHandler);
  oServer.daemon_threads = True;
  oThread = threading.Thread(target = oServer.serve_forever);
  oThread.start();
  try:
    oProxyURL = cURL.foFromBytesString(b"http://127.0.0.1:%d/" % oServer.server_address[1]);
    oTargetURL = cURL.foFromBytesString(b"http://example.test/");
    for bConnect in (False, True):
      oClient = cClientUsingProxyServer(oProxyURL, o0zCertificateStore = None);
      aoTerminated = [];
      oClient.fAddCallback("terminated", lambda oSender: aoTerminated.append(oSender));
      try:
        if bConnect:
          assert oClient.fo0GetResponseForURL(oTargetURL).uStatusCode == 200;
        oClient.fTerminate();
        assert oClient.fbWait(5), "Proxy client did not terminate";
        assert aoTerminated == [oClient];
      finally:
        if not oClient.bTerminated:
          oClient.fStop();
          assert oClient.fbWait(5), "Proxy client did not stop during cleanup";
  finally:
    oServer.shutdown();
    oServer.server_close();
    oThread.join(5);
    assert not oThread.is_alive(), "HTTP test server did not stop";
