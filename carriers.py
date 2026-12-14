import http.client
import socket
import ssl
import struct
from http.server import BaseHTTPRequestHandler, HTTPServer
from crypto_helper import ensure_self_signed_cert


def _recv_exact(sock, size): # Soketten tam olarak istenen sayıda byte okuruz.
    buf = b"" # Boş bir bayt tamponu oluştururuz.
    while len(buf) < size: # İstenen boyuta ulaşana kadar okumayı sürdürürüz.
        parca = sock.recv(size - len(buf)) # Kalan miktar kadar veri isteriz.
        if not parca:  # Boş veri gelirse bağlantının kapandığını anlarız.
            return None
        buf += parca # Gelen parçayı tampona ekleriz.
    return buf


def send_tcp_frame(sock, data): # Veriyi uzunluk bilgisiyle birlikte göndeririz.
    sock.sendall(struct.pack("!I", len(data)) + data)  # Başa uzunluk  ekleyip tamamını göndeririz


def recv_tcp_frame(sock): # Uzunluk bilgisiyle gelen veriyi alırız.
    uzunluk_raw = _recv_exact(sock, 4)  # Önce 4 bytelık uzunluk alanını okuruz.
    if not uzunluk_raw: # Okuyamazsak bağlantının kapandığını anlarız
        return None
    uzunluk = struct.unpack("!I", uzunluk_raw)[0]  # 4 byte işaretsiz tam sayıya çeviririz.
    return _recv_exact(sock, uzunluk)

class TCPClientCarrier:  # TCP istemci işlemlerini bu sınıfta toplarız.
    def __init__(self, host, port):  # Nesne oluşurken bağlantıyı kurarız.
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM) # IPv4 TCP soketi oluştururuz.
        self.sock.connect((host, port))  # Sunucuya bağlanırız.

    def exchange(self, outgoing_bytes):  # Veri gönderip yanıt alırız.
        send_tcp_frame(self.sock, outgoing_bytes) # Veriyi çerçeve halinde gönderriz.
        return recv_tcp_frame(self.sock)  # Sunucunun yanıtını alıp döndürürüz.

    def close(self): # Bağlantıyı bu metotla sonlandırırız.
        self.sock.close()


class HTTPSClientCarrier: # HTTPS istemci işlemlerini bu sınıfta toplarız.
    def __init__(self, host, port):  # Bağlantı bilgilerini hazırlarız.
        self.host = host
        self.port = port
        
        self.ssl_ctx = ssl._create_unverified_context() # Sertifikayı doğrulamayan bir TLS bağlamı oluştururuz

    def exchange(self, outgoing_bytes): # Veri gönderip yanıt alırız.
        conn = http.client.HTTPSConnection(self.host, self.port, context=self.ssl_ctx) # HTTPS bağlantı nesnesi oluştururuz.
        headers = {"Content-Type": "application/octet-stream"} # İçeriğin ikili veri olduğunu belirtiriz.
        conn.request("POST", "/exchange", body=outgoing_bytes, headers=headers) # Veriyi POST isteğiyle göndeririz.
        resp = conn.getresponse()
        body = resp.read()
        conn.close()
        return body

    def close(self):  # TCP sınıfıyla aynı arayüzü sağlarız.
        pass


def run_tcp_server(host, port, handle_payload): # TCP sunucusunu bu fonksiyonla çalıştırırız.
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM) #TCP soketi oluştururuz.
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)  # Adresi hemen yeniden kullanabilmeyi sağlarız.
    srv.bind((host, port)) # Soketi adrese ve porta bağlarız
    srv.listen(1)  # Bağlantıları dinlemeye başlarız.
    print(f"[TCP] Sunucu dinliyor -> {host}:{port}")

    try:
        conn, addr = srv.accept()  # Bir istemcinin bağlanmasını bekleriz.
        print(f"[TCP] Istemci baglandi: {addr}")
        with conn:
            while True:
                gelen = recv_tcp_frame(conn)  # İstemciden bir çerçeve alırız.
                if gelen is None:  # Bağlantının kapanıp kapanmadığını kontrol ederiz.
                    print("[TCP] Istemci baglantiyi kapatti.")
                    break
                yanit = handle_payload(gelen)  # Gelen veriyi işleyip yanıt üretiriz.
                if yanit is None:  # Yanıt yoksa bağlantıyı kapatırız.
                    break
                send_tcp_frame(conn, yanit) # Yanıtı istemciye göndeririz.
    finally: # Her durumda bu bloğu çalıştırırız.
        srv.close()


def run_https_server(host, port, handle_payload):   # HTTPS sunucusunu bu fonksiyonla çalıştırırız.
    cert_file, key_file = ensure_self_signed_cert()  # Sertifika ve anahtar dosyalarını hazırlarız.

    class ExchangeHandler(BaseHTTPRequestHandler):  # İstekleri karşılayan sınıfı tanımlarız.
        def do_POST(self):  # POST isteklerini bu metotla işleriz.
            if self.path != "/exchange": # İstenen yolu kontrol ederiz.
                self.send_response(404)
                self.end_headers()
                return

            uzunluk = int(self.headers.get("Content-Length", 0))  # Gövde uzunluğunu alırız yoksa 0 sayarız.
            gelen = self.rfile.read(uzunluk)  # İstek gövdesini okuruz.
            yanit = handle_payload(gelen)

            if yanit is None:  # Yanıt üretemediysek ya 500 hata kodu döndürürüz ya da bağlantıyı kapatırız.  
                self.send_response(500)
                self.end_headers()
                return

            self.send_response(200)  # Başarılı durum kodunu göndeririz.
            self.send_header("Content-Type", "application/octet-stream") # İçeriğin ikili veri olduğunu belirtiriz.
            self.send_header("Content-Length", str(len(yanit)))
            self.end_headers()
            self.wfile.write(yanit)

        def log_message(self, format, *args):  # Varsayılan günlük çıktısını değiştiririz.
            print(f"[HTTPS] {self.address_string()} - {format % args}")

    httpd = HTTPServer((host, port), ExchangeHandler) # HTTP sunucusunu oluştururuz.
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)  # Sunucu tarafı TLS bağlamı oluştururuz.
    ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)  # Sertifikayı ve özel anahtarı yükleriz.
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True) # Sunucu soketini TLS ile sararız.

    print(f"[HTTPS] Sunucu dinliyor -> https://{host}:{port}/exchange")
    try:
        httpd.serve_forever() # İstekleri sürekli karşılarız.
    except KeyboardInterrupt:
        print("\n[HTTPS] Sunucu kapatildi.")
    finally:
        httpd.server_close() # Sunucuyu kapatırız.