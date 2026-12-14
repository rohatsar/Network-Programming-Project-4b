import datetime
import ipaddress
import os
from cryptography import x509
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


FIXED_KEY = b"v9p2L7k4X8m1Q6w3R5t0Y2u4I8o1P3a5S7d9F1g3H5j=" # Istemci ve sunucunun ortak kullandigi sabit Fernet anahtari


class CryptoError(Exception): # Sifreleme hatalari icin Exception'dan tureyen ozel hata sinifi oluştururuz.
    pass


class AppCipher: # Sifreleme ve sifre cozme islemlerini saran sinifı olustururuz. Fernet sinifini kullanarak veri sifreleme ve sifre cozme islemlerini gerceklestiririz.
    def __init__(self, key=FIXED_KEY): # Kurucu metot anahtar verilmezse sabit anahtar kullanilir.
        self.fernet = Fernet(key) # Verilen anahtarla Fernet nesnesi olusturulur

    def encrypt(self, data):    # Bytes tipindeki veriyi bu metotla sifreleriz
        return self.fernet.encrypt(data) # Veriyi sifreleyip imzali token'i dondururuz

    def decrypt(self, token):  # Sifreli token'i bu metotla cozeriz
        try:
            return self.fernet.decrypt(token) # Imzayi dogrulayip orijinal veriyi dondururuz
        except InvalidToken:
            raise CryptoError("Sifre cozulemedi: yanlis anahtar veya bozuk veri.")


def ensure_self_signed_cert(cert_file="cert.pem", key_file="key.pem"): # Sertifika yoksa bu fonksiyonla olustururuz
    if os.path.exists(cert_file) and os.path.exists(key_file): # İki dosyanin da var yok mu diye kontrol ederiz
        return cert_file, key_file

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048) # 2048 bitlik RSA ozel anahtarı üretiriz.
    subject = issuer = x509.Name([ # Sahibi ve vereni ayni yaparız.
        x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
    ])

    now = datetime.datetime.now(datetime.timezone.utc)  # Şu anki zamani UTC olarak alrız.
    cert = ( # Sertifikayi zincirleme metot çağrılarıyla olustururuz
        x509.CertificateBuilder() # Boş bir sertifika oluşturucu başlatırız.
        .subject_name(subject)  # Sertifikanın sahibini ayarlarız.
        .issuer_name(issuer)  # Sertifikayı vereni ayarlarız.
        .public_key(key.public_key()) # Özel anahtarın açık anahtarını ekleriz.
        .serial_number(x509.random_serial_number())  # Rastgele bir seri numarası atarız.
        .not_valid_before(now) # Geçerliliği şimdiden başlatırız.
        .not_valid_after(now + datetime.timedelta(days=365)) # Geçerliliği 365 gün sonra bitiririz.
        .add_extension( # Sertifikaya ek bir alan ekleriz.
            x509.SubjectAlternativeName([
                x509.DNSName("localhost"),
                x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
            ]),
            critical=False, # Bu uzantıyı "kritik" olarak işaretlemeyiz
        )
        .sign(key, hashes.SHA256()) # Sertifikayı kendi anahtarımızla SHA-256 kullanarak imzlarız.
    )

    with open(key_file, "wb") as f:
        f.write(
            key.private_bytes(  # Özel anahtarı bayt dizisine dönüştürürüz
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )

    with open(cert_file, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))

    return cert_file, key_file # Oluşturulan dosyaların yollarını döndrürüz.