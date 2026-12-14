import argparse
from carriers import HTTPSClientCarrier, TCPClientCarrier
from crypto_helper import AppCipher, CryptoError
from message_codec import decode_message, encode_file, encode_text, save_received_file

MODES = ("default", "secure", "obfs", "secure_obfs") # Desteklenen çalışma modlarını tanımlarız.


def main(): # Programın ana akışını burada yürütürüz.
    parser = argparse.ArgumentParser(description="Project 4B Client") # Argüman ayrıştırıcıyı oluştururuz
    parser.add_argument("--mode", choices=MODES, required=True, help="Calisma modu")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=1903)
    args = parser.parse_args()  # Girilen argümanları okuruz.

    use_encryption = args.mode in ("secure", "secure_obfs") # Uygulama şifrelemesinin açık mı değil mi diye belirleriz.
    use_https = args.mode in ("obfs", "secure_obfs") # HTTPS kullanıp kullanmayacağımızı belirleriz.
    cipher = AppCipher() if use_encryption else None  # Şifreleme açıksa şifreleyici nesne oluştururuz.

    print(f"=== PROJECT 4B CLIENT | MOD: {args.mode.upper()} ===")
    print(f"Uygulama Sifrelemesi: {'ACIK (Fernet)' if use_encryption else 'KAPALI'}")
    print(f"Tasiyici: {'HTTPS (OBFS)' if use_https else 'Plain TCP'}")
    print("Komutlar: normal metin yazin, dosya icin '/file dosya_yolu', cikis icin '/quit'\n")

    if use_https:  # HTTPS modundaysak ya HTTPS taşıyıcısını ya da TCP taşıyıcısını oluştururuz.
        carrier = HTTPSClientCarrier(args.host, args.port)
    else:
        carrier = TCPClientCarrier(args.host, args.port)

    try:
        while True: # Kullanıcı çıkana kadar mesajlaşmayı sürdürürüz.
            girdi = input("Istemci > ").strip()
            if not girdi:  # Girdinin boş olup olmadığını kontrol ederiz.
                continue
            if girdi == "/quit": # Çıkış komutunu kontrol ederiz.
                break

            if girdi.startswith("/file "):  # Girdinin dosya komutu olup olmadığını kontrol ederiz
                yol = girdi[6:].strip().strip('"')  
                try:
                    plain = encode_file("Client", yol)  # Dosya mesajını oluştururuz.
                except Exception as e:
                    print(f"Dosya hazirlanamadi: {e}")
                    continue
            else:
                plain = encode_text("Client", girdi) # Metin mesajını oluştururuz.

            gidecek = cipher.encrypt(plain) if cipher else plain  # Şifreleme açıksa mesajı şifreleriz
            gelen_raw = carrier.exchange(gidecek) # Mesajı gönderip sunucunun yanıtını alırız.
            if not gelen_raw:  # Yanıtın boş mu değil mi diye kontrol ederiz
                print("Sunucu baglantiyi kapatti.")
                break

            try:
                if cipher:  # Şifrelemenin açık mı değil mi diye kontrol ederiz.
                    print(f"[RAW-ENC] Sunucudan sifreli yanit ({len(gelen_raw)} byte): {gelen_raw[:45]}...")
                    gelen_plain = cipher.decrypt(gelen_raw)  # Yanıtın şifresini çözeriz.
                else:
                    gelen_plain = gelen_raw # Yanıtı olduğu gibi kullanırız.

                msg = decode_message(gelen_plain) # Byteları mesaj sözlüğüne dönüştürürüz
            except (CryptoError, ValueError) as e:
                print(f"[HATA] Yanit cozulemedi: {e}")
                continue

            if msg["type"] == "TEXT":  # Mesajın metin olup olmadığını kontrol ederiz.
                print(f"[{msg['sender']}]: {msg['content']}\n")
            elif msg["type"] == "FILE":  # Mesajın dosya olup olmadığını kontrol ederiz.
                yol, boyut, eslesti = save_received_file(msg, out_dir="client_received")
                durum = "ESLESIYOR (SHA-256 OK)" if eslesti else "BOZUK!" # Özet sonucuna göre durum metnini seçeriz.
                print(f"[{msg['sender']}] DOSYA ALINDI -> {yol} ({boyut} byte) | {durum}\n")
    finally:
        carrier.close()  # Bağlantıyı kapatırız.


if __name__ == "__main__":
    main()