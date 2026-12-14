import argparse
from carriers import run_https_server, run_tcp_server
from crypto_helper import AppCipher, CryptoError
from message_codec import decode_message, encode_file, encode_text, save_received_file

MODES = ("default", "secure", "obfs", "secure_obfs")  # Desteklenen çalışma modlarını tanımlarız.


def prepare_reply():  # Sunucunun yanıtını bu fonksiyonla hazırlarız.
    while True:
        girdi = input("Sunucu yaniti (metin veya '/file dosya_yolu'): ").strip()  # Kullanıcıdan girdi alıp baştaki ve sondaki boşlukları atarız.
        if not girdi: # Girdinin boş mu değil mi diye kontrol ederiz.
            continue
        if girdi.startswith("/file "):  # Girdinin dosya komutu olup olmadığını kontrol ederiz.
            yol = girdi[6:].strip().strip('"')
            try:
                return encode_file("Server", yol) # Dosya mesajını oluşturup döndürürüz.
            except Exception as e:
                print(f"Dosya okunamadi: {e}")
        else:
            return encode_text("Server", girdi)


def main():# Programın ana akışını burada yürütürüz.
    parser = argparse.ArgumentParser(description="Project 4B Server") # Argüman ayrıştırıcıyı oluştururuz.
    parser.add_argument("--mode", choices=MODES, required=True, help="Calisma modu")  # Zorunlu mod argümanını tanımlarız.
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=1903)
    args = parser.parse_args() # Girilen argümanları okuruz

    use_encryption = args.mode in ("secure", "secure_obfs")  # Uygulama şifrelemesinin açık olup olmadığını belirleriz.
    use_https = args.mode in ("obfs", "secure_obfs") # HTTPS kullanıp kullanmayacağımızı belirleriz.
    cipher = AppCipher() if use_encryption else None # Şifreleme açıksa şifreleyici nesne oluştururuz.

    print(f"=== PROJECT 4B SERVER | MOD: {args.mode.upper()} ===")
    print(f"Uygulama Sifrelemesi: {'ACIK (Fernet)' if use_encryption else 'KAPALI'}")
    print(f"Tasiyici: {'HTTPS (OBFS)' if use_https else 'Plain TCP'}\n")

    def handle_payload(raw_data):  # Gelen her veriyi bu iç fonksiyonla işleriz.
        try:
            if cipher: # Şifrelemenin açık mı değil mi diye kontrol ederiz
                print(f"[RAW-ENC] Gelen sifreli veri ({len(raw_data)} byte): {raw_data[:45]}...")
                plain = cipher.decrypt(raw_data) # Verinin şifresini çözeriz.
            else:
                plain = raw_data # Veriyi olduğu gibi kullanırız.

            msg = decode_message(plain)  # Byteları mesaj sözlüğüne dönüştürürüz.
        except (CryptoError, ValueError) as e:
            print(f"[HATA] Gelen mesaj reddedildi: {e}")
            hata_msg = encode_text("Server", f"HATA: {e}")# İstemciye göndereceğimiz hata mesajını hazırrlarız.
            return cipher.encrypt(hata_msg) if cipher else hata_msg

        if msg["type"] == "TEXT":  # Mesajın metin olup olmadığını kontrol ederiz.
            print(f"\n[{msg['sender']}]: {msg['content']}")
        elif msg["type"] == "FILE": # Mesajın dosya olup olmadığını kontrol ederiz.
            yol, boyut, eslesti = save_received_file(msg, out_dir="server_received")  # Dosyayı kaydedip yol, boyut ve doğrulama sonucunu alırız.
            durum = "ESLESIYOR (SHA-256 OK)" if eslesti else "BOZUK!" # Özet sonucuna göre durum metnini seçeriz.
            print(f"\n[{msg['sender']}] DOSYA ALINDI -> {yol} ({boyut} byte) | {durum}")

        yanit_plain = prepare_reply()  # Kullanıcıdan yanıtı alırız.
        return cipher.encrypt(yanit_plain) if cipher else yanit_plain  # Gerekirse şifreleyip döndürürüz.

    if use_https: # HTTPS modundaysak ya HTTPS sunucuyu başlatırız ya da TCP sunucusunu başlatırız.
        run_https_server(args.host, args.port, handle_payload)
    else:
        run_tcp_server(args.host, args.port, handle_payload)


if __name__ == "__main__":
    main()